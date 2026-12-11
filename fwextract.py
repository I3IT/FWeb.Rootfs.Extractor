#!/usr/bin/env python3
"""fwextract.py: unpack Fortinet rootfs.gz / krootfs.gz images and diff them.

Usage
  python3 -I fwextract.py extract IMAGE -o OUTDIR [--merge] [--depth N] [--keep]
  python3 -I fwextract.py diff OUTDIR_A/manifest.tsv OUTDIR_B/manifest.tsv [--content-only]

extract
  Peels compression layers (gzip, xz, bzip2), tolerating trailing data such as
  an appended signature or padding, then unpacks cpio (newc), tar, or
  ext2/3/4 filesystem images in pure Python. No root and no mounting needed.
  If a layer has no known header and looks random, it is reported as probably
  encrypted and nothing is extracted (exit code 2).
  Nested archives found inside (bin.tar.xz and the like) are unpacked too:
  next to the archive as NAME.d/ by default, or into the same root with
  --merge, which is what init does at boot.

Safety
  Member paths are normalised and '..' entries refused. Device nodes, FIFOs
  and sockets are recorded but not created. setuid/setgid bits are not
  applied. Symlinks are created only after every file is written, and are
  rewritten so they resolve inside OUTDIR/root, never on the host.
  The original mode, owner and link target of every entry are kept in
  OUTDIR/manifest.tsv, which the diff command compares.
"""
import argparse
import bz2
import gzip
import hashlib
import io
import lzma
import math
import os
import shutil
import stat
import struct
import sys
import tarfile
import zlib
from collections import Counter

CHUNK = 1 << 20
HEAD = 4096
COMPRESSORS = ("gzip", "xz", "bzip2", "zstd", "lz4")
CONTAINERS = ("cpio", "tar", "ext")
ENCRYPTED_ENTROPY = 7.9


class ExtractError(Exception):
    pass


# ---------------------------------------------------------------- helpers

def sniff(head):
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:3] == b"BZh" and head[3:4].isdigit():
        return "bzip2"
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if head[:4] == b"\x04\x22\x4d\x18":
        return "lz4"
    if head[:6] in (b"070701", b"070702"):
        return "cpio"
    if head[:6] == b"070707":
        return "cpio-odc"
    if head[257:262] == b"ustar":
        return "tar"
    if head[:4] in (b"hsqs", b"sqsh"):
        return "squashfs"
    if len(head) >= 1100 and head[1080:1082] == b"\x53\xef":
        log_bs, ipg = struct.unpack_from("<I", head, 1048)[0], struct.unpack_from("<I", head, 1064)[0]
        if log_bs <= 6 and ipg:
            return "ext"
    if head[:4] == b"\x7fELF":
        return "elf"
    return None


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def read_head(path, n=HEAD):
    with open(path, "rb") as f:
        return f.read(n)


def peek(path, kind, n=HEAD):
    opener = {"gzip": gzip.open, "xz": lzma.open, "bzip2": bz2.open}[kind]
    try:
        with opener(path, "rb") as f:
            return f.read(n)
    except Exception:
        return b""


def pad4(n):
    return (4 - n % 4) % 4


def norm(name):
    """Normalise an archive member name. '' means the root, None means refused."""
    parts = []
    for p in name.replace("\\", "/").split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            return None
        parts.append(p)
    return "/".join(parts)


def gunzip_file(src, dst):
    """Decompress every gzip member of src into dst.

    Returns (members, trailing_bytes, truncated). Data after the last member
    that is not another gzip member (signature, padding) is left alone.
    """
    size = os.path.getsize(src)
    members = 0
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        d = zlib.decompressobj(31)
        buf = fi.read(CHUNK)
        while buf:
            fo.write(d.decompress(buf))
            if d.eof:
                members += 1
                rest = d.unused_data
                if len(rest) < 2:
                    rest += fi.read(CHUNK)
                if rest[:2] == b"\x1f\x8b":
                    d = zlib.decompressobj(31)
                    buf = rest
                    continue
                return members, len(rest) + (size - fi.tell()), False
            buf = fi.read(CHUNK)
        fo.write(d.flush())
    return members, 0, True


def decompress_file(src, dst, kind):
    if kind == "gzip":
        return gunzip_file(src, dst)
    opener = {"xz": lzma.open, "bzip2": bz2.open}[kind]
    with opener(src, "rb") as fi, open(dst, "wb") as fo:
        shutil.copyfileobj(fi, fo, CHUNK)
    return 1, 0, False


def virtual_resolve(link_dir_parts, target):
    """Resolve a link target the way the appliance would see it, clamped at /."""
    parts = [] if target.startswith("/") else list(link_dir_parts)
    for p in target.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts:
                parts.pop()
            continue
        parts.append(p)
    return parts


def esc(s):
    return str(s).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")


# ---------------------------------------------------------------- ext2/3/4

def _zeros(n):
    while n > 0:
        k = min(CHUNK, n)
        yield bytes(k)
        n -= k


class GenReader:
    """File-like read() over a generator of byte chunks."""

    def __init__(self, gen):
        self.gen = gen
        self.buf = b""

    def read(self, n):
        while len(self.buf) < n:
            try:
                self.buf += next(self.gen)
            except StopIteration:
                break
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


class Inode:
    __slots__ = ("num", "mode", "uid", "gid", "size", "links", "blocks", "flags", "iblock", "acl")


class ExtFS:
    """Minimal read-only ext2/3/4 reader: block maps, extents, holes, inline data."""

    EXTENTS_FL = 0x80000
    INLINE_FL = 0x10000000
    UNSUPPORTED = {0x1: "compression", 0x8: "journal device", 0x10: "meta_bg", 0x1000: "dirdata"}

    def __init__(self, f):
        self.f = f
        f.seek(1024)
        sb = f.read(1024)
        if len(sb) < 1024 or sb[56:58] != b"\x53\xef":
            raise ExtractError("no ext superblock found")

        def u16(o):
            return struct.unpack_from("<H", sb, o)[0]

        def u32(o):
            return struct.unpack_from("<I", sb, o)[0]

        if u32(24) > 6 or u32(40) == 0:
            raise ExtractError("ext superblock looks corrupt")
        self.bs = 1024 << u32(24)
        self.ipg = u32(40)
        rev = u32(76)
        self.isz = u16(88) if rev >= 1 else 128
        incompat = u32(96) if rev >= 1 else 0
        for bit, what in self.UNSUPPORTED.items():
            if incompat & bit:
                raise ExtractError(f"ext feature not supported by this reader: {what}")
        self.needs_recovery = bool(incompat & 0x4)
        self.encrypted = bool(incompat & 0x10000)
        self.filetype = bool(incompat & 0x2)
        self.is64 = bool(incompat & 0x80)
        self.dsz = (u16(254) or 32) if self.is64 else 32
        self.gdt = (u32(20) + 1) * self.bs
        self.itables = {}

    def block(self, n):
        self.f.seek(n * self.bs)
        data = self.f.read(self.bs)
        if len(data) < self.bs:
            raise ExtractError(f"block {n} is past the end of the image")
        return data

    def _itable(self, grp):
        t = self.itables.get(grp)
        if t is None:
            self.f.seek(self.gdt + grp * self.dsz)
            d = self.f.read(self.dsz)
            t = struct.unpack_from("<I", d, 8)[0]
            if self.is64 and self.dsz >= 64:
                t |= struct.unpack_from("<I", d, 0x28)[0] << 32
            self.itables[grp] = t
        return t

    def inode(self, num):
        grp, idx = divmod(num - 1, self.ipg)
        self.f.seek(self._itable(grp) * self.bs + idx * self.isz)
        r = self.f.read(128)
        if len(r) < 128:
            raise ExtractError(f"inode {num} is past the end of the image")
        i = Inode()
        i.num = num
        i.mode, uid_lo, size_lo = struct.unpack_from("<HHI", r, 0)
        gid_lo, i.links, i.blocks, i.flags = struct.unpack_from("<HHII", r, 24)
        i.iblock = r[40:100]
        i.acl, size_hi = struct.unpack_from("<II", r, 104)
        uid_hi, gid_hi = struct.unpack_from("<HH", r, 120)
        i.uid = uid_lo | uid_hi << 16
        i.gid = gid_lo | gid_hi << 16
        i.size = size_lo | size_hi << 32
        return i

    def _extent_node(self, node, out, level):
        magic, entries, _mx, depth = struct.unpack_from("<HHHH", node, 0)
        if magic != 0xF30A or level > 8:
            raise ExtractError("corrupt extent tree")
        for k in range(entries):
            o = 12 + 12 * k
            if depth == 0:
                lblk, ln, hi, lo = struct.unpack_from("<IHHI", node, o)
                uninit = ln > 32768
                out.append((lblk, hi << 32 | lo, ln - 32768 if uninit else ln, uninit))
            else:
                _lblk, lo, hi = struct.unpack_from("<IIH", node, o)
                self._extent_node(self.block(hi << 32 | lo), out, level + 1)

    def _blockmap(self, iblock, nblocks):
        ptrs = struct.unpack("<15I", iblock)
        per = self.bs // 4
        res = list(ptrs[:12])

        def walk(ptr, level, limit):
            if ptr == 0:
                return [0] * min(per ** level, limit)
            out = []
            for p in struct.unpack(f"<{per}I", self.block(ptr)):
                if len(out) >= limit:
                    break
                out.extend([p] if level == 1 else walk(p, level - 1, limit - len(out)))
            return out

        for level, ptr in ((1, ptrs[12]), (2, ptrs[13]), (3, ptrs[14])):
            if len(res) >= nblocks:
                break
            res.extend(walk(ptr, level, nblocks - len(res)))
        return res[:nblocks]

    def _runs(self, ino, nblocks):
        """Sorted (logical, physical, count, unwritten) runs. Holes are left out."""
        if ino.flags & self.EXTENTS_FL:
            out = []
            self._extent_node(ino.iblock, out, 0)
            return sorted(out)
        runs = []
        for lblk, p in enumerate(self._blockmap(ino.iblock, nblocks)):
            if not p:
                continue
            if runs:
                l0, p0, c0, _ = runs[-1]
                if l0 + c0 == lblk and p0 + c0 == p:
                    runs[-1] = (l0, p0, c0 + 1, False)
                    continue
            runs.append((lblk, p, 1, False))
        return runs

    def iter_data(self, ino):
        size = ino.size
        if ino.flags & self.INLINE_FL:
            if size > 60:
                raise ExtractError("inline data kept in xattrs is not supported")
            yield ino.iblock[:size]
            return
        bs = self.bs
        nblocks = -(-size // bs)
        left, cur = size, 0
        for lblk, phys, count, uninit in self._runs(ino, nblocks) + [(nblocks, 0, 0, True)]:
            if left <= 0:
                break
            if lblk < cur:
                continue
            if lblk > cur:
                n = min((lblk - cur) * bs, left)
                left -= n
                yield from _zeros(n)
                cur = lblk
            count = min(count, nblocks - lblk)
            if count <= 0 or left <= 0:
                continue
            n = min(count * bs, left)
            left -= n
            if uninit:
                yield from _zeros(n)
            else:
                self.f.seek(phys * bs)
                while n > 0:
                    chunk = self.f.read(min(CHUNK, n))
                    if not chunk:
                        raise ExtractError("file data is past the end of the image")
                    n -= len(chunk)
                    yield chunk
            cur = lblk + count

    def listdir(self, ino):
        data = b"".join(self.iter_data(ino))
        off = 4 if ino.flags & self.INLINE_FL else 0
        out = []
        while off + 8 <= len(data):
            num, rec_len, name_len, ftype = struct.unpack_from("<IHBB", data, off)
            if not self.filetype:
                name_len |= ftype << 8
            if rec_len < 8 or off + rec_len > len(data):
                off = (off // self.bs + 1) * self.bs
                continue
            if num and 0 < name_len <= rec_len - 8:
                name = data[off + 8:off + 8 + name_len]
                if name not in (b".", b".."):
                    out.append((name.decode("utf-8", "surrogateescape"), num))
            off += rec_len
        return out

    def readlink(self, ino):
        ea = self.bs // 512 if ino.acl else 0
        if not ino.flags & self.INLINE_FL and ino.size < 60 and ino.blocks - ea == 0:
            raw = ino.iblock[:ino.size]
        else:
            raw = b"".join(self.iter_data(ino))
        return raw.decode("utf-8", "surrogateescape")

    @staticmethod
    def devnum(ino):
        old, new = struct.unpack_from("<II", ino.iblock, 0)
        if old:
            return (old >> 8) & 0xFF, old & 0xFF
        return (new & 0xFFF00) >> 8, (new & 0xFF) | ((new >> 12) & 0xFFF00)


# ---------------------------------------------------------------- extractor

class Extractor:
    def __init__(self, root, work, merge, maxdepth):
        self.root = os.path.realpath(root)
        self.work = work
        self.merge = merge
        self.maxdepth = maxdepth
        self.records = {}
        self.symlinks = []
        self.written = {}
        self.nested = []
        self.warnings = []
        self.overridden = 0
        self.seq = 0

    def warn(self, msg):
        self.warnings.append(msg)

    def _next(self):
        self.seq += 1
        return self.seq

    def _record(self, rel, typ, mode, uid, gid, size, sha, target, src):
        self.records[rel] = dict(type=typ, mode=mode & 0o7777, uid=uid, gid=gid,
                                 size=size, sha=sha, target=target, src=src)

    def _member_rel(self, name, base):
        n = norm(name)
        if n is None:
            self.warn(f"refused member path: {name!r}")
            return None
        if n == "":
            return None
        return f"{base}/{n}" if base else n

    def _mkdirs(self, rel):
        cur = self.root
        if not rel:
            return cur
        for part in rel.split("/"):
            cur = os.path.join(cur, part)
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                os.mkdir(cur, 0o755)
                continue
            if not stat.S_ISDIR(st.st_mode):
                raise ExtractError(f"/{rel}: a parent component is not a directory")
        return cur

    @staticmethod
    def _drain(reader, size):
        while size > 0:
            chunk = reader.read(min(CHUNK, size))
            if not chunk:
                break
            size -= len(chunk)

    def _write(self, rel, reader, size, mode):
        parent, _, name = rel.rpartition("/")
        try:
            d = self._mkdirs(parent)
        except ExtractError as e:
            self.warn(f"{e}, file skipped")
            self._drain(reader, size)
            return None
        path = os.path.join(d, name)
        if os.path.isdir(path) and not os.path.islink(path):
            self.warn(f"/{rel}: a directory already exists there, file skipped")
            self._drain(reader, size)
            return None
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        except OSError as e:
            self.warn(f"/{rel}: {e.strerror}, file skipped")
            self._drain(reader, size)
            return None
        h = hashlib.sha256()
        remaining = size
        with os.fdopen(fd, "wb") as fo:
            while remaining > 0:
                chunk = reader.read(min(CHUNK, remaining))
                if not chunk:
                    raise ExtractError(f"/{rel}: archive ends in the middle of this file")
                h.update(chunk)
                fo.write(chunk)
                remaining -= len(chunk)
        os.chmod(path, (mode & 0o755) | 0o600)
        self.written[rel] = self.seq
        return h.hexdigest()

    def _hardlink(self, rel, srcrel):
        parent, _, name = rel.rpartition("/")
        try:
            d = self._mkdirs(parent)
        except ExtractError as e:
            self.warn(f"{e}, hard link skipped")
            return False
        dst = os.path.join(d, name)
        srcp = os.path.join(self.root, srcrel)
        if os.path.lexists(dst):
            if os.path.isfile(dst) and not os.path.islink(dst):
                os.unlink(dst)
            else:
                self.warn(f"/{rel}: path already used, hard link skipped")
                return False
        if not os.path.isfile(srcp) or os.path.islink(srcp):
            self.warn(f"/{rel}: hard link source /{srcrel} missing")
            return False
        try:
            os.link(srcp, dst, follow_symlinks=False)
        except OSError:
            shutil.copyfile(srcp, dst, follow_symlinks=False)
        self.written[rel] = self.seq
        return True

    def _add_symlink(self, rel, target, anchor, src, mode, uid, gid):
        self.symlinks.append((self.seq, rel, target, anchor))
        self._record(rel, "l", mode, uid, gid, len(target), "", target, src)

    # ------------------------------------------------------------ cpio

    @staticmethod
    def _skip_zeros(f):
        while True:
            pos = f.tell()
            buf = f.read(65536)
            if not buf:
                return False
            s = buf.lstrip(b"\0")
            if s:
                f.seek(pos + len(buf) - len(s))
                return True

    def _resolve_cpio_links(self, inodes, deferred, src):
        for key, rel, perm, uid, gid in deferred:
            srcrel = inodes.get(key)
            if srcrel and srcrel in self.records and self._hardlink(rel, srcrel):
                r = self.records[srcrel]
                self._record(rel, "f", perm, uid, gid, r["size"], r["sha"],
                             f"hardlink:/{srcrel}", src)
            else:
                sha = self._write(rel, io.BytesIO(b""), 0, perm)
                if sha is not None:
                    self._record(rel, "f", perm, uid, gid, 0, sha, "", src)

    def extract_cpio(self, path, base, src):
        produced = []
        with open(path, "rb") as f:
            inodes, deferred = {}, []
            while True:
                pos = f.tell()
                magic = f.read(6)
                if not magic:
                    break
                if magic[:1] == b"\0":
                    f.seek(pos)
                    if not self._skip_zeros(f):
                        break
                    continue
                if magic not in (b"070701", b"070702"):
                    raise ExtractError(f"{src}: bad cpio header at offset {pos}")
                rest = f.read(104)
                if len(rest) < 104:
                    raise ExtractError(f"{src}: truncated cpio header at offset {pos}")
                try:
                    v = [int(rest[i * 8:(i + 1) * 8], 16) for i in range(13)]
                except ValueError:
                    raise ExtractError(f"{src}: corrupt cpio header at offset {pos}")
                ino, mode, uid, gid, nlink, _mt, size, dmaj, dmin, rmaj, rmin, namesize, _ck = v
                raw = f.read(namesize)
                f.seek(pad4(110 + namesize), 1)
                name = raw.rstrip(b"\0").decode("utf-8", "surrogateescape")
                if name == "TRAILER!!!":
                    self._resolve_cpio_links(inodes, deferred, src)
                    inodes, deferred = {}, []
                    continue
                data_end = f.tell() + size
                rel = self._member_rel(name, base)
                if rel is None:
                    f.seek(data_end + pad4(size))
                    continue
                self._next()
                ftype = stat.S_IFMT(mode)
                perm = mode & 0o7777
                if ftype == stat.S_IFREG:
                    if nlink > 1 and size == 0:
                        deferred.append(((ino, dmaj, dmin), rel, perm, uid, gid))
                    else:
                        sha = self._write(rel, f, size, perm)
                        if sha is not None:
                            self._record(rel, "f", perm, uid, gid, size, sha, "", src)
                            produced.append(rel)
                            if nlink > 1:
                                inodes[(ino, dmaj, dmin)] = rel
                elif ftype == stat.S_IFDIR:
                    try:
                        self._mkdirs(rel)
                    except ExtractError as e:
                        self.warn(str(e))
                    self._record(rel, "d", perm, uid, gid, 0, "", "", src)
                elif ftype == stat.S_IFLNK:
                    target = f.read(size).decode("utf-8", "surrogateescape")
                    self._add_symlink(rel, target, base, src, perm, uid, gid)
                else:
                    t = {stat.S_IFCHR: "c", stat.S_IFBLK: "b",
                         stat.S_IFIFO: "p", stat.S_IFSOCK: "s"}.get(ftype, "?")
                    dev = f"{rmaj},{rmin}" if t in ("c", "b") else ""
                    self._record(rel, t, perm, uid, gid, 0, "", dev, src)
                f.seek(data_end + pad4(size))
            self._resolve_cpio_links(inodes, deferred, src)
        return produced

    # ------------------------------------------------------------ tar

    def extract_tar(self, path, base, src):
        produced = []
        with open(path, "rb") as fobj, tarfile.open(fileobj=fobj, mode="r|*") as tf:
            for m in tf:
                rel = self._member_rel(m.name, base)
                if rel is None:
                    continue
                self._next()
                if m.isreg():
                    sha = self._write(rel, tf.extractfile(m), m.size, m.mode)
                    if sha is not None:
                        self._record(rel, "f", m.mode, m.uid, m.gid, m.size, sha, "", src)
                        produced.append(rel)
                elif m.isdir():
                    try:
                        self._mkdirs(rel)
                    except ExtractError as e:
                        self.warn(str(e))
                    self._record(rel, "d", m.mode, m.uid, m.gid, 0, "", "", src)
                elif m.issym():
                    self._add_symlink(rel, m.linkname, base, src, m.mode, m.uid, m.gid)
                elif m.islnk():
                    srcrel = self._member_rel(m.linkname, base)
                    if srcrel and srcrel in self.records and self._hardlink(rel, srcrel):
                        r = self.records[srcrel]
                        self._record(rel, "f", m.mode, m.uid, m.gid, r["size"], r["sha"],
                                     f"hardlink:/{srcrel}", src)
                    else:
                        self.warn(f"/{rel}: hard link to {m.linkname!r} not resolved")
                else:
                    t = "c" if m.ischr() else "b" if m.isblk() else "p" if m.isfifo() else "?"
                    dev = f"{m.devmajor},{m.devminor}" if t in ("c", "b") else ""
                    self._record(rel, t, m.mode, m.uid, m.gid, 0, "", dev, src)
        return produced

    # ------------------------------------------------------------ ext

    def extract_ext(self, path, base, src):
        produced = []
        with open(path, "rb") as f:
            fs = ExtFS(f)
            if fs.needs_recovery:
                self.warn(f"{src}: ext journal needs recovery, latest changes may be missing")
            if fs.encrypted:
                self.warn(f"{src}: ext encryption feature is on, encrypted files come out as ciphertext")
            first_path = {}
            seen = set()
            stack = [(2, "")]
            while stack:
                dnum, drel = stack.pop()
                if dnum in seen:
                    continue
                seen.add(dnum)
                try:
                    entries = fs.listdir(fs.inode(dnum))
                except (ExtractError, struct.error) as e:
                    self.warn(f"{src}: directory /{drel} unreadable ({e})")
                    continue
                for name, num in sorted(entries):
                    inner = f"{drel}/{name}" if drel else name
                    rel = self._member_rel(inner, base)
                    if rel is None:
                        continue
                    self._next()
                    try:
                        node = fs.inode(num)
                        ft = stat.S_IFMT(node.mode)
                        perm = node.mode & 0o7777
                        if ft == stat.S_IFDIR:
                            self._mkdirs(rel)
                            self._record(rel, "d", perm, node.uid, node.gid, 0, "", "", src)
                            stack.append((num, inner))
                        elif ft == stat.S_IFREG:
                            first = first_path.get(num)
                            if first and self._hardlink(rel, first):
                                r = self.records[first]
                                self._record(rel, "f", perm, node.uid, node.gid, r["size"],
                                             r["sha"], f"hardlink:/{first}", src)
                                continue
                            sha = self._write(rel, GenReader(fs.iter_data(node)), node.size, perm)
                            if sha is not None:
                                self._record(rel, "f", perm, node.uid, node.gid, node.size, sha, "", src)
                                produced.append(rel)
                                if node.links > 1:
                                    first_path[num] = rel
                        elif ft == stat.S_IFLNK:
                            self._add_symlink(rel, fs.readlink(node), base, src,
                                              perm, node.uid, node.gid)
                        else:
                            t = {stat.S_IFCHR: "c", stat.S_IFBLK: "b",
                                 stat.S_IFIFO: "p", stat.S_IFSOCK: "s"}.get(ft, "?")
                            dev = "%d,%d" % fs.devnum(node) if t in ("c", "b") else ""
                            self._record(rel, t, perm, node.uid, node.gid, 0, "", dev, src)
                    except (ExtractError, struct.error) as e:
                        self.warn(f"/{rel}: {e}")
        return produced

    def extract_any(self, kind, path, base, src):
        if kind == "cpio":
            return self.extract_cpio(path, base, src)
        if kind == "tar":
            return self.extract_tar(path, base, src)
        return self.extract_ext(path, base, src)

    # ------------------------------------------------------------ nested

    def scan_nested(self, produced, depth):
        if depth >= self.maxdepth:
            return
        for rel in produced:
            path = os.path.join(self.root, rel)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            kind = sniff(read_head(path))
            inner = kind
            if kind in ("gzip", "xz", "bzip2"):
                inner = sniff(peek(path, kind))
            if inner not in CONTAINERS:
                continue
            base = "" if self.merge else rel + ".d"
            print(f"    nested {inner}: /{rel} -> /{base}")
            try:
                if inner == "tar":
                    sub = self.extract_tar(path, base, rel)
                else:
                    cpath = path
                    if kind != inner:
                        cpath = os.path.join(self.work, f"nested{self.seq}.{inner}")
                        decompress_file(path, cpath, kind)
                    sub = self.extract_any(inner, cpath, base, rel)
                    if cpath != path:
                        os.remove(cpath)
            except (ExtractError, tarfile.TarError, OSError, EOFError,
                    lzma.LZMAError, zlib.error, struct.error) as e:
                self.warn(f"nested archive /{rel} failed: {e}")
                continue
            self.nested.append((rel, inner, base))
            self.scan_nested(sub, depth + 1)

    # ------------------------------------------------------------ finish

    def finalize(self):
        for seq, rel, target, anchor in self.symlinks:
            parent, _, name = rel.rpartition("/")
            try:
                d = self._mkdirs(parent)
            except ExtractError as e:
                self.warn(f"{e}, symlink skipped")
                continue
            path = os.path.join(d, name)
            if os.path.lexists(path):
                if os.path.islink(path):
                    os.unlink(path)
                elif os.path.isfile(path) and self.written.get(rel, -1) < seq:
                    os.unlink(path)
                elif os.path.isfile(path):
                    self.overridden += 1
                    continue
                else:
                    self.warn(f"/{rel}: symlink -> {target} not created, a directory is there")
                    continue
            inside = rel[len(anchor) + 1:] if anchor else rel
            parts = virtual_resolve(inside.split("/")[:-1], target)
            dest = os.path.join(self.root, anchor, *parts) if anchor else os.path.join(self.root, *parts)
            os.symlink(os.path.relpath(dest, d), path)

    def write_manifest(self, path):
        with open(path, "w", encoding="utf-8", errors="backslashreplace") as f:
            f.write("path\ttype\tmode\tuid\tgid\tsize\tsha256\ttarget\tsrc\n")
            for rel in sorted(self.records):
                r = self.records[rel]
                f.write("\t".join([esc("/" + rel), r["type"], f"{r['mode']:04o}",
                                   str(r["uid"]), str(r["gid"]), str(r["size"]),
                                   r["sha"], esc(r["target"]), esc(r["src"])]) + "\n")


# ---------------------------------------------------------------- commands

def explain(kind, ent, path):
    if kind is None and ent >= ENCRYPTED_ENTROPY:
        print(f"[!] No known header and the data looks random (entropy {ent:.4f} bits/byte).")
        print("    This layer is almost certainly encrypted, as rootfs.gz is on recent FortiOS")
        print("    and FortiManager builds. The decryption happens in the kernel that loads it,")
        print("    so the next step is vmlinuz: unpack it with vmlinux-to-elf and follow the")
        print("    initrd loading path.")
        return 2
    if kind is None:
        print(f"[!] Unknown format (entropy {ent:.4f}). First bytes:")
        print("    " + read_head(path, 32).hex(" "))
        return 3
    hints = {
        "squashfs": f"squashfs image. Unpack it with:  unsquashfs -d DIR {path}",
        "cpio-odc": f"old-style (odc) cpio. In an empty directory run:\n"
                    f"    cpio -idm --no-absolute-filenames < {path}",
        "elf": "decompressed to an ELF binary, not a filesystem archive",
    }
    print(f"[!] {hints.get(kind, kind + ': not handled by this script')}")
    return 3


def cmd_extract(args):
    img = args.image
    out = os.path.abspath(args.outdir)
    root = os.path.join(out, "root")
    work = os.path.join(out, "_work")
    if os.path.isdir(root) and os.listdir(root):
        sys.exit(f"[-] {root} is not empty, pick a fresh output directory")
    os.makedirs(root, exist_ok=True)
    os.makedirs(work, exist_ok=True)

    head = read_head(img, CHUNK)
    kind = sniff(head)
    print(f"[*] {img}: {os.path.getsize(img):,} bytes, format {kind or 'unknown'}, "
          f"entropy {entropy(head):.4f} bits/byte (first MiB)")

    cur, layer = img, 0
    while kind in COMPRESSORS:
        if kind in ("zstd", "lz4"):
            sys.exit(f"[-] {kind} layer: decompress it with the {kind} tool, then rerun on the output")
        layer += 1
        nxt = os.path.join(work, f"layer{layer}")
        try:
            members, trailing, truncated = decompress_file(cur, nxt, kind)
        except (OSError, EOFError, zlib.error, lzma.LZMAError) as e:
            sys.exit(f"[-] {kind} header found but decompression failed: {e}")
        msg = f"[*] {kind}: layer {layer} decompressed"
        if kind == "gzip":
            msg += f", {members} member(s)"
        if trailing:
            with open(cur, "rb") as f:
                f.seek(-trailing, os.SEEK_END)
                tail = f.read(16)
            msg += f", {trailing:,} trailing bytes left alone (start: {tail.hex(' ')})"
        if truncated:
            msg += ", WARNING: stream truncated"
        print(msg)
        if cur != img:
            os.remove(cur)
        cur = nxt
        head = read_head(cur, CHUNK)
        kind = sniff(head)
        print(f"    inner: {os.path.getsize(cur):,} bytes, format {kind or 'unknown'}, "
              f"entropy {entropy(head):.4f}")

    if kind not in CONTAINERS:
        rc = explain(kind, entropy(head), cur)
        if cur != img:
            print(f"    decompressed layer kept at {cur}")
        return rc

    ex = Extractor(root, work, args.merge, args.depth)
    src = os.path.basename(img)
    try:
        produced = ex.extract_any(kind, cur, "", src)
    except (ExtractError, tarfile.TarError, struct.error) as e:
        print(f"[-] {e}")
        if kind == "ext":
            print(f"    Fallback without root:  debugfs -R 'rdump / DIR' {cur}")
            print(f"    The decompressed image is kept at {cur}")
        return 1
    ex.scan_nested(produced, 0)
    ex.finalize()
    manifest = os.path.join(out, "manifest.tsv")
    ex.write_manifest(manifest)
    if args.keep:
        print(f"[*] work files kept in {work}")
    else:
        shutil.rmtree(work, ignore_errors=True)

    types = Counter(r["type"] for r in ex.records.values())
    hard = sum(1 for r in ex.records.values() if r["target"].startswith("hardlink:"))
    devs = types["c"] + types["b"] + types["p"] + types["s"]
    print(f"[+] extracted to {root}")
    print(f"    files {types['f']:,} (hard links {hard:,})  dirs {types['d']:,}  "
          f"symlinks {types['l']:,}  devices/fifos {devs:,} (recorded only)")
    if ex.nested:
        print(f"    nested archives unpacked: {len(ex.nested)}")
    if ex.overridden:
        print(f"    symlinks replaced by later files (--merge): {ex.overridden}")
    if ex.warnings:
        print(f"[!] {len(ex.warnings)} warning(s):")
        for w in ex.warnings[:20]:
            print(f"    {w}")
        if len(ex.warnings) > 20:
            print("    ...")
    print(f"[+] manifest: {manifest}")
    return 0


def load_manifest(path):
    rows = {}
    with open(path, encoding="utf-8") as f:
        header = f.readline().rstrip("\n").split("\t")
        for line in f:
            vals = line.rstrip("\n").split("\t")
            row = dict(zip(header, vals))
            rows[row["path"]] = row
    return rows


def cmd_diff(args):
    for m in (args.a, args.b):
        if not os.path.isfile(m):
            sys.exit(f"[-] manifest not found: {m} (did the extract step for it succeed?)")
    a, b = load_manifest(args.a), load_manifest(args.b)
    added = sorted(b.keys() - a.keys())
    removed = sorted(a.keys() - b.keys())
    changed = []
    for p in sorted(a.keys() & b.keys()):
        ra, rb = a[p], b[p]
        why = []
        if ra["type"] != rb["type"]:
            why.append(f"type {ra['type']}->{rb['type']}")
        elif ra["type"] == "f" and ra["sha256"] != rb["sha256"]:
            why.append(f"content ({int(ra['size']):,} -> {int(rb['size']):,} bytes)")
        elif ra["type"] == "l" and ra["target"] != rb["target"]:
            why.append(f"target {ra['target']} -> {rb['target']}")
        if not args.content_only:
            if ra["mode"] != rb["mode"]:
                why.append(f"mode {ra['mode']}->{rb['mode']}")
            if (ra["uid"], ra["gid"]) != (rb["uid"], rb["gid"]):
                why.append(f"owner {ra['uid']}:{ra['gid']}->{rb['uid']}:{rb['gid']}")
        if why:
            changed.append((p, why))

    def kind(row):
        return {"f": "", "d": "/", "l": " -> " + row["target"]}.get(row["type"], f" [{row['type']}]")

    print(f"# A: {args.a}\n# B: {args.b}\n")
    print(f"## Added in B ({len(added)})")
    for p in added:
        print(f"+ {p}{kind(b[p])}")
    print(f"\n## Removed in B ({len(removed)})")
    for p in removed:
        print(f"- {p}{kind(a[p])}")
    print(f"\n## Changed ({len(changed)})")
    for p, why in changed:
        print(f"~ {p}  [{', '.join(why)}]")
    print(f"\n# {len(added)} added, {len(removed)} removed, {len(changed)} changed")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("extract", help="unpack a rootfs image")
    e.add_argument("image")
    e.add_argument("-o", "--outdir", required=True)
    e.add_argument("--merge", action="store_true",
                   help="unpack nested archives into the same root, as init does")
    e.add_argument("--depth", type=int, default=3, help="max nesting depth (default 3)")
    e.add_argument("--keep", action="store_true", help="keep decompressed layers")
    d = sub.add_parser("diff", help="compare two manifest.tsv files")
    d.add_argument("a")
    d.add_argument("b")
    d.add_argument("--content-only", action="store_true",
                   help="ignore mode and owner changes")
    args = ap.parse_args()
    sys.exit(cmd_extract(args) if args.cmd == "extract" else cmd_diff(args))


if __name__ == "__main__":
    main()
