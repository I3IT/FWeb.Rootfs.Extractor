# FWeb.Rootfs.Extractor

`fwextract.py` unpacks a FortiWeb `rootfs.gz` into a plain directory tree. It
can also compare two extracted releases, which helps with patch diffing.

It is a single Python 3 script that uses only the standard library. It does not
need root, `mount`, `cpio`, `debugfs` or loop devices, so it runs as a normal
user, including under WSL.

## Tested with

| Product  | Version | Image       |
|----------|---------|-------------|
| FortiWeb | 7.2.12  | `rootfs.gz` |
| FortiWeb | 7.2.13  | `rootfs.gz` |

Other FortiWeb releases, and other Fortinet products that use the same
`rootfs.gz` layout, should work but have not been tested. See
[Encrypted images](#encrypted-images) for builds where the rootfs is encrypted.

## Requirements

- Python 3.7 or later. Only the standard library is used.
- The `rootfs.gz` file itself. The script does not open firmware `.out`
  bundles or VM disk images, so copy `rootfs.gz` out of the image first.

## Usage

### Extract

```sh
python3 -I fwextract.py extract rootfs.gz -o out/7.2.12
```

| Option          | Meaning                                                                 |
|-----------------|-------------------------------------------------------------------------|
| `-o, --outdir`  | Output directory (required). `OUTDIR/root` must be empty or missing.    |
| `--merge`       | Unpack nested archives into the same root, as init does at boot.        |
| `--depth N`     | How deep to look for nested archives (default 3).                       |
| `--keep`        | Keep the intermediate decompressed layers in `OUTDIR/_work`.            |

Output:

```
out/7.2.12/
├── root/           extracted filesystem
└── manifest.tsv    one row per entry, with the original metadata
```

The `-I` flag runs Python in isolated mode, so it ignores `PYTHON*` environment
variables and does not import modules from the current directory. Use it when
you run the script near untrusted firmware files.

### Diff two releases

```sh
python3 -I fwextract.py extract 7.2.12/rootfs.gz -o out/7.2.12 --merge
python3 -I fwextract.py extract 7.2.13/rootfs.gz -o out/7.2.13 --merge
python3 -I fwextract.py diff out/7.2.12/manifest.tsv out/7.2.13/manifest.tsv --content-only > diff.txt
```

`diff` compares the two manifests, so it does not read the extracted files
again. The report has three sections:

```
## Added in B (n)       + /path
## Removed in B (n)     - /path
## Changed (n)          ~ /path  [content (1,234 -> 1,240 bytes), mode 0755->0750]
```

A change is a different content hash, file type or symlink target. Mode and
owner changes are included too, unless you pass `--content-only`.

## How it works

1. **Peel compression layers.** The script detects gzip, xz and bzip2 by their
   magic bytes and decompresses them repeatedly until it finds an archive.
   It reads every gzip member and leaves any trailing data alone, such as an
   appended signature or padding, and reports its size and first bytes.
2. **Unpack the container.** It supports cpio (`newc`/`crc`), tar and ext2/3/4
   filesystem images, all parsed in Python. The ext reader handles extents,
   block maps, sparse files and inline data.
3. **Unpack nested archives.** FortiWeb ships parts of the filesystem as
   archives inside the rootfs, such as `bin.tar.xz`. Every extracted file is
   checked, and archives are unpacked to `NAME.d/` next to the archive. With
   `--merge` they are unpacked into the root, which matches the tree the
   appliance sees at runtime.
4. **Create symlinks last.** It creates symlinks only after every file is
   written. Each target is rewritten relative to `OUTDIR/root`, so a link to
   `/bin/sh` points at `OUTDIR/root/bin/sh` and never at the host.
5. **Write the manifest.** `manifest.tsv` records each entry's original
   metadata, because the files on disk keep only what is safe to apply.

### Manifest columns

| Column   | Content                                                              |
|----------|----------------------------------------------------------------------|
| `path`   | Absolute path inside the image                                       |
| `type`   | `f` file, `d` dir, `l` symlink, `c`/`b` char/block device, `p` FIFO, `s` socket |
| `mode`   | Original permission bits in octal, including setuid and setgid       |
| `uid`, `gid` | Original owner                                                   |
| `size`   | Size in bytes                                                        |
| `sha256` | Content hash, for regular files                                      |
| `target` | Symlink target, `hardlink:/path`, or `major,minor` for devices       |
| `src`    | Archive the entry came from: the image, or a nested archive's path   |

## Safety

Firmware images are untrusted input, so the script takes these precautions:

- Member paths are normalised, and entries that contain `..` are refused.
- Files are opened with `O_NOFOLLOW`, so a symlink cannot redirect a write.
- Device nodes, FIFOs and sockets are recorded in the manifest but not created.
- setuid, setgid and sticky bits are not applied to the extracted files.
- Symlinks are created last and always resolve inside `OUTDIR/root`.

## Exit codes

| Code | Meaning                                                              |
|------|----------------------------------------------------------------------|
| 0    | Success (warnings, if any, are printed at the end)                   |
| 1    | Extraction failed, or bad input (missing file or manifest, non-empty output directory) |
| 2    | The layer looks encrypted, so nothing was extracted. Command-line syntax errors also exit with 2. |
| 3    | Unknown or unsupported format. A hint for an external tool is printed where one exists. |

## Encrypted images

If a layer has no known header and its entropy is about 8 bits per byte, the
script reports it as probably encrypted and stops with exit code 2. Recent
FortiOS and FortiManager builds encrypt `rootfs.gz`, and the kernel decrypts it
at boot. This script does not decrypt images.

## Limitations

- zstd and lz4 layers are detected but not decompressed. Decompress them with
  the `zstd` or `lz4` tool, then run the script on the result.
- squashfs and old-style (`odc`) cpio are detected only. The script prints the
  `unsquashfs` or `cpio` command to use.
- The ext reader does not support the `compression`, `meta_bg`, `dirdata` or
  external journal features, or inline data stored in xattrs. If ext parsing
  fails, the script keeps the decompressed image and prints a `debugfs`
  command to use instead.

## Disclaimer

This project is not affiliated with or endorsed by Fortinet. It is meant for
security research and interoperability on firmware you are entitled to use.
FortiWeb is a trademark of Fortinet, Inc.

## License

[MIT](LICENSE)
