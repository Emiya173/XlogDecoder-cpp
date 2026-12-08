# XlogDecoder-cpp

A C++26 command-line tool that decodes Mars Xlog files into plain-text logs.

## Releases

Choose the archive for your operating system and CPU from [GitHub Releases](https://github.com/Emiya173/XlogDecoder-cpp/releases).

| Operating system | Architecture | Archive |
| --- | --- | --- |
| Linux (static musl) | amd64, arm64, riscv64 | `xlog-linux-<arch>-musl.tar.gz` |
| Windows (UCRT) | amd64 | `xlog-windows-amd64.zip` |
| macOS 26 or later | arm64 (Apple silicon) | `xlog-darwin-arm64.tar.gz` |

Each archive includes the executable, README, and licenses. `SHA256SUMS` lists the SHA-256 digest for each archive.

Pushing a version tag such as `v1.2.3` triggers the release workflow. Each
target must build and pass the CLI tests before publication. Tags such as
`v1.2.3-rc.1` produce prereleases. To test the matrix before tagging, run
**Multi-architecture release** manually from the Actions tab and download the
archives from that run.

## Dependencies

- Xmake and a C++26-capable compiler and standard library (tested with GCC 16.2 and libstdc++)
- micro-ecc, included as a Git submodule
- zlib and zstd, managed by Xmake
- NVIDIA stdexec, pinned and fetched by Xmake for all targets.

## Build

```bash
git clone --recurse-submodules https://github.com/Emiya173/XlogDecoder-cpp.git
cd XlogDecoder-cpp
xmake
```

### Linux with musl

On Alpine Linux, install Xmake, a C++26 compiler, and the development packages
for zlib and zstd. Build against the installed libraries with these commands.

```bash
xmake f --system_deps=y
xmake
```

To cross-compile a static x86_64 binary, use a musl C/C++ toolchain with
musl-built `libz.a`, `libzstd.a`, and their headers in its search paths.
Set the bin directory and prefix to match your toolchain.

```bash
xmake f -p cross -a x86_64 --bin=/opt/musl/bin --cross=x86_64-linux-musl- --system_deps=y --ldflags=-static
xmake
```

## Usage

Place the built `xlog` executable from `build/<platform>/<architecture>/<mode>/` on your `PATH`.

```bash
# Decode one file to logs/app.xlog.log
xlog logs/app.xlog

# Decode one file to a custom output path
xlog logs/app.xlog logs/decoded.log

# Decode the .xlog files directly inside logs/
xlog logs/

# Decode the .xlog files directly inside the current directory
xlog
```

Directory mode scans for files ending in `.xlog` and writes a `.xlog.log` file alongside each decoded input. Existing output files at the same paths are overwritten.

### Encrypted logs

Supply the secp256k1 private key that matches the public key used by the
application writing the logs. Unencrypted logs can be decoded without a key.

```bash
xlog --config xlog.conf logs/
xlog --private-key "$XLOG_KEY" logs/app.xlog
```

Create `xlog.conf` with the following setting, replacing the placeholder with
your 64-digit hexadecimal key. Blank lines and lines beginning with `#` are
allowed. Configuration is loaded only when `--config` is supplied. If both
options are given, `--private-key` overrides the key in the configuration file.
Use a config file with restricted read permissions to keep the key out of the
process argument list.

```ini
private_key = <64 hexadecimal digits>
```

## Architecture

The CLI resolves the input paths and optional private key once per invocation.
Directory mode uses NVIDIA stdexec to schedule a parallel batch on a fixed-size
thread pool. A single `stdexec::sync_wait` joins the batch before reporting file errors. Within each file,
the decoder reads records in order so it can report gaps in their sequence numbers.

| Module | Responsibility |
| --- | --- |
| [options.cpp](src/options.cpp) | Parses command-line arguments, reads the configuration file, and validates the private key. |
| [files.cpp](src/files.cpp) | Reads input files, schedules directory entries on the thread pool, and writes each decoded buffer to disk. |
| [decoder.cpp](src/decoder.cpp) | Finds record boundaries, checks payload lengths, and selects the decoding steps for each record format. |
| [crypto.cpp](src/crypto.cpp) | Uses the record's public key and the configured private key to derive a shared secret with micro-ecc, then decrypts TEA blocks. |
| [compression.cpp](src/compression.cpp) | Expands raw DEFLATE and Zstandard payloads with zlib and zstd. |

The record decoder accepts a read-only byte span and an optional key. To add a
record format, extend the format handling in `decoder.cpp` and add a sample to
[the CLI regression tests](tests/test_cli.py).
