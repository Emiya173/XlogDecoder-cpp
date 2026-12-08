# XlogDecoder-cpp

A C++26 command-line tool that decodes Mars Xlog files into plain-text logs.

## Dependencies

- Xmake and Clang with C++26 support
- micro-ecc, included as a Git submodule
- zlib and zstd, managed by Xmake

## Build

```bash
git clone --recurse-submodules https://github.com/Emiya173/XlogDecoder-cpp.git
cd XlogDecoder-cpp
xmake
```

To decode encrypted logs, set `PRIV_KEY` in [`src/main.cpp`](src/main.cpp) to the 64-character hexadecimal secp256k1 private key that matches the public key configured in the application that wrote the logs. Then rebuild with `xmake`. For unencrypted logs, leave `PRIV_KEY` empty.

## Usage

Xmake builds an executable named `main` under `build/<platform>/<architecture>/<mode>/`. Rename it to `xlog` and place it on your `PATH` to run the examples below.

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
