"""Run with python3 tests/test_cli.py /path/to/xlog."""

import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path


BINARY = Path(sys.argv.pop(1)).resolve()
TEXT = b"Mars log sample\n"
ZSTD = bytes.fromhex("28b52ffd04588100004d617273206c6f672073616d706c650a3a576ef0")
# For the test scalar 2 and peer point G, the shared secret is (2G).x.
GENERATOR = bytes.fromhex(
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
)


def tea_encrypt(data, shared_x):
    a, b, c, d = struct.unpack_from("<4I", shared_x)
    output = bytearray(data)
    for offset in range(0, len(data) - 7, 8):
        left, right = struct.unpack_from("<2I", data, offset)
        total = 0
        for _ in range(16):
            total = (total + 0x9E3779B9) & 0xFFFFFFFF
            left = (left + (((right << 4) + a) ^ (right + total) ^ ((right >> 5) + b))) & 0xFFFFFFFF
            right = (right + (((left << 4) + c) ^ (left + total) ^ ((left >> 5) + d))) & 0xFFFFFFFF
        struct.pack_into("<2I", output, offset, left, right)
    return output


SHARED_X = bytes.fromhex("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")


def record(kind, shared_x=SHARED_X):
    compressor = zlib.compressobj(wbits=-15)
    raw = compressor.compress(TEXT) + compressor.flush(zlib.Z_SYNC_FLUSH)
    payload = TEXT
    if kind in (2, 4, 5, 7, 9):
        payload = raw
    elif kind in (12, 13):
        payload = ZSTD
    if kind in (7, 12):
        payload = tea_encrypt(payload, shared_x)
    if kind <= 5:
        mask = 0xCC ^ kind ^ (len(payload) if kind <= 2 else 1)
        payload = bytes(byte ^ mask for byte in payload)
        if kind == 5:
            chunks = (payload[:3], payload[3:])
            payload = b"".join(struct.pack("<H", len(part)) + part for part in chunks)
    seq = b"" if kind <= 2 else struct.pack("<HBB", 1, 0, 0)
    public = GENERATOR if kind >= 6 else b""
    return bytes([kind]) + seq + struct.pack("<I", len(payload)) + public + payload + b"\0"


class DecoderCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def invoke(self, *args, ok=True):
        result = subprocess.run([BINARY, *args], cwd=self.root, capture_output=True)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def test_all_formats_and_key_sources(self):
        (self.root / "in.xlog").write_bytes(b"".join(record(i) for i in range(1, 14)))
        key = f"{2:064x}"
        config = self.root / "xlog.conf"
        config.write_text(f"# test scalar\nprivate_key = {key}\n")
        self.invoke("--config", config, "in.xlog", "out")
        self.assertEqual((self.root / "out").read_bytes(), TEXT * 13)
        config.write_text(f"private_key={3:064x}\n")
        self.invoke("--private-key", key, "--config", config, "in.xlog")
        self.assertEqual((self.root / "in.xlog.log").read_bytes(), TEXT * 13)
        self.invoke("in.xlog", "out", ok=False)
        self.assertEqual((self.root / "out").read_bytes(), TEXT * 13)

    def test_boundary_scalars(self):
        (self.root / "in.xlog").write_bytes(record(7, GENERATOR[:32]))
        order = int("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
        for scalar in (1, order - 1):
            self.invoke("--private-key", f"{scalar:064x}", "in.xlog", "out")
            self.assertEqual((self.root / "out").read_bytes(), TEXT)

    def test_directory(self):
        logs = self.root / "logs"
        logs.mkdir()
        (logs / "nested").mkdir()
        for path in (logs / "a.xlog", logs / "b.xlog", logs / "nested/c.xlog",
                     self.root / "d.xlog"):
            path.write_bytes(record(9))
        self.invoke("logs/")
        self.invoke()
        for path in ("logs/a", "logs/b", "d"):
            self.assertEqual((self.root / (path + ".xlog.log")).read_bytes(), TEXT)
        self.assertFalse((logs / "nested/c.xlog.log").exists())

    def test_directory_finishes_other_files_after_error(self):
        (self.root / "encrypted.xlog").write_bytes(record(7))
        (self.root / "encrypted.xlog.log").write_bytes(b"previous output")
        for i in range(16):
            (self.root / f"{i}.xlog").write_bytes(record(9))
        result = self.invoke(".", ok=False)
        self.assertIn(b"encrypted.xlog", result.stderr)
        self.assertEqual((self.root / "encrypted.xlog.log").read_bytes(), b"previous output")
        for i in range(16):
            self.assertEqual((self.root / f"{i}.xlog.log").read_bytes(), TEXT)

    def test_bad_options(self):
        for key in ("0" * 64, "f" * 64, "1" * 63, "zz" * 32):
            result = self.invoke("--private-key", key, ok=False)
            self.assertNotIn(key.encode(), result.stderr)
        self.invoke("--config", "missing.conf", ok=False)
        (self.root / "bad.conf").write_text("private_key = invalid\n")
        self.invoke("--config", "bad.conf", ok=False)
        self.invoke("--private-key", ok=False)
        self.invoke("a", "b", "c", ok=False)
        self.invoke("--help")


if __name__ == "__main__":
    unittest.main()
