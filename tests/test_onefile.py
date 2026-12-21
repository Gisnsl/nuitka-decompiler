"""Onefile payload parsing/unpacking tests (unittest, stdlib only)."""

import binascii
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from nuitka_decompiler import onefile  # noqa: E402


def build_payload(files, compress=False, checksums=True, magic=False,
                  encoding="utf-8"):
    """Build a payload in the documented format.

    ``files`` is a list of (name, content) or (name, None, link_target)
    for symlinks.  Returns payload bytes including the trailing size.
    """
    toc = bytearray()
    body = bytearray()
    for index, entry in enumerate(files):
        name, content = entry[0], entry[1]
        link_target = entry[2] if len(entry) > 2 else None
        flags = 0
        if link_target is not None:
            flags |= 2
            content = b""
        if name.endswith(".bin"):
            flags |= 1
        if index == len(files) - 1:
            flags |= 4
        if checksums:
            crc = (binascii.crc32(content) & 0xFFFFFFFF) or 1
            toc += struct.pack("<IIQ", flags, crc, len(content))
        else:
            toc += struct.pack("<IQ", flags, len(content))
        toc += (name + "\x00").encode(encoding)
        if link_target is not None:
            toc += (link_target + "\x00").encode(encoding)
        body += content
    if compress:
        import zstandard

        body = zstandard.ZstdCompressor().compress(bytes(body))
    header = (b"KAYKAY!" if magic else b"") + struct.pack("<QQ", len(toc), len(body))
    payload = header + bytes(toc) + bytes(body)
    return payload + struct.pack("<Q", len(payload))


FILES = [
    ("sample_app.bin", b"\x7fELF-fake-main" * 10),
    ("lib/helper.so", b"helper-bytes" * 20),
    ("data/config.txt", "مرحباً".encode("utf-8")),
]


class TestParseOnefile(unittest.TestCase):
    def test_overlay_uncompressed(self):
        data = b"FAKE-EXE-IMAGE" * 100 + build_payload(FILES)
        result = onefile.parse_onefile(data)
        self.assertTrue(result["found"])
        self.assertEqual(result["method"], "overlay_trailer")
        self.assertIsNone(result["compression"])
        self.assertEqual(
            [f["name"] for f in result["files"]],
            ["sample_app.bin", "lib/helper.so", "data/config.txt"],
        )
        self.assertEqual(
            [f["size"] for f in result["files"]], [len(c) for _, c in FILES]
        )
        self.assertTrue(result["files"][0]["executable"])
        # Uncompressed entries point straight into the input data.
        first = result["files"][0]
        self.assertEqual(
            data[first["data_offset"] : first["data_offset"] + first["size"]],
            FILES[0][1],
        )

    def test_overlay_zstd_compressed(self):
        try:
            import zstandard  # noqa: F401
        except ImportError:
            self.skipTest("zstandard not available")
        data = b"EXE" * 500 + build_payload(FILES, compress=True)
        result = onefile.parse_onefile(data)
        self.assertTrue(result["found"])
        self.assertEqual(result["compression"], "zstd")
        self.assertEqual(len(result["files"]), 3)
        with tempfile.TemporaryDirectory() as tmp:
            unpacked = onefile.unpack_onefile(data, tmp)
            self.assertEqual(unpacked["errors"], [])
            self.assertEqual(len(unpacked["written"]), 3)
            self.assertEqual(
                Path(tmp, "lib/helper.so").read_bytes(), FILES[1][1]
            )
            self.assertEqual(
                Path(tmp, "data/config.txt").read_bytes(), FILES[2][1]
            )
            if os.name == "posix":
                mode = os.stat(Path(tmp, "sample_app.bin")).st_mode
                self.assertTrue(mode & 0o100)

    def test_no_checksums_and_debug_magic(self):
        data = b"EXE" * 10 + build_payload(FILES, checksums=False, magic=True)
        result = onefile.parse_onefile(data)
        self.assertTrue(result["found"])
        self.assertEqual(result["entry_format"], "no_crc32")
        self.assertEqual(len(result["files"]), 3)

    def test_utf16_names(self):
        data = b"EXE" * 10 + build_payload(FILES, encoding="utf-16le")
        result = onefile.parse_onefile(data)
        self.assertTrue(result["found"])
        self.assertEqual(result["name_encoding"], "utf-16le")
        self.assertEqual(result["files"][1]["name"], "lib/helper.so")

    def test_embedded_payload_scan(self):
        payload = build_payload(FILES)
        data = b"\x00" * 4096 + payload + b"\x00" * 4096
        result = onefile.parse_onefile(data)
        self.assertTrue(result["found"])
        self.assertEqual(result["payload_offset"], 4096)
        self.assertEqual(len(result["files"]), 3)

    def test_not_onefile(self):
        result = onefile.parse_onefile(b"just some text" * 100)
        self.assertFalse(result["found"])
        self.assertIsNone(result["payload_offset"])
        self.assertEqual(result["files"], [])
        self.assertEqual(result["errors"], ["onefile_payload_not_found"])
        result = onefile.unpack_onefile(b"", tempfile.mkdtemp())
        self.assertFalse(result["found"])
        self.assertEqual(result["written"], [])


class TestUnpackSafety(unittest.TestCase):
    def test_path_traversal_refused(self):
        files = [("../evil.txt", b"evil"), ("good.txt", b"good")]
        data = b"EXE" + build_payload(files)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            result = onefile.unpack_onefile(data, out)
            self.assertEqual(len(result["written"]), 1)
            self.assertTrue(
                any("unsafe_path_refused" in e for e in result["errors"])
            )
            self.assertFalse((Path(tmp) / "evil.txt").exists())
            self.assertEqual((out / "good.txt").read_bytes(), b"good")

    def test_absolute_path_refused(self):
        files = [("/tmp/evil.txt", b"evil")]
        data = b"EXE" + build_payload(files)
        with tempfile.TemporaryDirectory() as tmp:
            result = onefile.unpack_onefile(data, tmp)
            self.assertEqual(result["written"], [])
            self.assertTrue(result["errors"])

    def test_symlink_skipped(self):
        files = [("real.txt", b"data"), ("link.txt", None, "real.txt")]
        data = b"EXE" + build_payload(files)
        result = onefile.parse_onefile(data)
        self.assertTrue(result["files"][1]["symlink"])
        self.assertEqual(result["files"][1]["link_target"], "real.txt")
        with tempfile.TemporaryDirectory() as tmp:
            unpacked = onefile.unpack_onefile(data, tmp)
            self.assertEqual(len(unpacked["written"]), 1)
            self.assertTrue(
                any("symlink_skipped" in e for e in unpacked["errors"])
            )
            self.assertFalse(os.path.lexists(Path(tmp) / "link.txt"))

    def test_crc_mismatch_refused(self):
        payload = bytearray(build_payload(FILES))
        payload[-20] ^= 0xFF  # corrupt last file's content byte region
        data = b"EXE" + bytes(payload)
        with tempfile.TemporaryDirectory() as tmp:
            result = onefile.unpack_onefile(data, tmp)
            self.assertTrue(
                any("crc32_mismatch" in e for e in result["errors"]),
                result["errors"],
            )
            self.assertLess(len(result["written"]), 3)

    def test_size_limit(self):
        data = b"EXE" + build_payload(FILES)
        with tempfile.TemporaryDirectory() as tmp:
            result = onefile.unpack_onefile(data, tmp, max_total_size=10)
            self.assertEqual(result["written"], [])
            self.assertTrue(
                any("unpacked_size_limit" in e for e in result["errors"])
            )


if __name__ == "__main__":
    unittest.main()
