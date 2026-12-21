"""Architecture / container-format tests.

Real cross fixtures (built by tools/build_cross_fixtures.py into
fixtures/build/cross/) are used when present; synthetic malformed
inputs always run and must degrade without hanging or crashing.
"""

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from nuitka_decompiler.armdecode import (  # noqa: E402
    decode_aarch64, decode_arm32, lift_arch_functions)
from nuitka_decompiler.detect import canonical_arch, detect_format  # noqa: E402
from nuitka_decompiler.native import analyze_native  # noqa: E402
from nuitka_decompiler.pe import analyze_pe  # noqa: E402
from nuitka_decompiler.x86decode import decode as x86_decode  # noqa: E402

CROSS = ROOT / "fixtures" / "build" / "cross"


def load(name):
    path = CROSS / name
    if not path.exists():
        raise unittest.SkipTest("cross fixture not built: %s" % name)
    data = path.read_bytes()
    fmt = detect_format(data, str(path))
    return path, data, fmt, analyze_native(str(path), data, fmt)


class CanonicalArchTest(unittest.TestCase):
    def test_canonical_names(self):
        self.assertEqual(canonical_arch("arm64"), "aarch64")
        self.assertEqual(canonical_arch("armv7"), "arm32")
        self.assertEqual(canonical_arch("arm"), "arm32")
        self.assertEqual(canonical_arch("x86"), "x86")
        self.assertEqual(canonical_arch("x86_64"), "x86_64")


class AArch64DecodeTest(unittest.TestCase):
    def test_bl_adrp_ldr_blr_ret(self):
        # adrp x8, 0x2000 ; ldr x8, [x8, #0x40] ; blr x8 ; ret
        # bl +0x100
        code = struct.pack(
            "<IIIII",
            0x90000008,          # adrp x8, page of pc (addr 0x1000)
            0xF9402108,          # ldr x8, [x8, #0x40]
            0xD63F0100,          # blr x8
            0xD65F03C0,          # ret
            0x94000040,          # bl +0x100
        )
        insns = decode_aarch64(code, 0x1000)
        self.assertEqual([i.mnemonic for i in insns],
                         ["adrp", "ldr", "blr", "ret", "bl"])
        self.assertEqual(insns[0].operands[1]["value"], 0x1000)
        self.assertEqual(insns[4].operands[0]["value"], 0x1000 + 16 + 0x100)

    def test_unknown_words_sweep_terminates(self):
        insns = decode_aarch64(b"\xff" * 4096, 0)
        self.assertEqual(len(insns), 1024)
        self.assertTrue(all(i.size == 4 for i in insns))


class Arm32DecodeTest(unittest.TestCase):
    def test_arm_state_bl_and_literal(self):
        # ldr r1, [pc, #0] ; bl +8 ; bx lr
        code = struct.pack("<III", 0xE59F1000, 0xEB000000, 0xE12FFF1E)
        insns = decode_arm32(code, 0x1000)
        self.assertEqual([i.mnemonic for i in insns],
                         ["ldr", "bl", "bx"])
        self.assertEqual(insns[0].operands[1]["target"], 0x1008)
        self.assertEqual(insns[1].operands[0]["value"], 0x100C)

    def test_thumb_bl_push_pop(self):
        # push {r4, lr}; bl +0x10; pop {r4, pc}
        code = struct.pack("<HHHH", 0xB510, 0xF000, 0xF808, 0xBD10)
        insns = decode_arm32(code, 0x1000, thumb=True)
        self.assertEqual([i.mnemonic for i in insns],
                         ["push", "bl", "pop"])
        self.assertEqual(insns[1].operands[0]["value"], 0x1000 + 6 + 0x10)
        self.assertIn("pc", insns[2].operands[0]["value"])

    def test_thumb_garbage_terminates(self):
        insns = decode_arm32(b"\xff" * 2048, 0, thumb=True)
        self.assertTrue(insns)
        self.assertLessEqual(sum(i.size for i in insns), 2048 + 2)


class X86Decode32Test(unittest.TestCase):
    def test_32bit_call_iat_and_inc(self):
        code = bytes.fromhex(
            "55"                # push ebp
            "89e5"              # mov ebp, esp
            "ff1500200010"      # call *0x10002000
            "a100300010"        # mov eax, [0x10003000]
            "41"                # inc ecx (REX in 64-bit mode)
            "c3")               # ret
        insns = x86_decode(code, 0x10001000, bits=32)
        self.assertEqual([i.mnemonic for i in insns],
                         ["push", "mov", "call", "mov", "inc", "ret"])
        self.assertEqual(insns[2].operands[0]["rip_target"], 0x10002000)
        self.assertEqual(insns[0].operands[0]["name"], "ebp")

    def test_64bit_default_unchanged(self):
        code = bytes.fromhex("554889e5ff1500000000c3")
        insns = x86_decode(code, 0x1000)
        self.assertEqual(insns[0].operands[0]["name"], "rbp")
        self.assertEqual(insns[2].mnemonic, "call")


class RealElfCrossTest(unittest.TestCase):
    def test_aarch64_nuitka_module(self):
        _p, data, fmt, nat = load("sample_app.aarch64.so")
        self.assertEqual((fmt["format"], fmt["arch_canonical"],
                          fmt["bits"]), ("ELF", "aarch64", 64))
        self.assertTrue(fmt["is_nuitka"])
        self.assertIn("PyInit_sample_app", nat["exports"])
        self.assertGreater(len(nat["functions"]), 1000)
        self.assertGreater(len(nat["plt"]), 100)
        self.assertEqual(nat["constants_blob"]["method"], "symbol")
        lift = lift_arch_functions("x", data, fmt, nat)
        calls = [e["target"] for f in lift["functions"]
                 for e in f["events"] if e["kind"] == "call"]
        named = [c for c in calls if c and not c.startswith("sub_")]
        # -O2 -fvisibility=hidden cross build (release shape): measured 0.78
        self.assertGreater(len(named) / max(len(calls), 1), 0.75)
        self.assertTrue(any(c.startswith("Py") for c in named))

    def test_armv7_android_nuitka_module(self):
        _p, data, fmt, nat = load("sample_app.armv7-android.so")
        self.assertEqual((fmt["format"], fmt["arch_canonical"],
                          fmt["bits"]), ("ELF", "arm32", 32))
        self.assertTrue(fmt["is_nuitka"])
        self.assertIn("PyInit_sample_app", nat["exports"])
        self.assertGreater(len(nat["plt"]), 100)
        lift = lift_arch_functions("x", data, fmt, nat)
        calls = [e["target"] for f in lift["functions"]
                 for e in f["events"] if e["kind"] == "call"]
        named = [c for c in calls if c and not c.startswith("sub_")]
        # -O2 -fvisibility=hidden cross build (release shape): measured 0.78
        self.assertGreater(len(named) / max(len(calls), 1), 0.75)

    def test_i686_android_nuitka_module(self):
        _p, _d, fmt, nat = load("sample_app.i686-android.so")
        self.assertEqual((fmt["format"], fmt["arch_canonical"],
                          fmt["bits"]), ("ELF", "x86", 32))
        self.assertTrue(fmt["is_nuitka"])
        self.assertIn("PyInit_sample_app", nat["exports"])
        self.assertGreater(len(nat["functions"]), 1000)
        self.assertEqual(nat["constants_blob"]["method"], "symbol")

    def test_aarch64_stripped_and_no_sections(self):
        for name in ("sample_app.aarch64.stripped.so",
                     "sample_app.aarch64.no-sections.so"):
            _p, data, fmt, nat = load(name)
            self.assertTrue(fmt["is_nuitka"], name)
            self.assertIn("PyInit_sample_app", nat["exports"], name)
            # -O2 hidden build discovers 230 in no-sections (measured)
            self.assertGreater(len(nat["functions"]), 200, name)
            self.assertIsNotNone(nat["constants_blob"], name)
            lift = lift_arch_functions("x", data, fmt, nat)
            if "no-sections" in name:
                # -O2 hidden + no sections: only PyInit is discoverable
                # (measured 1); the rest are PLT stubs. Named limit.
                self.assertGreaterEqual(len(lift["functions"]), 1, name)
            else:
                self.assertGreater(len(lift["functions"]), 100, name)

    def test_runnable_probes_detect(self):
        for name, arch, bits in (("probe-aarch64", "aarch64", 64),
                                 ("probe-arm32", "arm32", 32),
                                 ("probe-x86", "x86", 32),
                                 ("probe-x86_64", "x86_64", 64)):
            _p, _d, fmt, nat = load(name)
            self.assertEqual(fmt["format"], "ELF", name)
            self.assertEqual(fmt["arch_canonical"], arch, name)
            self.assertEqual(fmt["bits"], bits, name)
            values = [s["value"] for s in nat["strings"]]
            self.assertTrue(any("hello from the runnable probe" in v
                                for v in values), name)
            self.assertTrue(any("مرحبا" in v for v in values), name)


class RealPeCrossTest(unittest.TestCase):
    CASES = (
        ("sample_app.cp312-win_amd64.pyd", "x86_64", 64),
        ("sample_app.cp312-win32.pyd", "x86", 32),
        ("sample_app.cp312-win_arm64.pyd", "aarch64", 64),
        ("sample_app.cp312-win_arm.pyd", "arm32", 32),
    )

    def test_pe_all_arches(self):
        for name, arch, bits in self.CASES:
            _p, data, fmt, nat = load(name)
            self.assertEqual(fmt["format"], "PE", name)
            self.assertEqual(fmt["arch_canonical"], arch, name)
            self.assertEqual(fmt["bits"], bits, name)
            self.assertEqual(fmt["python_version"], "3.12", name)
            self.assertIn("PyInit_sample_app", nat["exports"], name)
            self.assertIn("PyNumber_Add", nat["imports"], name)
            self.assertIn("python312.dll", nat["import_dlls"], name)
            self.assertTrue(nat["iat"], name)
            self.assertTrue(nat["relocations"], name)
            self.assertIsNotNone(nat["constants_blob"], name)
            # .pdata sizes must be sane on ARM too (packed entries).
            for f in nat["functions"]:
                self.assertLess(f["size"], 0x10000, (name, f))

    def test_pe_resource_blob_candidate(self):
        _p, data, _fmt, nat = load("sample_app.cp312-win_amd64.pyd")
        self.assertTrue(any(r["type"] == "RT_RCDATA"
                            for r in nat["resources"]))
        self.assertEqual(nat["constants_blob"]["method"], "pe-resource")
        off = nat["constants_blob"]["offset"]
        self.assertEqual(data[off:off + 10], b".bytecode\x00")

    def test_pe_arm_lift_resolves_iat(self):
        for name in ("sample_app.cp312-win_arm64.pyd",
                     "sample_app.cp312-win_arm.pyd"):
            _p, data, fmt, nat = load(name)
            lift = lift_arch_functions("x", data, fmt, nat)
            calls = [e["target"] for f in lift["functions"]
                     for e in f["events"] if e["kind"] == "call"]
            self.assertIn("PyNumber_Add", calls, name)


class RealMachOCrossTest(unittest.TestCase):
    def test_macho_dylibs(self):
        for name, arch in (("sample_app.arm64.dylib", "aarch64"),
                           ("sample_app.x86_64.dylib", "x86_64")):
            _p, _d, fmt, nat = load(name)
            self.assertEqual(fmt["format"], "Mach-O", name)
            self.assertEqual(fmt["arch_canonical"], arch, name)
            self.assertIn("PyInit_sample_app", nat["exports"], name)
            self.assertIn("PyNumber_Add", nat["imports"], name)
            self.assertTrue(nat["plt"], name)   # __stubs via indirect
            self.assertTrue(nat["iat"], name)   # __got / la_symbol_ptr
            self.assertIsNotNone(nat["constants_blob"], name)
            # constant_bin_data is data, never a function.
            self.assertNotIn("constant_bin_data",
                             [f["name"] for f in nat["functions"]], name)

    def test_macho_fat_slices(self):
        _p, _d, fmt, nat = load("sample_app.fat.dylib")
        self.assertEqual(fmt["format"], "Mach-O")
        arches = {s["arch_canonical"] for s in fmt["slices"]}
        self.assertEqual(arches, {"aarch64", "x86_64"})
        self.assertIn("PyInit_sample_app", nat["exports"])
        # Slice endianness, not the big-endian fat header's.
        self.assertEqual(fmt["endian"], "little")
        self.assertIsNotNone(nat["constants_blob"])


class MalformedInputTest(unittest.TestCase):
    BLOBS = [
        b"", b"\x7fELF", b"\x7fELF\x02\x01" + b"\xff" * 200,
        b"\x7fELF\x01\x01" + b"\x28\x00" + b"\xff" * 200,
        b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40)
        + b"PE\x00\x00" + b"\xff" * 200,
        b"MZ" + b"\xff" * 500,
        b"\xcf\xfa\xed\xfe" + b"\xff" * 200,
        b"\xce\xfa\xed\xfe" + b"\xff" * 200,
        b"\xca\xfe\xba\xbe" + struct.pack(">I", 0xFFFFFFFF)
        + b"\xff" * 200,
        b"\xca\xfe\xba\xbf" + b"\xff" * 200,
    ]

    def test_malformed_never_crashes(self):
        for blob in self.BLOBS:
            fmt = detect_format(blob, "x.bin")
            nat = analyze_native("x.bin", blob, fmt)
            self.assertIn("functions", nat)
            self.assertIn("constants_blob_candidates", nat)
            lift = lift_arch_functions("x.bin", blob, fmt, nat)
            self.assertIn("available", lift)

    def test_pe_huge_counts_bounded(self):
        data = bytearray(0x400)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", data, 0x84, 0x8664)   # machine
        struct.pack_into("<H", data, 0x86, 0xFFFF)   # num sections
        struct.pack_into("<H", data, 0x94, 240)      # opt size
        struct.pack_into("<H", data, 0x98, 0x20B)    # PE32+
        pe = analyze_pe(bytes(data))
        self.assertIsNotNone(pe)
        self.assertLessEqual(len(pe["sections"]), 96)

    def test_truncated_real_fixtures(self):
        path = CROSS / "sample_app.cp312-win_amd64.pyd"
        if not path.exists():
            self.skipTest("cross fixture not built")
        data = path.read_bytes()
        for cut in (10, 64, 256, 1024, len(data) // 2):
            blob = data[:cut]
            fmt = detect_format(blob, str(path))
            nat = analyze_native(str(path), blob, fmt)
            self.assertIn("functions", nat)


if __name__ == "__main__":
    unittest.main()
