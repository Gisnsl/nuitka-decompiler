#!/usr/bin/env python3
"""1.0.0 named-tools proof: pwntools ELF on x86_64 Nuitka standalone
plus real aarch64/arm32 ELF samples (not Nuitka)."""
import importlib.metadata
import sys

from pwn import ELF, context

context.log_level = "error"
print("pwntools version:", importlib.metadata.version("pwntools"))

INTERESTING = (
    "main", "greet_arabic", "greet_english", "classify_value",
    "total_upto", "PyInit_sample_app", "Py_Main",
)
NEEDLES = [
    ("arabic_greeting_prefix", "مرحباً".encode("utf-8")),
    ("english_marker", b"hello from the architecture sample"),
    ("calculator", b"Calculator"),
    ("classify_arabic", "سالب".encode("utf-8")),
]

for path in sys.argv[1:]:
    print("=" * 70)
    print("file:", path)
    elf = ELF(path, checksec=False)
    print(f"arch={elf.arch} bits={elf.bits} endian={elf.endian} os={elf.os} type={elf.elftype}")
    print(f"entry={hex(elf.entry)} load_addr={hex(elf.address)}")
    text = elf.get_section_by_name(".text")
    if text is not None:
        print(f".text {hex(text.header.sh_addr)}..{hex(text.header.sh_addr + text.header.sh_size)} size={text.header.sh_size}")
    print(f"sections={len(elf.sections)} symbols={len(elf.symbols)} plt={len(elf.plt)} got={len(elf.got)}")
    for name in INTERESTING:
        if name in elf.symbols:
            print(f"symbol {name} {hex(elf.symbols[name])}")
    print("checksec:")
    print(elf.checksec())
    for label, needle in NEEDLES:
        hits = [hex(h) for h in elf.search(needle)]
        print(f"search {label} {hits[:8]} count={len(hits)}")
