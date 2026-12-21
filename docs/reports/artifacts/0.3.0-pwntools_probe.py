#!/usr/bin/env python3
"""0.3.0 probe: module-body/main impl candidates, globals slots, imports.

Uses pwn.ELF only. Run:
  TERM=xterm ~/workspace/tools/venv-rea-pwntools/bin/python \
    docs/reports/artifacts/0.3.0-pwntools_probe.py <elf> [<elf>...]
"""
import struct
import sys
from collections import Counter, defaultdict
from importlib.metadata import version

from pwn import ELF, context

context.log_level = "error"
print("pwntools version:", version("pwntools"))


def probe(path):
    print(f"\n=== {path} ===")
    e = ELF(path, checksec=False)
    print(f"arch={e.arch} bits={e.bits} endian={e.endian} type={e.elftype} "
          f"entry={hex(e.entry)} pie={e.pie}")
    secs = {}
    for name in (".text", ".rodata", ".data", ".bss", ".data.rel.ro", ".got"):
        s = e.get_section_by_name(name)
        if s is None:
            print(f"section {name}: absent")
        else:
            secs[name] = (s.header.sh_addr, s.header.sh_addr + s.header.sh_size)
            print(f"section {name}: {hex(secs[name][0])}..{hex(secs[name][1])} "
                  f"size={s.header.sh_size}")
    print(f"symbols merged view: {len(e.symbols)}  plt: {len(e.plt)}  got: {len(e.got)}")
    for kw in ("main", "module", "json", "math", "PyInit", "Calculator", "GREETING"):
        hits = {k: hex(v) for k, v in e.symbols.items() if kw.lower() in k.lower()}
        print(f"symbols containing {kw!r}: {hits if hits else 'NONE'}")
    imp = [k for k in e.plt if any(w in k.lower() for w in ("import", "json", "math"))]
    print("plt import-ish:", {k: hex(e.plt[k]) for k in imp} or "NONE")

    text_lo, text_hi = secs[".text"]
    text = e.read(text_lo, text_hi - text_lo)

    # lea rdi,[rip+disp32] -> .text, grouped by next direct call within 0x90
    groups = defaultdict(list)
    for i in range(len(text) - 7):
        if text[i:i + 3] != b"\x48\x8d\x3d":
            continue
        disp = struct.unpack_from("<i", text, i + 3)[0]
        site, target = text_lo + i, text_lo + i + 7 + disp
        if not (text_lo <= target < text_hi):
            continue
        for j in range(i + 7, min(i + 7 + 0x90, len(text) - 5)):
            if text[j] == 0xE8:
                cd = struct.unpack_from("<i", text, j + 1)[0]
                groups[text_lo + j + 5 + cd].append((site, target))
                break
    ranked = sorted(groups.items(), key=lambda kv: -len(kv[1]))
    print("lea-rdi groups by next-call callee (top 4):")
    for callee, items in ranked[:4]:
        print(f"  callee={hex(callee)} count={len(items)}")
        for site, target in items:
            print(f"    lea@{hex(site)} -> impl {hex(target)}")

    # rip-relative refs (mov/lea, REX.W) into .data/.bss = globals-slot candidates
    data_ranges = [secs[n] for n in (".data", ".bss") if n in secs]
    refs = Counter()
    for i in range(len(text) - 7):
        if text[i] != 0x48 or text[i + 1] not in (0x8B, 0x8D, 0x89):
            continue
        modrm = text[i + 2]
        if modrm & 0xC7 != 0x05:  # mod=00, rm=101 => rip+disp32
            continue
        disp = struct.unpack_from("<i", text, i + 3)[0]
        target = text_lo + i + 7 + disp
        if any(lo <= target < hi for lo, hi in data_ranges):
            refs[target] += 1
    print(f"rip-relative refs into .data/.bss: {sum(refs.values())} refs, "
          f"{len(refs)} distinct slots")
    print("  top slots:", [(hex(a), c) for a, c in refs.most_common(15)])

    for needle in (b"json\x00", b"math\x00", b"__main__\x00", b"GREETING",
                   b"Calculator", b"main\x00", b"dumps", b"sqrt", b"__name__"):
        found = [hex(a) for a in e.search(needle)][:8]
        print(f"search {needle!r}: {found if found else 'NONE'}")


for p in sys.argv[1:]:
    probe(p)
