"""0.2.0: pwntools probe for Nuitka function_table candidates.

Reads .data.rel.ro qwords + dynamic relocations via pwn.ELF and lists
runs of consecutive pointers into .text terminated by NULL.
Expected Python impl functions in sample_app: 8
(Calculator.__init__/add/describe, classify, total, countdown,
safe_divide, main) plus possibly the module-level function.
"""
import struct
import sys
from importlib.metadata import version

from pwn import ELF, context

context.log_level = "error"
path = sys.argv[1] if len(sys.argv) > 1 else (
    "fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so"
)
print(f"pwntools version: {version('pwntools')}")
elf = ELF(path, checksec=False)
print(f"file: {path}")
print(f"arch: {elf.arch} bits: {elf.bits} type: {elf.elftype}")

text = elf.get_section_by_name(".text")
print(f".text addr={text.header.sh_addr:#x} size={text.header.sh_size:#x} "
      f"end={text.header.sh_addr + text.header.sh_size:#x}")
tlo, thi = text.header.sh_addr, text.header.sh_addr + text.header.sh_size

# Relocations: address -> (type, addend, symbol)
relocs = {}
for secname in (".rela.dyn", ".rela.plt", ".rel.dyn", ".rel.plt"):
    sec = elf.get_section_by_name(secname)
    if sec is None:
        continue
    symtab = elf.get_section(sec.header.sh_link)
    for rel in sec.iter_relocations():
        sym = ""
        if rel.entry.r_info_sym:
            sym = symtab.get_symbol(rel.entry.r_info_sym).name
        relocs[rel.entry.r_offset] = (
            rel.entry.r_info_type,
            getattr(rel.entry, "r_addend", None),
            sym,
        )
    print(f"{secname}: {sec.num_relocations()} relocations")
print(f"total relocations indexed: {len(relocs)}")

for secname in (".data.rel.ro", ".rodata", ".data"):
    sec = elf.get_section_by_name(secname)
    if sec is None:
        print(f"{secname}: absent")
        continue
    base, data = sec.header.sh_addr, sec.data()
    print(f"\n{secname} addr={base:#x} size={len(data):#x}")
    qwords = [struct.unpack_from("<Q", data, i)[0]
              for i in range(0, len(data) - 7, 8)]
    # Effective value: RELATIVE reloc addend wins if present.
    eff = []
    for i, q in enumerate(qwords):
        addr = base + i * 8
        r = relocs.get(addr)
        if r and r[1] is not None:
            eff.append(r[1] & 0xFFFFFFFFFFFFFFFF)
        else:
            eff.append(q)
    runs, cur = [], []
    for i, v in enumerate(eff):
        if tlo <= v < thi:
            cur.append((base + i * 8, v))
        else:
            if len(cur) >= 3:
                runs.append((cur, v == 0))
            cur = []
    if len(cur) >= 3:
        runs.append((cur, False))
    print(f"runs of >=3 consecutive .text pointers: {len(runs)}")
    for run, null_term in runs:
        print(f"RUN table_addr={run[0][0]:#x} len={len(run)} "
              f"null_terminated={null_term}")
        for slot, val in run:
            r = relocs.get(slot)
            print(f"  slot {slot:#x} -> {val:#x} reloc={r}")

# Sections inventory (is there a .data.rel.ro at all?)
print("\nsections:")
for s in elf.sections:
    if s.name:
        print(f"  {s.name:20s} addr={s.header.sh_addr:#x} "
              f"size={s.header.sh_size:#x}")

# Relocations landing in .text (function-pointer slots anywhere).
to_text = [(slot, r[1]) for slot, r in sorted(relocs.items())
           if r[1] is not None and tlo <= r[1] < thi]
print(f"\nrelocations with addend in .text: {len(to_text)}")

# Fallback pattern (function_table is dill-only in generated C, so the
# impl pointers are loaded as 1st arg): lea rdi,[rip+disp32] -> .text,
# grouped by the next call rel32 target within 0x90 bytes.
from collections import defaultdict

groups = defaultdict(list)
blob = text.data()
for i in range(len(blob) - 7):
    if blob[i:i + 3] != b"\x48\x8d\x3d":
        continue
    disp = struct.unpack_from("<i", blob, i + 3)[0]
    target = tlo + i + 7 + disp
    if not (tlo <= target < thi):
        continue
    for j in range(i + 7, min(i + 0x90, len(blob) - 5)):
        if blob[j] == 0xE8:
            cd = struct.unpack_from("<i", blob, j + 1)[0]
            groups[tlo + j + 5 + cd].append((tlo + i, target))
            break
print("\nlea rdi,[rip+impl] groups by following call target (top 6):")
for callee, lst in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:6]:
    print(f"GROUP callee={callee:#x} count={len(lst)}")
    for site, tgt in lst:
        print(f"  lea_site {site:#x} -> impl_candidate {tgt:#x}")
