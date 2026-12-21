import pwn
from pwn import ELF, context
from importlib.metadata import version as _v; print("pwntools version:", _v("pwntools"))
context.log_level = "error"
path = "fixtures/build/module/sample_app.cpython-312-x86_64-linux-gnu.so"
e = ELF(path, checksec=False)
print("arch:", e.arch, "bits:", e.bits, "endian:", e.endian, "os:", e.os)
print("type:", e.elftype if hasattr(e,'elftype') else type(e).__name__)
print("entry:", hex(e.entry))
print("sections:", [(s.name, hex(s.header.sh_addr), s.header.sh_size) for s in e.sections if s.name][:12])
print("num symbols (symtab/dynsym merged view):", len(e.symbols))
interesting = [k for k in sorted(e.symbols) if "sample" in k or "PyInit" in k or "nuitka" in k.lower() or "module" in k.lower()]
print("interesting symbols:", interesting[:30])
for k in interesting[:10]:
    print(" ", k, hex(e.symbols[k]))
print("PLT entries:", len(e.plt))
print("PLT sample:", sorted(e.plt)[:15])
print("GOT entries:", len(e.got))
print("libraries:", e.libs)
try:
    print("checksec:\n", e.checksec())
except Exception as ex:
    print("checksec failed:", repr(ex))
# search for a known string offset
for needle in [b"sample_app", b"Calculator", "مرحباً".encode("utf-8")]:
    offs = list(e.search(needle))[:5]
    print("search", needle, [hex(o) for o in offs])
