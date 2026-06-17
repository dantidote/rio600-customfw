# Obtaining the inputs (nothing copyrighted is shipped in this repo)

The tools need a few device-specific binaries. None of them are distributed here —
this file explains how to produce each one yourself from the manufacturer's freely
downloadable flasher. Drop the results in `data/` under the
filenames the tools expect (see `data/README.md`).

## 1. `stock_v156.lok` — the firmware container (from the flasher EXE)

The `.lok` is a PE resource inside the official `Rio600Flash_156.exe` updater. It is the **largest** resource in the
binary — the firmware container, `0x4C000` bytes (38 × 8 KB), beginning with the ASCII
magic `RIO600\0\0`.

```bash
pip install pefile --break-system-packages
python3 - <<'PY'
import pefile
pe = pefile.PE("Rio600Flash_156.exe")
blobs = []
for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
    for nm in t.directory.entries:
        for lang in nm.directory.entries:
            sz = lang.data.struct.Size
            blobs.append((sz, pe.get_data(lang.data.struct.OffsetToData, sz)))
blobs.sort(key=lambda x: -x[0])
# the firmware container is the big one that starts with the magic
for sz, d in blobs:
    if sz >= 0x40000 and d[:8] == b"RIO600\x00\x00":
        open("stock_v156.lok", "wb").write(d)
        print("wrote stock_v156.lok", hex(sz))
        break
PY
```

The flasher EXEs unpack as InstallShield/CAB (LZX) — use `libarchive`/`7z` if the
download is an installer rather than the bare `.exe`. The DSA signature itself is *not* in the `.lok`; it lives in the EXE
40 bytes before the string `"Created by Rioport"` — see `tools/extract_signatures.py`.

## 2. `orig_key_blob.bin` — the 128-byte key/sig blob (derived from the `.lok`)

It is simply `stock_v156.lok[0x10:0x90]`:

```bash
python3 - <<'PY'
lok = open("stock_v156.lok","rb").read()
open("orig_key_blob.bin","wb").write(lok[0x10:0x90])
print("wrote orig_key_blob.bin (128 bytes)")
PY
```

## 3. The cipher constants — already baked in (no NOR dump needed)

The cipher's seeds and 64-byte key constant live in the device's boot region (not in the
`.lok`), but they are **identical on every Rio 600**, so they're hardcoded in
`tools/crypto.py`. You do **not** need a NOR dump to decrypt, build, or flash.

They were extracted once from a dump of the MT28F400B3-B; to re-verify them against your
own unit, pass a 512 KB NOR dump to `crypto.make_cipher(..., nor=...)`. `python3
tools/crypto.py` runs a no-input known-answer test that prints `E(0) = fbea47ed`.

## 4. `nor_dsa_bypass.bin` — the DSA-bypass NOR image (optional, hardware-bypass route only)

Only needed for the hardware-bypass route (obsolete now that the private key is known —
see `docs/DSA.md`). Apply the documented 3-byte patch to your NOR dump:

```bash
python3 - <<'PY'
nor = bytearray(open("nor_v156.bin","rb").read())
assert nor[0x2E88:0x2E8C] == bytes.fromhex("3200000a"), "unexpected bytes at 0x2E88"
nor[0x2E88:0x2E8C] = bytes.fromhex("0000a0e1")   # BEQ -> MOV r0,r0 (NOP)
open("nor_dsa_bypass.bin","wb").write(nor)
print("w