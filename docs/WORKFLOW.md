# End-to-end: stock flasher → custom firmware → flashed device

This is the whole happy path, and it is **software + USB only**. You do **not** need to
open the player or touch a soldering iron to flash custom firmware, because the
firmware-signing private key has been recovered (see [`DSA.md`](DSA.md)). We did desolder
and dump the NOR while reverse-engineering this — for good reasons — but that is **not** a
step you have to repeat. See [Why we opened the device](#why-we-opened-the-device-and-why-you-dont-have-to)
at the end.

```
Rio600Flash_156.exe ──▶ stock_v156.lok ──▶ decrypt ──▶ edit ──▶ encrypt+checksum+sign ──▶ flash (USB)
     (step 1)              (step 2)        (step 3)   (step 4)        (step 5)            (step 6)
```

## Prerequisites

- Python 3 (the cipher/signer/builder are stdlib-only).
- `pip install pyusb` and, on Windows, `libusb-1.0.dll` next to the flasher.
- The recovered signing key in your environment:
  ```bash
  export RIO600_DSA_X=778329668362650215769006411073924723785561810603
  ```

---

## Step 1 — Get the genuine flasher

The Rio 600 firmware updater was distributed by SONICblue / Rioport as a Windows
installer (the v1.56 updater contains `Rio600Flash_156.exe`). Archived copies live on the
Internet Archive:

- <https://archive.org/details/Rio600> — Rio 600 drivers & software
- <https://archive.org/details/rio-audio-collection> — Rio MP3 player utility collection

Download the v1.56 updater. If it is an InstallShield installer rather than a bare `.exe`,
unpack it with 7-Zip (or `libarchive`); the CAB inside uses LZX. The file you want is `Rio600Flash_156.exe`.

## Step 2 — Extract the `.lok` firmware container

The firmware is the **largest PE resource** in the EXE — `0x4C000` bytes (38 × 8 KB),
beginning with the ASCII magic `RIO600\0\0`. Full extraction snippet is in
[`EXTRACTING.md`](EXTRACTING.md); in short:

```bash
pip install pefile --break-system-packages
python3 - <<'PY'
import pefile
pe = pefile.PE("Rio600Flash_156.exe")
blobs=[]
for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
    for nm in t.directory.entries:
        for lang in nm.directory.entries:
            sz=lang.data.struct.Size
            blobs.append((sz, pe.get_data(lang.data.struct.OffsetToData, sz)))
blobs.sort(key=lambda x:-x[0])
for sz,d in blobs:
    if sz>=0x40000 and d[:8]==b"RIO600\x00\x00":
        open("data/stock_v156.lok","wb").write(d); print("stock_v156.lok", hex(sz)); break
PY
# (optional) 128-byte key blob, only for the crypto.py self-test:
python3 -c "d=open('data/stock_v156.lok','rb').read(); open('data/orig_key_blob.bin','wb').write(d[0x10:0x90])"
```

## Step 3 — Decrypt the firmware body

The payload (`lok[0x128:0x4C000]`) is encrypted with the 16-bit Blowfish variant in
[`CIPHER.md`](CIPHER.md). Decrypt it with `tools/crypto.py`:

```python
import crypto
lok = open("data/stock_v156.lok","rb").read()
plain = crypto.decrypt_lok_body(lok)           # == firmware image at 0x4000..0x4C000
open("data/firmware_plain.bin","wb").write(plain)
```

Quick sanity check — `python3 tools/crypto.py` should print `E(0) = fbea47ed`, and the
decrypted image contains readable ARM code and the string `Rio 600`.

> **No NOR dump needed.** The cipher's seeds and 64-byte key constant are identical on
> every Rio 600 and are baked into `tools/crypto.py` (offsets in [`CIPHER.md`](CIPHER.md)).
> Decrypting, building, and flashing all work from the `.lok` alone.

## Step 4 — Change the code

Edit the decrypted image. The simplest path is the `apply_patches(img)` hook in
`tools/build_custom.py`, where `img[k] == ROM[0x4000 + k]`:

```python
def apply_patches(img: bytearray) -> None:
    # locate a region and overwrite bytes; the checksum + signature are redone for you
    off = img.find(b'<bytes you want to change>')
    img[off:off+N] = b'<replacement>'
```

You do not need to fix the firmware self-checksum by hand — `build_custom.py` recomputes
the CRC-32 over `img[0x4000:0x4a9b0]` automatically (a stale checksum would otherwise drop
the device into its "READY TO UPGRADE" recovery screen — recoverable, not a brick).

**Worked example — the boot logo.** The simplest meaningful edit is replacing the
factory "Rio 600" boot wordmark (a 120×32 1-bit bitmap at `0x330c0`). The format and the
`tools/logo.py` helper are documented in [`BOOT_LOGO.md`](BOOT_LOGO.md); the edit is just:

```python
import logo  # tools/logo.py

def apply_patches(img: bytearray) -> None:
    blob = logo.encode(logo.render_text("nice"))   # or logo.from_image("skull.png")
    logo.patch_image(img, blob)                          # 480 bytes at img 0x2f0c0
```

## Step 5 — Re-encrypt, re-checksum, and sign

`tools/build_custom.py` runs steps 3–5 in one shot and self-verifies the result:

```bash
cd tools
RIO600_DSA_X=$RIO600_DSA_X python3 build_custom.py
# → decrypt → apply_patches() → recompute checksum → re-encrypt → DSA-sign → embed → verify
# → writes custom_v156.lok
```

It signs with the recovered key (`SHA1(T0[0:0xC0]+payload)`, custom DSA-512/160 — see
[`DSA.md`](DSA.md)) and embeds `(r,s)` little-endian at `T0[0xC0:0xE8]`. The run ends with
`self-check valid: True` and `DSA verify (LE): True`.

If you'd rather sign a `.lok` you built another way, use the standalone signer:

```bash
RIO600_DSA_X=$X python3 tools/signer.py sign-lok custom_v156.lok transfer38.bin
                python3 tools/signer.py verify-lok custom_v156.lok transfer38.bin
```

## Step 6 — Flash over USB

```bash
python3 tools/flasher.py dryrun --lok tools/custom_v156.lok   # validate, no USB
python3 tools/flasher.py probe                                # confirm 045a:5001 is seen
python3 tools/flasher.py flash  --lok tools/custom_v156.lok   # the real thing
```

The flasher sends the device's 78-transfer two-pass sequence (pass 1 hashes + DSA-verifies
with no flash write; pass 2 decrypts and writes to flash — see [`PROTOCOL.md`](PROTOCOL.md)). A
failed signature aborts in pass 1, before anything is written.

On success the device reboots into your firmware.

---

## Why we opened the device (and why you don't have to)

We desoldered the MT28F400B3-B NOR and dumped it during reverse-engineering, for three
reasons — none of which apply to simply flashing custom firmware today:

1. **Reverse-engineering the crypto.** The cipher's seeds and key constant, and the DSA
   public parameters, live in ROM. We had to read them to work out the cipher and the
   signature scheme. (You inherit that work: the constants are documented, and the DSA
   params are hardcoded in `tools/signer.py`.)
2. **A hardware signature bypass, as a fallback.** Before the private key was recovered,
   the only way to load unsigned firmware was to NOP the device's DSA check with a 3-byte
   NOR patch (`nor_dsa_bypass.bin`, [`DSA.md`](DSA.md) "Bypass A"). That needed a
   programmer. Recovering the key made it obsolete — signed firmware is accepted by a
   stock device.
3. **Recovery.** A hardware NOR programmer is the ultimate "un-brick" path. In practice
   the device's own "READY TO UPGRADE" recovery mode handles bad flashes, so you should
   never need it.

So the desoldering was about *understanding and worst-case recovery*, not about flashing.
The end-to-end path above is USB-only.
