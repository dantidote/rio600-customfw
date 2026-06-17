# Background & internals

The [README](../README.md) is the quick start. This is the "how and why" — the locks the
firmware put in the way, how the toolchain defeats them, the full story of getting there,
per-tool usage, and a constants cheat-sheet. Per-topic deep dives live in the other docs
([`CIPHER.md`](CIPHER.md), [`DSA.md`](DSA.md), [`PROTOCOL.md`](PROTOCOL.md)).

## Why this was hard (the three locks)

Stock firmware delivered over USB has to pass three independent checks before the device
will write it to NOR flash and boot it:

1. **Encryption.** The 36×8 KB firmware payload in a `.lok` file is encrypted with a
   non-standard 16-bit-halfword Blowfish variant. You cannot edit the firmware without
   being able to decrypt and re-encrypt it. → [`CIPHER.md`](CIPHER.md).
2. **Self-checksum.** The *decrypted* firmware image carries a CRC-32 of itself. Patch a
   single byte and leave the checksum stale, and the device boots to a "READY TO UPGRADE"
   recovery screen instead of running your code. → [`CIPHER.md`](CIPHER.md).
3. **DSA signature.** Before writing to flash, the device verifies a DSA-512/160 signature
   over `SHA1(T0[0:0xC0] + payload)`. The public parameters are burned into ROM, so you
   can't swap the key — you need the *actual* private key, or you patch the firmware to
   skip the check. → [`DSA.md`](DSA.md).

A fourth puzzle was the **wire protocol** itself: the device's update routine reads the
whole payload **twice** (once to hash/verify, once to decrypt-and-write), so the host must
send a specific 78-transfer sequence, not the naive 38 blocks. → [`PROTOCOL.md`](PROTOCOL.md).

## How the toolchain fits together

```
 data/stock_v156.lok        (cipher constants + DSA key are baked into the tools)
                     │
                     ▼
            ┌──────────────────────────────────────────┐
            │ build_custom.py                           │
            │  1. crypto.decrypt_lok_body()             │ ← Blowfish-16
            │  2. patch firmware bytes                  │
            │  3. recompute CRC-32 self-checksum        │
            │  4. crypto.encrypt_lok_body()             │
            │  5. signer.dsa_sign() → embed (r,s)       │ ← needs RIO600_DSA_X
            └──────────────────────────────────────────┘
                     ▼
            custom_v156.lok  (0x4C000 bytes, magic "RIO600\0\0")
                     ▼
            ┌──────────────────────────────────────────┐
            │ flasher.py  (two-pass, 78 transfers)      │
            │   PASS 1: T0,T1,payload  → device hashes  │
            │           + DSA-verifies (no flash write) │
            │   PASS 2: T0×3,T1,payload → decrypt+flash │
            └──────────────────────────────────────────┘
                     ▼
            unmodified Rio 600 boots the new firmware
```

## The story: everything we learned to get here

**1. Container & encryption.** The Windows flasher EXEs carry the firmware as a PE
resource — a `.lok` container of exactly `0x4C000` bytes = 38 × 8 KB. The body
(`lok[0x128:0x4C000]`) is encrypted. The cipher turned out to be a Blowfish variant that
works on **16-bit halfwords** (32-bit blocks) instead of 32-bit words. The key detail: the
P-array and S-boxes are **pre-seeded** from ROM (the low 16 bits of Blowfish's digits-of-π
constants), then the key schedule runs on top. With that, `E(0x00000000) = 0xFBEA47ED`
matches the hardware and the stock body decrypts to readable ARM code. The per-image key is
`SHA1(ROM[0x3B34:0x3B74] + lok[0x10:0x90])[:7]`. The cipher is `tools/crypto.py`.

**2. The self-checksum.** Decrypting the body revealed a firmware header at image offset
`0x4000` (length, version `0x50010156`, build date) and a CRC-32 stored at `0x4a9b0`. It's
an MSB-first CRC (poly `0x04C11DB7`, init 0, no final XOR) over `image[0x4000:0x4a9b0]`.
Patch a byte and forget to fix this word, and the device boots to recovery instead of your
code. `build_custom.py` recomputes it automatically.

**3. The signature, and the wire protocol.** The device verifies a custom **DSA-512/160**
signature before writing to flash. Two things made this nasty: the public parameters
(`p/q/g/y`) are hardcoded in ROM at `0x3C00`, so you can't substitute a key; and the
hashing convention is unusual — the 20-byte SHA-1 digest is consumed as **10 little-endian
16-bit halfwords**, and the stored `s` is actually `w = s⁻¹ mod q`. Tracing the firmware
disassembly also showed the device pulls the image **twice**: pass 1 streams the payload
through SHA-1 and DSA-verifies once at the end; pass 2 re-pulls each block, decrypts it,
and writes to flash with a CRC cross-check against pass 1. So the host must send a
78-transfer sequence — a naive single-pass flasher physically cannot finish. The working
flasher is `tools/flasher.py`.

**4. Two ways past the signature.**
   - **Hardware bypass.** A single 3-byte patch at `0x2E88` NOPs the branch that aborts on
     a failed DSA check (`BEQ → MOV r0,r0`). Program `data/nor_dsa_bypass.bin` to the
     MT28F400B3-B with a TL866II+/T48/SF600 and the device accepts any `.lok` with the
     right magic. This works but needs soldering.
   - **Key recovery (the real win).** We had exactly one genuine signature (stock v1.56,
     extracted from the flasher EXE — see `extract_signatures.py`). One signature gives no
     nonce-reuse shortcut, and the signing keys are **per-device**, so that lone signature
     was all we had. Instead we recovered the private key directly with CADO-NFS
     (`crypto-recovery/`): `x = 778329668362650215769006411073924723785561810603`
     (verified `g^x mod p == y`). With `x` in hand we can sign arbitrary firmware, and the
     hardware patch became **obsolete** — custom images flash to a stock device.

**5. Validation.** On 2026-06-15 a freshly built, re-signed custom image flashed and booted
on an unmodified Rio 600 over USB. The two-pass protocol, the cipher, the self-checksum,
and the signature all checked out against real hardware.

## Tool reference

### `tools/crypto.py`
The Blowfish-16 cipher. Importable (`make_cipher`, `decrypt_lok_body`, `encrypt_lok_body`)
or run directly as a self-test:
```bash
python3 tools/crypto.py   # known-answer self-test -> E(0)=fbea47ed
```

### `tools/signer.py`
DSA-512/160 signer/verifier. Produces an 8 KB "transfer-38" blob with `r@0xC0`, `s@0xD4`.
```bash
RIO600_DSA_X=$X python3 tools/signer.py sign-lok    image.lok t38.bin
RIO600_DSA_X=$X python3 tools/signer.py sign-hash   <sha1hex> t38.bin
              python3 tools/signer.py verify-lok   image.lok t38.bin
              python3 tools/signer.py verify-hash  <sha1hex> t38.bin
              python3 tools/signer.py dump         t38.bin
```
`build_custom.py` embeds the signature **little-endian** inside the `.lok` at
`T0[0xC0:0xE8]` (the format the device reads from the cached header); the standalone
`sign-lok` writes the big-endian transfer-38 blob format. Both verify.

### `tools/build_custom.py`
The end-to-end builder (decrypt → edit → re-checksum → re-encrypt → sign → embed →
self-verify). Put your byte edits in the `apply_patches()` hook; left empty it rebuilds the
image unchanged but freshly signed.

### `tools/flasher.py`
The two-pass USB flasher. Subcommands: `build` (write the raw 78-transfer stream to a file),
`dryrun` (validate without USB), `probe` (enumerate endpoints), `flash` (do it).

### `tools/extract_signatures.py`
Recovers the DSA `(r,s)` signature embedded in the stock Rio 600 flasher EXE (it sits 40
bytes before the ASCII `"Created by Rioport"`). Needs `pefile` + `gmpy2`.

### `tools/logo.py`
Decode/encode the boot logo — the 120×32 1-bit "Rio 600" wordmark at ROM `0x330c0`, stored
as 8-px-wide column-contiguous strips. Replace it through `build_custom.py`'s
`apply_patches()` — full guide in [`BOOT_LOGO.md`](BOOT_LOGO.md).
```bash
python3 tools/logo.py decode data/firmware_plain.bin --offset 0x2f0c0 --pbm stock.pbm
python3 tools/logo.py text  "nice" -o logo.bin --preview logo.png
python3 tools/logo.py image my_skull.png -o logo.bin
```

## Key constants (quick reference)

| Thing | Value |
|---|---|
| USB VID:PID | `045a:5001` |
| `.lok` size | `0x4C000` (38 × 8 KB) |
| Container magic | `RIO600\0\0` at offset 0 |
| Encrypted body | `lok[0x128:0x4C000]`, ECB, 32-bit blocks |
| Cipher check | `E(0x00000000) = 0xFBEA47ED` |
| P-array seed | `ROM[0x3AC0 : +0x24]` (18 × u16 LE) |
| S-box seed | `ROM[0x3BF4 : +0x80]` (4×16 × u16 LE) |
| Cipher key | `SHA1(ROM[0x3B34:0x3B74] + lok[0x10:0x90])[:7]` |
| Self-checksum | CRC-32 MSB-first over `img[0x4000:0x4a9b0]`, stored LE @ `0x4a9b0` |
| DSA params (p/q/g/y) | ROM `0x3C00:0x3D48` |
| DSA hash input | `SHA1(T0[0:0xC0] + T2..T37)` (T1 excluded) |
| Hash convention | `H = int.from_bytes(sha1, 'little') % q` |
| Stored `s` | `w = s⁻¹ mod q` (not standard DSA `s`) |
| Recovered `x` | `0x88558268981d7729ecd9d96f3b9f3f8fc62826ab` |
| Firmware patch | offset `0x2E88`: `32 00 00 0A` → `00 00 A0 E1` |
| Boot logo | `120×32` 1-bit @ ROM `0x330c0`, 8-px strips column-contiguous (480 B) |
