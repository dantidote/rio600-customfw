# Rio 600 Firmware Cipher (Blowfish-16) + Self-Checksum

The firmware payload inside a `.lok` is encrypted with a **non-standard Blowfish
variant** that operates on **16-bit halfwords** (32-bit ECB blocks). Round structure and
F-function come straight from the firmware disassembly at VA `0x10001A68`.

**Use `tools/crypto.py`.**

## Block cipher

- Block = 32 bits, split into two 16-bit halves `(L, R)`, little-endian in the byte
  stream.
- 18-entry P-array `P[0..17]` (16-bit), four 16-entry S-boxes `S[0..3][0..15]` (16-bit).
- F-function (all arithmetic mod `0x10000`):
  ```
  F(x) = ((S0[(x>>12)&0xF] + S1[(x>>8)&0xF]) ^ S2[(x>>4)&0xF]) + S3[x&0xF]
  ```
- Encrypt is the standard Blowfish Feistel over 16 rounds with the 16-bit masking; decrypt
  runs the P-array in reverse. (See `encrypt_block` / `decrypt_block` in the script.)

## Seeding

The device pre-seeds the P-array and S-boxes from ROM (initialized `.data`) with the
**low 16 bits of Blowfish's standard digits-of-π constants**, then runs the key schedule
on top:

```
P seed : ROM[0x3AC0 : 0x3AC0+0x24]   (18 × u16 LE)   → SDRAM 0x60004024
S seed : ROM[0x3BF4 : 0x3BF4+0x80]   (4×16 × u16 LE) → SDRAM 0x60004158
```

The `.data → SDRAM` anchor: the magic `"RIO600\0\0"` sits at SDRAM `0x6000408C` ==
ROM `0x3B28`, giving `ROM_off = SDRAM_addr − 0x60004000 + 0x3A9C`. These values are the
same on every Rio 600 and are baked into `tools/crypto.py`, so no NOR dump is needed.

### Verification

The cipher is confirmed by `E(0x00000000) = 0xFBEA47ED` (matches hardware) and by the
stock v1.56 body decrypting to readable ARM code containing `"v1.56"` / `"Rio 600"`.

## Key derivation

```
key = SHA1( ROM[0x3B34:0x3B74]  +  lok[0x10:0x90] )[:7]
       \________static64_______/   \__key_blob_128__/
    = 2b 90 a3 87 b8 2e 66          (for this device / firmware build)
```

`static64` is 64 bytes baked into ROM; `key_blob_128` is the 128-byte blob in the `.lok`
header (`T0[0x10:0x90]`). The 7-byte key is XORed (nibble-wise) into the **seeded** P
(not zero), then the usual carry-forward encrypt refills `P[0..17]` and the S-boxes.
`key_setup` is at VA `0x100027A0`, called from the verify routine at `0x10002ED4` with
`len = 7`.

## Where the ciphertext lives

```
lok[0x0000:0x0128]  plaintext container header + 128-byte key/sig blob
lok[0x0128:0x4C000] encrypted firmware body (ECB, 32-bit blocks)
```

`decrypt_lok_body(lok)` / `encrypt_lok_body(body, header)` handle this.
Round-trip on the real body is exact.

## The firmware self-checksum (must fix after any patch)

The **decrypted** image (which equals `ROM[0x4000:0x4C000]`) starts with a header at
image offset `0x4000`:

| offset | field | stock value |
|---|---|---|
| `0x4000` | length `u32` | `0x469b4` |
| `0x4004` | version/id `u32` | `0x50010156` |
| `0x4008` | build date `u32` | `0x20010507` |

A **CRC-32, MSB-first** (poly `0x04C11DB7`, init `0`, **no final XOR** — the same routine
as the block CRC at VA `0x10003570`) is computed over `img[0x4000:0x4a9b0]` and stored
little-endian at `0x4a9b0`. Stock value = `0x80db71d9`.

If you patch firmware bytes and leave this stale, the device boots to **"READY TO
UPGRADE"** (recovery — *not* a brick; it's re-flashable). `build_custom.py` recomputes
and stores it automatically after any edit.
