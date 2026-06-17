# Rio 600 Firmware — DSA Verification Analysis

## Summary

The Rio 600 (Cirrus Logic EP7209, ARMv4T) uses a **custom DSA-512/160** variant to
verify firmware sent over USB before writing it to flash. This document records
the complete protocol, why direct signing is impossible, and the single-instruction
bypass.

---

## 1. DSA Parameters (firmware ROM)

All stored as LE 16-bit halfwords (LSW first), copied to SDRAM on boot:

| Symbol | ROM offset | SDRAM address | Size |
|--------|-----------|---------------|------|
| q (160-bit) | 0x3C74–0x3C87 | 0x600041D8 | 20 bytes |
| p (512-bit) | 0x3C88–0x3CC7 | 0x600041EC | 64 bytes |
| g (512-bit) | 0x3CC8–0x3D07 | 0x6000422C | 64 bytes |
| y (512-bit) | 0x3D08–0x3D47 | 0x6000426C | 64 bytes |

```
q = 0xe08c3651b242b67adbc1109fce2ba09231a49503
```

Parameters verified: g^q ≡ 1 (mod p), y^q ≡ 1 (mod p), q | (p−1). ✓

---

## 2. Verification Formula (custom, not standard DSA)

**DSA_verify** at ROM[0x15C8], called from update handler at ROM[0x2E7C]:

```
u1 = s * H  mod q
u2 = s * r  mod q
T1 = g ^ u1 mod p
T2 = y ^ u2 mod p
v  = (T1 * T2 mod p) mod q

Pass if v == r
```

The "s" field here is what standard DSA calls **s⁻¹**, so the scheme is equivalent
to standard DSA but with the private-key signing step inverted.

---

## 3. SHA-1 Input (what gets hashed)

The firmware update handler receives USB transfers of exactly **0x2000 bytes** each.
`get_usb_buf` has an internal skip: the **first call with arg=1** receives two
consecutive transfers (due to `control[4] == 0x4000` loop-back), so **transfer 1 is
silently discarded**.

| What | Source bytes |
|------|-------------|
| Header partial | LOK[0x0000 : 0x00C0]  (192 bytes) |
| Data transfers 2..37 | LOK[0x4000 : 0x4C000] (36 × 8 KB = 294912 bytes) |
| **Total** | **295104 bytes = 0x480C0** |

Hash of the official .lok resource (RT_RCDATA_158_1033.bin):
```
H = 65c7b428517e590a78204adb1aa252fdb332304c
```

Transfer 37 (LOK[0x4A000–0x4BFFF]) **is included in H**; it is not the
signature block.

---

## 4. Actual Signature Location

After the SHA-1 loop, the handler calls `get_usb_buf(0)` a final time to receive
**transfer 38** — sent by the PC tool *after* the .lok file. Transfer 38 carries:

| Offset in transfer | Content |
|---|---|
| +0x00C0 | r (20 bytes, LE halfwords) |
| +0x00D4 | s (20 bytes, LE halfwords) |
| +0x00E8 / +0x00FC / +0x013C / +0x017C | bignum scratch buffers |

**Transfer 38 is NOT stored in RT_RCDATA_158_1033.bin** (the .lok file has exactly 38
transfers, 0–37; transfer 38 was generated at runtime by the missing
`Rio600Flash_156.exe`). The bytes at LOK[0x4A0C0–0x4A0E7] are firmware data hashed
into H, not the DSA signature.

---

## 5. Why Signing Custom Firmware Requires the Private Key

To forge a valid (r, s) for any H:
- Pick nonce k, compute r = (g^k mod p) mod q
- Compute s = k⁻¹ · (H + r · x) mod q  where x is the **private key**

Without x, DSA forgery requires solving the discrete-logarithm problem in a 512-bit
group — computationally infeasible.

---

## 6. Bypass Patch (ROM[0x2E7C])

Replace the `BL DSA_verify` instruction with `MOV R0, #1` (return success):

```
Address : ROM[0x2E7C]

Current : D1 F9 FF EB   (BL #0x15C8 — calls DSA_verify)
Patch   : 01 00 A0 E3   (MOV R0, #1 — always returns success)
```

**Sector**: SA0 (boot sector), 0x000000–0x003FFF, 16 KB.  
Erase SA0, reprogram with original content modified at offset 0x2E7C.

After patching, the CMP/BEQ at 0x2E80–0x2E88 sees R0=1, skips the failure branch,
and continues to the key-material and decryption steps.

---

## 7. Custom Firmware Delivery (after bypass)

Once the patch is applied, the full USB transfer sequence for a custom firmware load:

| Transfer # | Content | Notes |
|---|---|---|
| 0 | Header (0x2000 bytes) | Magic "RIO600\0\0" at [0]; loop count `N` at [0xBE]; 128-byte key blob at [0x10–0x8F] |
| 1 | Any 0x2000 bytes | Received and immediately discarded (skip mechanism) |
| 2–37 | Any content | SHA-1 hashed; v computed; result ignored by patch |
| 38 | Any 0x2000 bytes | "Signature block" — DSA check bypassed, content irrelevant |
| 39 | Key material (0x2000 bytes) | `[0x10–0x8F]` = 128-byte key blob for Blowfish derivation |
| 40 | Any 0x2000 bytes | Consumed by `get_usb_buf(0)` (arg=0 resets skip counter to 0, DMA advances it to 0x2000) |
| 41 | Any 0x2000 bytes | **Discarded by skip**: first `get_usb_buf(1)` DMA advances counter to 0x4000 → skip fires → second DMA consumes T42 and returns it instead |
| 42–77 | Encrypted firmware | 36 blocks × 8 KB = 288 KB written to flash[0x0000–0x47FFF] |

### Blowfish Key Derivation

```python
import hashlib
nor_static = ROM[0x3B34:0x3B74]          # 64 bytes, fixed per device
key_blob   = transfer39[0x10:0x90]       # 128 bytes you supply
full_key   = hashlib.sha1(nor_static + key_blob).digest()
blowfish_key = full_key[:7]              # 7-byte key
```

Using the original .lok key blob (`LOK[0x10:0x90]`) gives:
```
blowfish_key = 2b 90 a3 87 b8 2e 66
```

### Flash Write Range

The decryption loop writes **36 blocks × 0x2000 bytes = 0x48000 bytes** (288 KB)
starting at flash **address 0x0000**:

```
flash[0x00000 – 0x47FFF]  ← entirely replaced by firmware update
flash[0x48000 – 0x7FFFF]  ← unchanged (no writes)
```

This covers sectors SA0–SA7 and part of SA8. The bypass patch at 0x2E7C is inside
this write range, so **after one successful custom-firmware install the patch is
gone** — replaced by whatever code you wrote. That is fine: the patch is only needed
to authorize the first install.

### Blowfish Cipher Notes

The decryption uses a **16-bit Blowfish variant** — non-standard in several ways:

**Data path**: operates on two 16-bit half-words (L, R) at a time.  
Block size is 4 bytes (32-bit: L||R). ECB mode — no IV, no chaining.

**F-function** (4-nibble, not 4-byte):
```
F(x) = ((S[0][(x>>12)&0xF] + S[1][(x>>8)&0xF]) ^ S[2][(x>>4)&0xF]) + S[3][x&0xF]
```
4 S-boxes × 16 entries × 2 bytes = 128 bytes total.

**18 P-subkeys**, 2 bytes each = 36 bytes total.

**Encrypt structure** (differs from standard Blowfish in steps 1 and 18):
```
L ^= P[0]                   (plain XOR, no F)
R  = F(L) ^ P[1] ^ R
for i in 2..15 step 2:
    L = F(R) ^ P[i]   ^ L
    R = F(L) ^ P[i+1] ^ R
L  = F(R) ^ P[16] ^ L
R ^= P[17]                  (plain XOR, no F)
output: (R, L)              (swap on output)
```

**Initial P/S state**: pre-seeded from ROM (the low-16-bit Blowfish π constants,
copied to SDRAM as `.data`); the key schedule then carries that forward. See
[`CIPHER.md`](CIPHER.md).

**Key nibbles, not bytes**: the key schedule XORs 4 nibbles (LSBs of successive
key bytes) into each P[i] rather than the byte values directly:
```
P[i] ^= (key[(ki+0)%klen] & 0xF) << 12 |
         (key[(ki+1)%klen] & 0xF) <<  8 |
         (key[(ki+2)%klen] & 0xF) <<  4 |
         (key[(ki+3)%klen] & 0xF)
```

The cipher in `tools/crypto.py` implements this exactly and round-trips on
`(0,0)`, `(0x1234,0xABCD)`, and `(0xFFFF,0x0000)`.

---

## 8. Python Implementation (`tools/crypto.py`)

`tools/crypto.py` is the reference implementation, verified against the disassembly and
the hardware (`E(0x00000000) = 0xFBEA47ED`). It is importable rather than a subcommand CLI:

```python
import crypto
key_blob = open("data/orig_key_blob.bin", "rb").read()   # = lok[0x10:0x90]
c     = crypto.make_cipher(key_blob)                     # constants baked in, no NOR dump
plain = crypto.decrypt_lok_body(lok)
enc   = crypto.encrypt_lok_body(plain, lok_header)
```

Run it directly for the self-test:

```
python3 tools/crypto.py   # prints E(0) = fbea47ed
```

`orig_key_blob.bin` is the 128 bytes at `LOK[0x10:0x90]`; combined with the firmware static
region it yields cipher key `2b 90 a3 87 b8 2e 66`.

---

## 9. Required Hardware / Steps

1. **Hardware**: Attach NOR programmer (3.3V logic, 16-bit bus, TSOP48 or in-circuit)
   to the 28F400B3 chip.
2. **Read NOR**: Verify dump matches `MT28F400B3-B@TSOP48.BIN`.
3. **Modify dump**: Change bytes at offset 0x2E7C:
   ```
   before: D1 F9 FF EB
   after:  01 00 A0 E3
   ```
4. **Write NOR**: Erase SA0 (0x000000–0x003FFF), reprogram modified 16 KB.
5. **Send custom firmware**: Craft the USB transfer sequence above, send to device.
   - Derive Blowfish key from your chosen `transfer39[0x10:0x90]`.
   - Encrypt your custom ARM code (targeting ROM[0x0000]) with that key.
   - Fill transfers 2–37 with any content (they're hashed but result is bypassed).
6. **Boot**: Device reboots into your code at ROM[0x0000].

---

## 10. Bignum / Crypto Implementation Notes

- **Bignum format**: LE 16-bit halfwords, LSW at lowest address; count=10 for 160-bit,
  count=32 for 512-bit.
- **bignum_op** (ROM[0x1A0C]): computes `a * b mod m`, output to dst.
- **mont_exp** (ROM[0x195C]): left-to-right square-and-multiply; initialises acc=1,
  processes exponent from MSH (halfword 9) to LSH (halfword 0), MSB first.
- **Three bignum_div chain** (ROM[0x1664–0x1698]): correctly reduces a 32-halfword
  (512-bit) product mod q (10 halfwords) in three passes. Algebraic proof: each pass
  is equivalent to subtracting multiples of q × 2