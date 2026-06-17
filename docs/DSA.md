# Rio 600 Firmware Signature (DSA-512/160)

Before writing to flash, the v1.56 firmware verifies a **custom DSA-512/160** signature over
the update image. This doc covers the scheme, the two ways we defeated it (a NOR patch,
and full private-key recovery), and the wire format.

## What is signed

```
H_preimage = SHA1( T0[0x0000:0x00C0]  +  T2..T37 )
           = SHA1( lok[0x0000:0x00C0] + lok[0x4000:0x4C000] )
```

`T1` (the secondary header) is **not** hashed. The verify routine is at VA `0x10002D60`
(the DSA-verify call inside it is `bl 0x100015C8`; the accept/reject gate is right after
at `0x10002E88`). It streams the image through SHA-1 — single 8 KB staging buffer at
`0x60004668`, no whole-image RAM copy — and verifies once at the end. SHA-1
init/update/final are at `0x10002928` / `0x10002978` / `0x10002A1C`.

## Public parameters

Hardcoded in ROM at `0x3C00:0x3D48` (so substituting a key is **not** possible):

```
p = ea351d3db36a0a033e84041a549843e844237c6ae68520e7b2e658fa5edc7993
    ef6fc0a0805c52b708ec33d5a586864d18bb3360e3c630ef5a94694d084c2441
q = e08c3651b242b67adbc1109fce2ba09231a49503
g = 5d62cc4b591a07e97e80a15e911dd410717511123fdf5a2514399c8a3cf323b3
    06429fddffcf80b44a8fa5f885457915601b277da943f71022c02dbb474038b
y = abd666371c5d23f8444247ddf70ac343d52e0f7b9e31f2599fb4a55d9851405f
    f583087173d05c1c482f3afa9aacde774b4f908830a87ee6249bed0620933bd7
```

## Hashing convention (the non-obvious bit)

The device hashes the image with SHA-1, writes the 20-byte digest to SDRAM, then hands
those bytes to its bignum library as **10 little-endian 16-bit halfwords**. Net effect:

```
H = int.from_bytes(sha1_digest, 'little') % q
```

(i.e. LE-halfword reinterpretation, **not** a wholesale byte reversal).

## Verify / sign formulas (custom — stored s is the inverse)

The stored `s` field is what standard DSA calls `w = s⁻¹ mod q`:

```
verify:  u1 = (s · H) mod q
         u2 = (s · r) mod q
         v  = (g^u1 · y^u2 mod p) mod q
         accept iff v == r

sign:    r = (g^k mod p) mod q                 # random nonce k
         s = k · (H + r·x)⁻¹ mod q
```

## Bypass A — the NOR patch (`nor_dsa_bypass.bin`)

A single 3-byte patch NOPs the branch that aborts on a failed check:

```
ROM offset 0x2E88 (VA 0x10002E88)
before:  32 00 00 0A   BEQ 0x10002F58   (→ "Update Error" if DSA fails)
after:   00 00 A0 E1   MOV r0, r0       (NOP — fall through to the flash write)
```

- SHA-1 of patched NOR: `cd647953dd81d8d5c5403f206112d95c25648b44`
- SHA-1 of original NOR: `8b8b4132fa50a73b03d0e02e2a8b538e4811531c`

Effect: the device accepts any `.lok` whose `T0` begins with `RIO600\x00\x00`. Requires
hardware programming of the MT28F400B3-B (TSOP48 at U1, near the USB connector) with a
TL866II+ / T48 / Dediprog SF600. **Made obsolete by Bypass B.**

## Bypass B — private-key recovery (no hardware needed)

We had exactly **one** genuine signature (stock v1.56, pulled from the flasher EXE by
`extract_signatures.py`). One signature gives no nonce-reuse lattice attack, and the
keys are **per-device** — that one signature was all we had. So we recovered the
private key directly with CADO-NFS (see `crypto-recovery/`):

```
x = 778329668362650215769006411073924723785561810603
  = 0x88558268981d7729ecd9d96f3b9f3f8fc62826ab
```

Verified `pow(g, x, p) == y`. The `tools/signer.py` and `build_custom.py` tools
refuse to run unless this holds. With `x` we can sign arbitrary firmware and flash it to
a **stock** device — the NOR patch is no longer needed.

The hashing convention was confirmed end-to-end by k-recovery against the stock sig:
`g^{(H_le + r·x) · s_std⁻¹} mod p mod q == r`. ✓

## Stock v1.56 signature (reference)

```
H = 65c7b428517e590a78204adb1aa252fdb332304c
r = 0x022436a198a42eee759724ad4514a06a78e8b33f
s = 0xdc49675ef0d594b97a29907d56fe250d88d02eaa   # = w = s_std⁻¹
```

## Two on-the-wire signature formats

- **Embedded in the `.lok`** (what `build_custom.py` writes, what the device caches and
  reads in pass 2): `r` at `T0[0xC0:0xD4]` and `s` at `T0[0xD4:0xE8]`, each **20 bytes
  little-endian**.
- **Standalone "transfer-38" blob** (what `signer.py sign-lok` writes): 8 KB, with
  `r` at `0xC0` and `s` at `0xD4`, each **20 bytes big-endian**, rest zero.

Both verify; they're just different byte orders for the same `(r, s)`.
