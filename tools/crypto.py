#!/usr/bin/env python3
"""
crypto.py - Rio 600 firmware cipher (16-bit Blowfish variant).

Two things make this cipher non-obvious:
  1. The P-array and S-boxes are PRE-SEEDED (not zero) before the key schedule.
  2. The key is SHA1(static64 + lok[0x10:0x90])[:7], where `static64` is a 64-byte
     device constant.

All three constants (the P/S seeds and static64) live in the device's boot region and
are IDENTICAL on every Rio 600, so they are baked in below -- the cipher needs nothing
but the .lok itself. (Pass a NOR dump to `make_cipher(..., nor=...)` to read them from a
specific device instead; that path was used to extract these values.)

Verified: E(0x00000000) = 0xFBEA47ED, and the stock v1.56 .lok body decrypts to readable
firmware ("v1.56", "Rio 600"). Round structure / F-function from firmware disasm @
VA 0x10001A68. The encrypted body in a .lok occupies lok[0x128:0x4C000] (ECB, 32-bit
blocks); everything before 0x128 is the plaintext container header + 128-byte key blob.
"""
import struct, hashlib

MASK = 0xFFFF
BODY_OFFSET = 0x128          # encrypted firmware body start in a .lok
LOK_TOTAL   = 0x4C000

# NOR offsets of the constants (only used if a NOR dump is passed to make_cipher)
P_SEED_OFF   = 0x3AC0
S_SEED_OFF   = 0x3BF4
STATIC64_OFF = 0x3B34

# -- Baked-in cipher constants (same on every Rio 600) --------------------------------
P_SEED = (0x6a88, 0x08d3, 0x8a2e, 0x7344, 0x3822, 0x31d0, 0xfa98, 0x6c89, 0x21e6,
          0x1377, 0x66cf, 0x0c6c, 0x29b7, 0x50dd, 0xd5b5, 0x0917, 0xd5d9, 0xfb1b)
S_SEED = (
    (0x7f27, 0xb888, 0x9b20, 0x60df, 0xee3c, 0xce31, 0x211a, 0x5e29, 0xeb71, 0x8f10, 0x68d9, 0x66bd, 0x43c3, 0x0e17, 0x98ac, 0xe762),
    (0x9e6d, 0x7bda, 0x9f56, 0x7bfc, 0xe66c, 0xc484, 0xc9fb, 0xe842, 0x5a72, 0xcf4e, 0xc03e, 0x9af8, 0xc73e, 0xe711, 0xf8ae, 0xdc7b),
    (0x7995, 0xab1c, 0xd3a4, 0x7dcd, 0x9a9b, 0x37cf, 0x0a5c, 0x438c, 0x3db5, 0xd8a7, 0x7ed8, 0x2b08, 0x66f9, 0xb822, 0x7f02, 0xb615),
    (0x160b, 0x1076, 0xb060, 0xd5f9, 0x727a, 0xd111, 0x3f4f, 0x3b9f, 0x9688, 0x9878, 0xf55b, 0xd88e, 0x2dd6, 0x617f, 0x6db8, 0xf4d4),
)
STATIC64 = bytes.fromhex(
    '47345e750de3ac21f5d11adbdb2f102d6326b99bcaddabe96721d83cea9ccfe5'
    'd2e465518500e6d1f2d527c83a108cf19c623095e6e1888a442ff67d92dab209')


class Rio600Cipher:
    def __init__(self, P, S):
        self.P = list(P)
        self.S = [list(r) for r in S]

    def F(self, x):
        return ((((self.S[0][(x >> 12) & 0xF] + self.S[1][(x >> 8) & 0xF]) & MASK)
                 ^ self.S[2][(x >> 4) & 0xF]) + self.S[3][x & 0xF]) & MASK

    def encrypt_block(self, L, R):
        L = (L ^ self.P[0]) & MASK
        R = (self.F(L) ^ self.P[1] ^ R) & MASK
        for i in range(2, 16, 2):
            L = (self.F(R) ^ self.P[i]     ^ L) & MASK
            R = (self.F(L) ^ self.P[i + 1] ^ R) & MASK
        L = (self.F(R) ^ self.P[16] ^ L) & MASK
        R = (R ^ self.P[17]) & MASK
        return R, L

    def decrypt_block(self, L, R):
        L = (L ^ self.P[17]) & MASK
        R = (self.F(L) ^ self.P[16] ^ R) & MASK
        for i in range(15, 1, -2):
            L = (self.F(R) ^ self.P[i]     ^ L) & MASK
            R = (self.F(L) ^ self.P[i - 1] ^ R) & MASK
        L = (self.F(R) ^ self.P[1] ^ L) & MASK
        R = (R ^ self.P[0]) & MASK
        return R, L

    def encrypt_ecb(self, data):
        out = bytearray()
        for i in range(0, len(data) - 3, 4):
            L, R = struct.unpack_from('<HH', data, i)
            eL, eR = self.encrypt_block(L, R)
            out += struct.pack('<HH', eL, eR)
        return bytes(out)

    def decrypt_ecb(self, data):
        out = bytearray()
        for i in range(0, len(data) - 3, 4):
            L, R = struct.unpack_from('<HH', data, i)
            dL, dR = self.decrypt_block(L, R)
            out += struct.pack('<HH', dL, dR)
        return bytes(out)


def _key_schedule(P0, S0, key):
    c = Rio600Cipher(P0, S0)
    kl = len(key); ki = 0
    for i in range(18):
        hw = 0
        for j in range(4):
            hw |= ((key[(ki + j) % kl] & 0xF) << ((3 - j) * 4))
        c.P[i] = (c.P[i] ^ hw) & MASK
        ki = (ki + 4) % kl
    L = R = 0
    for i in range(0, 18, 2):
        L, R = c.encrypt_block(L, R)
        c.P[i], c.P[i + 1] = L, R
    for s in range(4):
        for e in range(0, 16, 2):
            L, R = c.encrypt_block(L, R)
            c.S[s][e], c.S[s][e + 1] = L, R
    return c


def make_cipher(key_blob_128, nor=None):
    """Build the cipher for a .lok key blob (lok[0x10:0x90]).

    Uses the baked-in seed/static64 constants by default -- no NOR dump needed. Pass a
    512 KB NOR dump as `nor` to read those constants from a specific device instead.
    """
    if nor is None:
        P0 = list(P_SEED)
        S0 = [list(r) for r in S_SEED]
        static64 = STATIC64
    else:
        P0 = list(struct.unpack_from('<18H', nor, P_SEED_OFF))
        S0 = [list(struct.unpack_from('<16H', nor, S_SEED_OFF + s * 32)) for s in range(4)]
        static64 = nor[STATIC64_OFF:STATIC64_OFF + 64]
    key = hashlib.sha1(static64 + key_blob_128).digest()[:7]
    return _key_schedule(P0, S0, key)


def decrypt_lok_body(lok, nor=None):
    return make_cipher(lok[0x10:0x90], nor).decrypt_ecb(lok[BODY_OFFSET:LOK_TOTAL])


def encrypt_lok_body(plain_body, lok_header, nor=None):
    return make_cipher(lok_header[0x10:0x90], nor).encrypt_ecb(plain_body)


if __name__ == '__main__':
    import sys
    # With a .lok key blob (lok[0x10:0x90]): full key derivation, also checks static64.
    # Without args: known-answer test on the baked constants (no input files needed).
    if len(sys.argv) > 1:
        c = make_cipher(open(sys.argv[1], 'rb').read())
    else:
        c = _key_schedule(list(P_SEED), [list(r) for r in S_SEED], bytes.fromhex('2b90a387b82e66'))
    eL, eR = c.encrypt_block(0, 0)
    print("E(0) =", struct.pack('<HH', eL, eR).hex(), "(expect fbea47ed)")
