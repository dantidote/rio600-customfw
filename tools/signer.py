#!/usr/bin/env python3
"""
signer.py — DSA-512/160 firmware signer for the Rio 600

Usage
-----
    # Sign a .lok file (hashes T0[0:0xC0] + T2-T37 the same way the device does)
    python3 signer.py sign-lok  firmware.lok   transfer38.bin

    # Sign a raw SHA-1 digest (20 hex bytes, big-endian display order)
    python3 signer.py sign-hash 65c7b428517e590a78204adb1aa252fdb332304c   transfer38.bin

    # Verify a transfer-38 blob against a .lok or a raw hash
    python3 signer.py verify-lok  firmware.lok  transfer38.bin
    python3 signer.py verify-hash <sha1hex>     transfer38.bin

    # Dump r and s from a transfer-38 blob
    python3 signer.py dump transfer38.bin

Private key
-----------
x is read from the environment variable RIO600_DSA_X (decimal integer), or
passed inline via --x <decimal>.  Do not hard-code it in this file.

Background
----------
The Rio 600 uses a custom DSA-512/160 variant.  Public parameters (p/q/g/y)
are stored in the firmware ROM at 0x3C00–0x3D47.

Hashing convention (IMPORTANT — differs from naïve SHA-1):
    The device hashes the image with SHA-1 and writes 20 big-endian bytes to
    SDRAM, then passes those bytes to the bignum library as 10 LE 16-bit
    halfwords.  The net effect is:

        H = int.from_bytes(sha1_digest, 'little') % q

    i.e. the raw digest bytes are reversed-as-pairs-of-bytes (LE halfword
    reinterpretation), NOT byte-reversed wholesale.  Equivalently:

        import struct
        words = struct.unpack_from('<10H', sha1_digest)   # 10 LE u16s
        H = sum(w << (16*i) for i, w in enumerate(words)) % q

Verify formula (custom, NOT standard DSA):
    Stored s  ≡  w  ≡  s_std⁻¹  (mod q)

        u1 = (s_stored · H)  mod q
        u2 = (s_stored · r)  mod q
        v  = (g^u1 · y^u2  mod p)  mod q
        accept iff v == r

Signing formula:
    Given private key x and nonce k:

        r         = (g^k mod p) mod q
        s_stored  = k · (H + r·x)⁻¹  mod q

Transfer-38 wire format (8 KB = 0x2000 bytes total):
    Offset 0x0000–0x00BF : zeroes (192 bytes)
    Offset 0x00C0–0x00D3 : r  (20 bytes, big-endian integer → BE bytes)
    Offset 0x00D4–0x00E7 : s  (20 bytes, big-endian integer → BE bytes)
    Offset 0x00E8–0x1FFF : zeroes (padding to 8 KB)

(The device firmware reads r at +0x00C0 and s at +0x00D4 using its LE-halfword
bignum format, but the extract_signatures.py extractor already confirms
they are stored as plain big-endian 20-byte integers at those offsets.)
"""

import sys, os, hashlib, secrets, struct, argparse

# ── Public parameters (Rio 600 ROM @ 0x3C00–0x3D47) ──────────────────────────

P = int(
    "ea351d3db36a0a033e84041a549843e844237c6ae68520e7b2e658fa5edc7993"
    "ef6fc0a0805c52b708ec33d5a586864d18bb3360e3c630ef5a94694d084c2441", 16)
Q = int("e08c3651b242b67adbc1109fce2ba09231a49503", 16)
G = int(
    "5d62cc4b591a07e97e80a15e911dd410717511123fdf5a2514399c8a3cf323b3"
    "06429fddffcf80b44a8fa5f885457915601b277da943f71022c02dbb474038b", 16)
Y = int(
    "abd666371c5d23f8444247ddf70ac343d52e0f7b9e31f2599fb4a55d9851405f"
    "f583087173d05c1c482f3afa9aacde774b4f908830a87ee6249bed0620933bd7", 16)

TRANSFER_SIZE = 0x2000   # 8 KB
R_OFFSET      = 0x00C0
S_OFFSET      = 0x00D4
SIG_BYTES     = 20


# ── Hash helpers ──────────────────────────────────────────────────────────────

def sha1_of_lok(lok: bytes) -> bytes:
    """
    Reproduce the device's SHA-1 preimage:
        SHA1( lok[0x0000:0x00C0]  +  lok[0x4000:0x4C000] )
    T0 header partial (192 bytes) + T2..T37 payload (36 × 8 KB).
    """
    h = hashlib.sha1()
    h.update(lok[0x0000:0x00C0])   # header partial
    h.update(lok[0x4000:0x4C000])  # 36 payload transfers
    return h.digest()


def digest_to_H(digest: bytes) -> int:
    """
    Convert a 20-byte SHA-1 digest to the integer H used by the device.
    The device treats the 20 bytes as 10 little-endian 16-bit halfwords.
    """
    words = struct.unpack_from('<10H', digest)
    return sum(w << (16 * i) for i, w in enumerate(words)) % Q


# ── DSA core ──────────────────────────────────────────────────────────────────

def dsa_verify(H: int, r: int, s_stored: int) -> bool:
    """Rio 600 custom verify (s_stored == standard-DSA w = s_std⁻¹)."""
    if not (0 < r < Q and 0 < s_stored < Q):
        return False
    u1 = H * s_stored % Q
    u2 = r * s_stored % Q
    v  = pow(G, u1, P) * pow(Y, u2, P) % P % Q
    return v == r


def dsa_sign(H: int, x: int) -> tuple[int, int]:
    """
    Produce (r, s_stored) for the given H and private key x.
    Uses a cryptographically random nonce k.
    """
    while True:
        k = secrets.randbelow(Q - 1) + 1
        r = pow(G, k, P) % Q
        if r == 0:
            continue
        denom = (H + r * x) % Q
        if denom == 0:
            continue
        s_stored = k * pow(denom, -1, Q) % Q
        if s_stored == 0:
            continue
        # Sanity-check before returning
        assert dsa_verify(H, r, s_stored), "BUG: freshly generated signature failed verify"
        return r, s_stored


# ── Transfer-38 packing / unpacking ──────────────────────────────────────────

def pack_transfer38(r: int, s_stored: int) -> bytes:
    buf = bytearray(TRANSFER_SIZE)
    buf[R_OFFSET:R_OFFSET + SIG_BYTES] = r.to_bytes(SIG_BYTES, 'big')
    buf[S_OFFSET:S_OFFSET + SIG_BYTES] = s_stored.to_bytes(SIG_BYTES, 'big')
    return bytes(buf)


def unpack_transfer38(buf: bytes) -> tuple[int, int]:
    if len(buf) < S_OFFSET + SIG_BYTES:
        raise ValueError(f"transfer-38 blob too short: {len(buf)} bytes")
    r        = int.from_bytes(buf[R_OFFSET:R_OFFSET + SIG_BYTES], 'big')
    s_stored = int.from_bytes(buf[S_OFFSET:S_OFFSET + SIG_BYTES], 'big')
    return r, s_stored


# ── CLI ───────────────────────────────────────────────────────────────────────

def get_x(args) -> int:
    x = getattr(args, 'x', None)
    if x is None:
        x = os.environ.get('RIO600_DSA_X')
    if x is None:
        sys.exit("ERROR: private key x not supplied.  Use --x <decimal> or set RIO600_DSA_X.")
    x = int(x)
    if not (0 < x < Q):
        sys.exit("ERROR: x is out of range (must satisfy 0 < x < q).")
    # Quick sanity: y == g^x mod p
    if pow(G, x, P) != Y:
        sys.exit("ERROR: g^x mod p != y — wrong private key.")
    return x


def cmd_sign_lok(args):
    x   = get_x(args)
    lok = open(args.lok, 'rb').read()
    dig = sha1_of_lok(lok)
    H   = digest_to_H(dig)
    r, s = dsa_sign(H, x)
    blob = pack_transfer38(r, s)
    open(args.out, 'wb').write(blob)
    print(f"SHA-1 digest : {dig.hex()}")
    print(f"H (LE int)   : {hex(H)}")
    print(f"r            : {hex(r)}")
    print(f"s_stored     : {hex(s)}")
    print(f"Written      : {args.out}  ({TRANSFER_SIZE} bytes)")


def cmd_sign_hash(args):
    x   = get_x(args)
    dig = bytes.fromhex(args.sha1hex)
    if len(dig) != 20:
        sys.exit("ERROR: SHA-1 hex must be exactly 40 hex chars (20 bytes).")
    H   = digest_to_H(dig)
    r, s = dsa_sign(H, x)
    blob = pack_transfer38(r, s)
    open(args.out, 'wb').write(blob)
    print(f"H (LE int)   : {hex(H)}")
    print(f"r            : {hex(r)}")
    print(f"s_stored     : {hex(s)}")
    print(f"Written      : {args.out}  ({TRANSFER_SIZE} bytes)")


def cmd_verify_lok(args):
    lok  = open(args.lok, 'rb').read()
    dig  = sha1_of_lok(lok)
    H    = digest_to_H(dig)
    r, s = unpack_transfer38(open(args.t38, 'rb').read())
    ok   = dsa_verify(H, r, s)
    print(f"SHA-1 digest : {dig.hex()}")
    print(f"H (LE int)   : {hex(H)}")
    print(f"r            : {hex(r)}")
    print(f"s_stored     : {hex(s)}")
    print(f"Verify       : {'PASS ✓' if ok else 'FAIL ✗'}")
    sys.exit(0 if ok else 1)


def cmd_verify_hash(args):
    dig  = bytes.fromhex(args.sha1hex)
    H    = digest_to_H(dig)
    r, s = unpack_transfer38(open(args.t38, 'rb').read())
    ok   = dsa_verify(H, r, s)
    print(f"H (LE int)   : {hex(H)}")
    print(f"r            : {hex(r)}")
    print(f"s_stored     : {hex(s)}")
    print(f"Verify       : {'PASS ✓' if ok else 'FAIL ✗'}")
    sys.exit(0 if ok else 1)


def cmd_dump(args):
    r, s = unpack_transfer38(open(args.t38, 'rb').read())
    print(f"r        : {hex(r)}")
    print(f"s_stored : {hex(s)}   # w = s_std⁻¹")
    s_std = pow(s, -1, Q)
    print(f"s_std    : {hex(s_std)}")


def main():
    ap = argparse.ArgumentParser(description="Rio 600 DSA-512/160 firmware signer")
    ap.add_argument('--x', metavar='DECIMAL', help='Private key x (decimal integer)')
    sub = ap.add_subparsers(dest='cmd', required=True)

    p1 = sub.add_parser('sign-lok',  help='Hash a .lok and produce transfer-38')
    p1.add_argument('lok', help='.lok firmware file')
    p1.add_argument('out', help='Output transfer-38 blob (8 KB)')

    p2 = sub.add_parser('sign-hash', help='Sign a raw SHA-1 digest')
    p2.add_argument('sha1hex', help='40-char hex SHA-1 digest')
    p2.add_argument('out', help='Output transfer-38 blob (8 KB)')

    p3 = sub.add_parser('verify-lok',  help='Verify transfer-38 against a .lok')
    p3.add_argument('lok', help='.lok firmware file')
    p3.add_argument('t38', help='Transfer-38 blob')

    p4 = sub.add_parser('verify-hash', help='Verify transfer-38 against a raw hash')
    p4.add_argument('sha1hex', help='40-char hex SHA-1 digest')
    p4.add_argument('t38', help='Transfer-38 blob')

    p5 = sub.add_parser('dump', help='Dump r/s from a transfer-38 blob')
    p5.add_argument('t38', help='Transfer-38 blob')

    args = ap.parse_args()
    dispatch = {
        'sign-lok':    cmd_sign_lok,
        'sign-hash':   cmd_sign_hash,
        'verify-lok':  cmd_verify_lok,
        'verify-hash': cmd_verify_hash,
        'dump':        cmd_dump,
    }
    dispatch[args.cmd](args)


if __name__ == '__main__':
    main()
