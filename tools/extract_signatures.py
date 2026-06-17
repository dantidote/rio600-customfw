#!/usr/bin/env python3
"""
extract_signatures.py

Recover the DSA (r, s) firmware signature embedded in the Rio 600 flasher
utility (Rio600Flash_xxx.exe).

Background
----------
The Rio player verifies a custom DSA-512/160 signature over the firmware image
("transfer 38") before writing to flash. The signature is NOT stored in the .lok
firmware resource -- it is a precomputed constant carried inside the Windows
flasher EXE, packed into the transfer-38 buffer at run time.

In every flasher the signature is stored in the device wire format
(little-endian; r then s, 20 bytes each, contiguous) and is immediately
followed by the ASCII string "Created by Rioport". The layout is:

    00 00 00 00 00 00   <count u16 LE>   <r:20 LE>  <s:20 LE>  "Created by Rioport..."

The device's verify equation is a custom DSA variant in which the stored "s"
field is what standard DSA calls w = s^-1:

    u1 = (H * s) mod q
    u2 = (r * s) mod q
    v  = ((g^u1 * y^u2) mod p) mod q
    accept iff v == r

H is SHA1(header[0:0xC0] + data) read back as little-endian (the device hashes
the image, writes 20 big-endian bytes, then reads them as LE 16-bit halfwords).

Usage
-----
    python3 extract_signatures.py FLASHER.exe [FLASHER.exe ...]

Requires: pefile, gmpy2  (pip install pefile gmpy2 --break-system-packages)
"""
import sys, re, hashlib
import pefile
from gmpy2 import mpz, powmod, invert

# Rio DSA-512/160 public group (extracted from Rio 600 ROM @ 0x3C00)
P = mpz(int("ea351d3db36a0a033e84041a549843e844237c6ae68520e7b2e658fa5edc7993"
            "ef6fc0a0805c52b708ec33d5a586864d18bb3360e3c630ef5a94694d084c2441", 16))
Q = mpz(int("e08c3651b242b67adbc1109fce2ba09231a49503", 16))
G = mpz(int("5d62cc4b591a07e97e80a15e911dd410717511123fdf5a2514399c8a3cf323b3"
            "06429fddffcf80b44a8fa5f885457915601b277da943f71022c02dbb474038b", 16))
Y = mpz(int("abd666371c5d23f8444247ddf70ac343d52e0f7b9e31f2599fb4a55d9851405f"
            "f583087173d05c1c482f3afa9aacde774b4f908830a87ee6249bed0620933bd7", 16))

MARKER = b"Created by Rio"


def dsa_verify(H, r, s):
    """Device's custom verify (stored s == standard-DSA w = s^-1)."""
    if not (0 < r < Q and 0 < s < Q):
        return False
    u1 = (H * s) % Q
    u2 = (r * s) % Q
    v = ((powmod(G, u1, P) * powmod(Y, u2, P)) % P) % Q
    return v == r


def firmware_resources(pe):
    """Return (size, bytes) of every PE resource, largest first."""
    out = []
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return out
    for t in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        for nm in t.directory.entries:
            for lang in nm.directory.entries:
                sz = lang.data.struct.Size
                data = pe.get_data(lang.data.struct.OffsetToData, sz)
                out.append((sz, data))
    out.sort(key=lambda x: -x[0])
    return out


def find_signatures(path):
    """Return list of dicts: {offset, r, s_stored, s_standard, verified}."""
    raw = open(path, "rb").read()
    pe = pefile.PE(path)
    fw_blobs = [d for sz, d in firmware_resources(pe) if sz >= 0x40000]

    results = []
    for m in re.finditer(re.escape(MARKER), raw):
        off = m.start() - 40
        if off < 0:
            continue
        rb, sb = raw[off:off + 20], raw[off + 20:off + 40]
        r = mpz(int.from_bytes(rb, "little"))
        s = mpz(int.from_bytes(sb, "little"))
        if not (0 < r < Q and 0 < s < Q):
            continue

        # Try to cryptographically confirm against any firmware resource,
        # sweeping plausible hash preimages (header len / data window).
        verified = None
        for lok in fw_blobs:
            for hdr in (0, 0x80, 0xC0, 0xE8, 0x100):
                for st in (0x2000, 0x4000):
                    for en in range(0x40000, len(lok) + 1, 0x2000):
                        if en <= st:
                            continue
                        dig = hashlib.sha1(lok[0:hdr] + lok[st:en]).digest()
                        for he in ("little", "big"):
                            H = mpz(int.from_bytes(dig, he)) % Q
                            if dsa_verify(H, r, s):
                                verified = {"H": dig.hex(), "hdr": hdr,
                                            "start": hex(st), "end": hex(en),
                                            "hash_endian": he}
                                break
                        if verified: break
                    if verified: break
                if verified: break
            if verified: break

        results.append({
            "offset": off, "r": int(r), "s_stored": int(s),
            "s_standard": int(invert(s, Q)), "verified": verified,
        })
    return results


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    for path in argv[1:]:
        print(f"\n=== {path} ===")
        for sig in find_signatures(path):
            tag = "VERIFIED" if sig["verified"] else "located (structural)"
            print(f"  [{tag}] signature @ 0x{sig['offset']:x}")
            print(f"    r          = 0x{sig['r']:040x}")
            print(f"    s (stored) = 0x{sig['s_stored']:040x}   # = w = s^-1 mod q")
            print(f"    s (std DSA)= 0x{sig['s_standard']:040x}")
            if sig["verified"]:
                v = sig["verified"]
                print(f"    H = {v['H']}  "
                      f"(hdr={v['hdr']}, data={v['start']}:{v['end']}, "
                      f"{v['hash_endian']}-endian)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
