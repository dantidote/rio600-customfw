#!/usr/bin/env python3
"""
build_custom.py - rebuild and re-sign a Rio 600 v1.56 firmware image.

Pipeline (all verified against the device's own routines):
  1. decrypt lok[0x4000:0x4C000] -> firmware image (== ROM[0x4000:0x4C000])
  2. apply your edits to the decrypted image  (edit apply_patches() below)
  3. recompute the firmware self-checksum: CRC-32 MSB-first (poly 0x04C11DB7,
     init 0, no final xor) over image[0x4000:0x4a9b0], store LE at 0x4a9b0.
     (This is the check the bootloader/startup runs; a stale value -> recovery.)
  4. re-encrypt -> lok[0x4000:0x4C000]
  5. DSA-sign over T0[0:0xC0]+T2..T37, embed (r,s) little-endian in T0[0xC0:0xE8]

With apply_patches() left empty, this rebuilds a byte-identical, freshly-signed image
-- a round-trip proof that the decrypt -> checksum -> encrypt -> sign chain is exact.
Put your firmware edits in apply_patches() to produce a modified image.
"""
import os, sys, struct
sys.path.insert(0, os.path.dirname(__file__))
import crypto as RC
import signer as S

# Recovered DSA private key (CADO-NFS, 2026-06-15). Override with RIO600_DSA_X.
X = int(os.environ.get('RIO600_DSA_X', '778329668362650215769006411073924723785561810603'))
POLY = 0x04C11DB7
CKSUM_OFF = 0x4a9b0          # firmware-image offset of the stored checksum word
IMG_BASE  = 0x4000           # image offset where the firmware image / .lok payload align

_tbl = []
for n in range(256):
    c = n << 24
    for _ in range(8):
        c = ((c << 1) ^ POLY) & 0xFFFFFFFF if (c & 0x80000000) else (c << 1) & 0xFFFFFFFF
    _tbl.append(c)

def crc32_msb(b, crc=0):
    for byte in b:
        crc = (_tbl[((crc >> 24) ^ byte) & 0xff] ^ ((crc << 8) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return crc


def apply_patches(img: bytearray) -> None:
    """Edit the decrypted firmware in place. Leave empty to rebuild unchanged.

    `img` is indexed so that img[k] == ROM[0x4000 + k]. Locate a region with
    img.find(...) and overwrite the bytes you want to change. The self-checksum and
    the DSA signature are recomputed automatically after this returns, so you only
    need to make the byte edits here.
    """
    return


def main():
    DATA = os.path.join(os.path.dirname(__file__), '..', 'data')
    lok = bytearray(open(os.path.join(DATA, 'stock_v156.lok'), 'rb').read())

    cipher = RC.make_cipher(lok[0x10:0x90])
    img = bytearray(cipher.decrypt_ecb(lok[0x4000:0x4C000]))   # img[k] == ROM[0x4000+k]

    # 1) verify the stock checksum reproduces (sanity on algorithm/range)
    body_end = CKSUM_OFF - IMG_BASE                            # 0x469b0
    stock_crc = crc32_msb(img[:body_end], 0)
    stored = struct.unpack_from('<I', img, body_end)[0]
    assert stock_crc == stored == 0x80db71d9, (hex(stock_crc), hex(stored))

    # 2) apply caller-defined edits
    apply_patches(img)

    # 3) recompute + store checksum (LE) over the (possibly edited) body
    new_crc = crc32_msb(img[:body_end], 0)
    struct.pack_into('<I', img, body_end, new_crc)
    assert crc32_msb(img[:body_end], 0) == struct.unpack_from('<I', img, body_end)[0]

    # 4) re-encrypt back into the .lok payload region
    lok[0x4000:0x4C000] = cipher.encrypt_ecb(bytes(img))

    # 5) sign + embed LE
    H = S.digest_to_H(S.sha1_of_lok(bytes(lok)))
    r, s = S.dsa_sign(H, X)
    lok[0xC0:0xD4] = r.to_bytes(20, 'little')
    lok[0xD4:0xE8] = s.to_bytes(20, 'little')

    out = 'custom_v156.lok'
    open(out, 'wb').write(bytes(lok))

    # ---- full verification of the produced file ----
    chk = bytearray(cipher.decrypt_ecb(bytes(lok[0x4000:0x4C000])))
    assert crc32_msb(chk[:body_end], 0) == struct.unpack_from('<I', chk, body_end)[0], "self-checksum invalid!"
    rr = int.from_bytes(lok[0xC0:0xD4], 'little'); ss = int.from_bytes(lok[0xD4:0xE8], 'little')
    assert S.dsa_verify(S.digest_to_H(S.sha1_of_lok(bytes(lok))), rr, ss), "DSA verify failed!"
    print(f"[+] wrote {out}")
    print(f"    self-checksum     : {new_crc:08x} (stock 80db71d9)")
    print(f"    self-check valid  : True")
    print(f"    DSA verify (LE)   : True")


if __name__ == '__main__':
    main()
