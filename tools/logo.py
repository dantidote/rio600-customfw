#!/usr/bin/env python3
"""
logo.py - decode / encode the Rio 600 boot logo bitmap.

The boot wordmark ("Rio 600") is a 120x32, 1-bit-per-pixel bitmap at firmware-image
offset 0x330c0 (= ROM 0x330c0). Its storage layout is unusual and is the reason it
looks "sideways and sliced" if rendered as a normal raster:

    * the image is split into 8-pixel-wide vertical STRIPS (120 / 8 = 15 strips);
    * each strip is stored column-contiguously: all 32 of its row-bytes in order;
    * within a byte, bit 7 is the LEFT pixel (MSB-first), a set bit = lit.

    byte index = strip * 32 + row        (strip 0..14, row 0..31)
    pixel(strip*8 + b, row) = (byte >> (7 - b)) & 1

So the blob is 15 * 32 = 480 bytes. (The next strip, ROM 0x332a0:0x332c0, is the
separate "TM" mark and is NOT part of the 120-px wordmark.)

The bitmap sits inside BOTH firmware integrity checks, so a logo edit must be rebuilt
through build_custom.py (recomputes the CRC-32 self-checksum and re-signs). See
docs/BOOT_LOGO.md.

Core encode/decode is pure stdlib (works on a list-of-rows, reads/writes ASCII PBM).
The `text` and `image` subcommands additionally need Pillow.
"""
import argparse
import sys

LOGO_OFFSET = 0x330c0     # ROM / firmware-image offset of the wordmark
IMG_BASE    = 0x4000      # build_custom.py indexes img[k] == ROM[0x4000 + k]
W, H        = 120, 32
STRIP       = 8
N_STRIPS    = W // STRIP   # 15
BLOB_LEN    = N_STRIPS * H  # 480


# ----------------------------------------------------------------------------- core
def decode(blob, w=W, h=H):
    """480-byte device blob -> rows (h lists of w ints, 0/1)."""
    if len(blob) < (w // STRIP) * h:
        raise ValueError(f"blob too short: {len(blob)} < {(w // STRIP) * h}")
    rows = [[0] * w for _ in range(h)]
    for s in range(w // STRIP):
        for r in range(h):
            byte = blob[s * h + r]
            for b in range(STRIP):
                rows[r][s * STRIP + b] = (byte >> (7 - b)) & 1
    return rows


def encode(rows):
    """rows (H lists of W ints) -> device blob (bytes)."""
    h = len(rows)
    w = len(rows[0])
    out = bytearray()
    for s in range(w // STRIP):
        for r in range(h):
            byte = 0
            for b in range(STRIP):
                if rows[r][s * STRIP + b]:
                    byte |= 1 << (7 - b)
            out.append(byte)
    return bytes(out)


def patch_image(img, blob, offset=LOGO_OFFSET, img_base=IMG_BASE):
    """Overwrite the logo inside a decrypted firmware image (build_custom.py's `img`)."""
    o = offset - img_base
    if len(blob) != BLOB_LEN:
        raise ValueError(f"logo blob must be {BLOB_LEN} bytes, got {len(blob)}")
    img[o:o + len(blob)] = blob


# ------------------------------------------------------------------------- PBM (I/O)
def write_pbm(rows, path):
    """Portable bitmap (ASCII P1); 1 = lit pixel. Viewable/editable anywhere."""
    h, w = len(rows), len(rows[0])
    with open(path, "w") as f:
        f.write(f"P1\n# Rio 600 boot logo {w}x{h}\n{w} {h}\n")
        for r in rows:
            f.write(" ".join(str(v) for v in r) + "\n")


def read_pbm(path):
    toks = []
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0]
            toks += line.split()
    assert toks[0] == "P1", "only ASCII PBM (P1) supported"
    w, h = int(toks[1]), int(toks[2])
    bits = [int(t) for t in toks[3:3 + w * h]]
    return [bits[r * w:(r + 1) * w] for r in range(h)]


# --------------------------------------------------------------------- PIL renderers
def _img_to_rows(im, threshold=128):
    im = im.convert("L")
    px = im.load()
    return [[1 if px[x, y] >= threshold else 0 for x in range(im.width)]
            for y in range(im.height)]


def render_text(text, font_path=None):
    """Render text to a 120x32 1-bit logo (needs Pillow). Lit text on dark."""
    from PIL import Image, ImageDraw, ImageFont
    fonts = [font_path] if font_path else [
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ]
    font = None
    for size in range(H, 6, -1):
        for fp in fonts:
            try:
                f = ImageFont.truetype(fp, size)
            except Exception:
                continue
            d = ImageDraw.Draw(Image.new("L", (1, 1)))
            x0, y0, x1, y1 = d.textbbox((0, 0), text, font=f)
            if x1 - x0 <= W - 2 and y1 - y0 <= H - 2:
                font, bbox = f, (x0, y0, x1, y1)
                break
        if font:
            break
    if not font:
        font = ImageFont.load_default(); bbox = (0, 0, 8, 8)
    im = Image.new("L", (W, H), 0)
    d = ImageDraw.Draw(im)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    d.text(((W - tw) // 2 - bbox[0], (H - th) // 2 - bbox[1]), text, fill=255, font=font)
    return _img_to_rows(im.point(lambda v: 255 if v >= 128 else 0))


def from_image(path, threshold=128):
    """Load any image, fit to 120x32, threshold to 1-bit (needs Pillow)."""
    from PIL import Image
    im = Image.open(path).convert("L")
    if im.size != (W, H):
        im = im.resize((W, H), Image.LANCZOS)
    return _img_to_rows(im, threshold)


def save_preview(rows, path, scale=6, invert=False):
    from PIL import Image
    h, w = len(rows), len(rows[0])
    im = Image.new("L", (w, h))
    im.putdata([(0 if v else 255) if invert else (255 if v else 0)
                for r in rows for v in r])
    im.resize((w * scale, h * scale), Image.NEAREST).save(path)


# ----------------------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(description="Rio 600 boot-logo decode/encode")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("decode", help="device blob or ROM -> PBM + preview")
    d.add_argument("src", help="logo .bin, or a firmware-image/ROM file")
    d.add_argument("--offset", default=None, help="offset into src (e.g. 0x330c0); omit for a raw 480-byte blob")
    d.add_argument("--pbm", default="logo.pbm")
    d.add_argument("--preview", default=None, help="also write a scaled PNG (needs Pillow)")

    e = sub.add_parser("encode", help="PBM -> 480-byte device blob")
    e.add_argument("pbm")
    e.add_argument("-o", "--out", default="logo.bin")

    t = sub.add_parser("text", help="render text -> blob (+pbm/preview) [needs Pillow]")
    t.add_argument("text")
    t.add_argument("-o", "--out", default="logo.bin")
    t.add_argument("--preview", default=None)

    i = sub.add_parser("image", help="image file -> blob (+pbm/preview) [needs Pillow]")
    i.add_argument("path")
    i.add_argument("-o", "--out", default="logo.bin")
    i.add_argument("--preview", default=None)

    a = ap.parse_args(argv)

    if a.cmd == "decode":
        data = open(a.src, "rb").read()
        if a.offset is not None:
            off = int(a.offset, 0)
            data = data[off:off + BLOB_LEN]
        rows = decode(data)
        write_pbm(rows, a.pbm)
        print(f"wrote {a.pbm} ({W}x{H})")
        if a.preview:
            save_preview(rows, a.preview); print(f"wrote {a.preview}")
        return

    if a.cmd == "encode":
        rows = read_pbm(a.pbm)
        blob = encode(rows)
        assert decode(blob) == rows, "round-trip failed"
        open(a.out, "wb").write(blob)
        print(f"wrote {a.out} ({len(blob)} bytes), round-trip OK")
        return

    if a.cmd in ("text", "image"):
        rows = render_text(a.text) if a.cmd == "text" else from_image(a.path)
        blob = encode(rows)
        assert decode(blob) == rows, "round-trip failed"
        open(a.out, "wb").write(blob)
        write_pbm(rows, a.out.rsplit(".", 1)[0] + ".pbm")
        print(f"wrote {a.out} ({len(blob)} bytes), round-trip OK")
        if a.preview:
            save_preview(rows, a.preview); print(f"wrote {a.preview}")
        return


if __name__ == "__main__":
    sys.exit(main())
