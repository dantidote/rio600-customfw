# The boot logo

The factory boot splash is the **"Rio 600" wordmark** — a small monochrome bitmap on the
player's LCD. Replacing it is the easiest meaningful custom-firmware edit and the source
of this repo's proof image (the skull-and-crossbones). This doc covers where the logo
lives, the bitmap format that made it hard to find, and how to swap it through the normal
[`build_custom.py`](../tools/build_custom.py) pipeline so all three integrity checks stay
satisfied.

## The display

The Rio 600 does **not** use a linear framebuffer. It drives an external,
**page-addressed LCD controller** mapped at `0x50000000`, written one command/data byte at
a time (`send_command` @ `0x10007c8c`, `send_data` @ `0x10007cc0`, `write_reg` @
`0x10007ce0` in the v1.56 image). The panel is organised in **pages of 8 vertical
pixels**, so most on-screen bitmaps — the 16×16 UI icons, the proportional font — are
stored *column-major* (one byte = 8 stacked vertical pixels).

The boot wordmark is the exception, and that exception is why it took a while to locate:
it is stored as **8-pixel-wide vertical strips, column-contiguous**. Rendered at any
ordinary width it looks sheared and "sideways"; only the strip layout below makes it
readable.

## Storage format

| Property | Value |
|---|---|
| Location | firmware-image / ROM offset **`0x330c0`** (`build_custom.py` `img` offset `0x2f0c0`) |
| Size | **120 × 32** pixels, 1 bit/pixel |
| Length | **480 bytes** (15 strips × 32 rows) |
| Layout | 8-px-wide vertical strips, **column-contiguous**, MSB-first (bit 7 = left pixel, set = lit) |
| Index | `byte[strip*32 + row]`, `pixel(strip*8 + b, row) = (byte >> (7-b)) & 1` |
| `™` mark | the **next** strip, `0x332a0:0x332c0` — a separate glyph, not part of the 120-px wordmark |

The wordmark is drawn by the **main application**, not the bootloader (the bootloader only
renders text — its power-on string is literally `Ready to upgrade with new program` /
`Upgrading ROM`, drawn with the 8×8 font at ROM `0x38c0`).

## It sits inside both integrity checks

`0x330c0` is **not** free space — it is covered by two of the three locks described in the
[README](../README.md), so you cannot just overwrite the bytes:

1. **Firmware self-checksum.** The logo is inside the CRC-32 range `img[0x4000:0x4a9b0]`
   (stored LE at `0x4a9b0`). Edit the logo and leave the CRC stale → the device boots to
   the **"READY TO UPGRADE"** recovery screen. See [`CIPHER.md`](CIPHER.md).
2. **DSA signature.** `0x330c0` falls in the signed payload (`SHA1(T0[0:0xC0] + T2..T37)`);
   in `.lok` block terms it lands in **transfer block T25**. See [`DSA.md`](DSA.md).

`build_custom.py` recomputes the CRC and re-signs automatically, so the supported path is:
**edit the logo in `apply_patches()` → rebuild → flash.** (It is *not* covered by the
cipher in a special way — it's just plaintext firmware bytes — but it must be re-encrypted
along with the rest of the payload, which the builder also does.)

## The tool: `tools/logo.py`

Pure-stdlib decode/encode between the device blob and a portable bitmap (`.pbm`, ASCII —
viewable/editable in any image tool or text editor). The `text` and `image` subcommands
additionally use Pillow to rasterise.

```bash
# Pull the stock wordmark out of the decrypted firmware image (WORKFLOW step 3):
python3 tools/logo.py decode data/firmware_plain.bin --offset 0x2f0c0 --pbm stock.pbm --preview stock.png

# Round-trip an edited PBM back to the 480-byte device blob:
python3 tools/logo.py encode stock.pbm -o logo.bin

# Or generate a blob straight from text / an image (needs Pillow):
python3 tools/logo.py text  "nice"        -o logo.bin --preview logo.png
python3 tools/logo.py image my_skull.png        -o logo.bin --preview logo.png
```

`encode`/`decode` are exact inverses (the tool asserts the round-trip), and decoding the
firmware image at `0x2f0c0` reproduces the wordmark byte-for-byte.

## Swapping it in (end-to-end)

Drop a few lines into `apply_patches()` in [`build_custom.py`](../tools/build_custom.py).
`img[k] == ROM[0x4000 + k]`, and `logo.LOGO_OFFSET / IMG_BASE` handle the arithmetic:

```python
# tools/build_custom.py
import logo   # same dir

def apply_patches(img: bytearray) -> None:
    blob = logo.encode(logo.render_text("nice"))   # or: logo.from_image("skull.png")
    logo.patch_image(img, blob)                          # writes 480 bytes at img 0x2f0c0
```

Then the normal build + flash:

```bash
cd tools
RIO600_DSA_X=$RIO600_DSA_X python3 build_custom.py        # → custom_v156.lok (CRC + sig redone)
python3 flasher.py dryrun --lok custom_v156.lok           # validate, no USB
python3 flasher.py flash  --lok custom_v156.lok           # to an unmodified device
```

The build prints a new self-checksum (≠ the stock `80db71d9`) and `DSA verify (LE): True`;
on flash the player reboots straight into your logo. A bad image is recoverable via the
"READY TO UPGRADE" screen.

## Worked examples

| Logo | Source | Self-checksum |
|---|---|---|
| Jolly Roger | `logo.from_image("assets/boot-logo-jolly.png")` | `0378471e` |

<p align="center">
  <img src="../assets/boot-logo-jolly.png" alt="skull-and-crossbones boot logo, decoded" width="300"><br>
  <em>The skull-and-crossbones from the README, as the 120×32 1-bit bitmap that ships in NOR.</em>
</p>

## Designing your own

- Canvas is **120 × 32**, 1-bit. Lit pixels = `1`. Keep ~1 px of margin.
- Width should be a multiple of 8 (the strip size); 120 = 15 strips is the wordmark's
  footprint. You *can* write fewer strips if you also leave the rest of the original logo
  in place, but the simplest, safe edit is to replace all 480 bytes.
- Anti-aliased art thresholds to 1-bit — high-contrast, chunky designs read best at this
  size (skull, glider, Tux, a scene tag).
- Preview before flashing: `logo.py … --preview` writes a 6× PNG; `--pbm` writes an
  editable text bitmap you can hand-tweak pixel by pixel.
