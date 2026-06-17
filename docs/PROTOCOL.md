# Rio 600 USB Firmware-Update Protocol

Derived from the `Rio600Flash_156.exe` disassembly (host side, VA `0x401740`) and the
firmware's update routine (device side, VA `0x10002D60`, receiver `0x100031CC`).
**Validated on hardware 2026-06-15.**

## Endpoints

| | |
|---|---|
| VID:PID | `045a:5001` |
| Interface | 0 |
| Bulk OUT | `0x02` |
| Bulk IN | `0x82` |
| Control reqtype | `0xC0` (vendor, device→host) |

## Handshake

1. `ctrl_in(0x66)`, `ctrl_in(0x61)`, `ctrl_in(0x65)`, `ctrl_in(0x60)` — wake sequence.
2. `ctrl_in(0x6b, value=1)` — `RIO_UPDAT`, enter update mode.
3. `bulk_in(64)` — device-ready ACK.
4. `bulk_out(64)` with the total image size as LE `u32` at `[0:4]` (`0x4C000`), then
   `bulk_in(64)` — size ACK.

## The two-pass payload (why 78 transfers, not 38)

The device reads the entire image **twice**:

- **Pass 1 — verify (no flash write).** It streams the header and payload through SHA-1,
  then DSA-verifies **once** at the end. The signature is read from the **cached**
  `T0[0xC0:0xE8]`, not from a separate transfer. There is a single 8 KB SDRAM staging
  buffer at `0x60004668`; each block is pulled in, hashed, then overwritten — nothing is
  buffered whole and nothing is staged in NAND.
- **Pass 2 — write.** It re-pulls each payload block, decrypts it (cipher @ `0x10002108`
  region), writes to flash, and CRC-cross-checks each block against the CRC table recorded in
  pass 1 (`0x60004568`). So the host **must re-send the payload**.

The exact 78-transfer sequence (`BS = 0x2000` each):

```
index   transfer              purpose
-----   --------------------  --------------------------------------------------
T0      lok[0x0000:0x2000]    header: magic, key blob, version fields
T1      lok[0x2000:0x4000]    secondary header  (SKIPPED by the device's SHA-1)
T2..T37 36 × 8 KB             encrypted firmware payload (PASS 1: hashed for DSA)
--- pass-2 prologue: the device issues 3 × recv(0) (sig, key, reset) ---
38      T0                    each recv resets the block index to 0 and CRC-checks
39      T0                    against table[0]=crc(T0), so all three MUST be T0.
40      T0                    sig ← T0[0xC0] (embedded LE); key ← T0[0x10:0x90];
                              DSA params ← ROM (on a stock device).
41      T1                    SKIPPED by the device
42..77  36 × 8 KB             encrypted firmware payload AGAIN (PASS 2: decrypt→flash)
```

Constraints the flasher enforces:

- `transfers[2:38] == transfers[42:78]` (pass-1 and pass-2 payload must be byte-identical,
  or the pass-2 CRC cross-check fails).
- `transfers[38:42] == [T0, T0, T0, T1]`.
- Total = `78 × 0x2000 = 0x9C000` bytes on the wire; the **size header** still announces
  the image size `0x4C000`.

## Per-block ACK

After every `bulk_out(0x2000)`, read `bulk_in(64)`:

- `ACK[0]` **must** equal `0x24`. Anything else → abort (this happens during pass 1,
  before any flash write, so it's safe).
- `status = sign_extend(ACK[1])`:
  - `+1` while transferring,
  - `0` at the last pass-1 payload block and at the sig/key prologue transfers,
  - `+2` at the final block ⇒ **DONE**.

## Finalize

On `status >= 2`, send `ctrl_in(0x66)` (`FW_END`) to leave update mode and reboot into
the freshly written firmware. The device typically disconnects here.

## Note on the device-side parameter source

The header doc inside `flasher.py` notes the DSA params *can* be carried in a
T38 sig block (`q@0xE8 p@0xFC g@0x13C y@0x17C`). On a **stock** device the verify reads
`p/q/g/y` from ROM, so the embedded-LE signature in `T0[0xC0:0xE8]` is what matters and
the flasher's `build_transfers()` re-sends `T0` in the prologue. The `PARAM_BLOB`
constant is retained for completeness / patched-NOR experiments.
