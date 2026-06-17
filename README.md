# Rio 600 Custom Firmware Toolkit

Build, sign, and USB-flash your own firmware onto a **SONICblue Rio 600** MP3 player —
**no soldering, no hardware programmer.** The photo below is a stock, unmodified Rio 600
booted on firmware built with these tools.

<p align="center">
  <img src="assets/rio600-custom-boot.jpg" alt="A stock Rio 600 booted with custom firmware, showing a skull-and-crossbones logo on its LCD" width="320">
  <br>
  <em>A stock Rio 600 running custom firmware — the skull replaces the factory boot logo.</em>
</p>

> Validated on real hardware (2026-06-15). Curious how it works? See
> [`docs/BACKGROUND.md`](docs/BACKGROUND.md) and the per-topic docs in [`docs/`](docs/).

---

## Quick start

**1. Install dependencies.**

```bash
pip install pyusb              # the flasher
pip install pefile gmpy2       # only needed for extract_signatures.py
# Windows: also drop libusb-1.0.dll next to flasher.py
```

**2. Add the stock firmware** (one-time). Custom firmware is built *from* the stock
firmware, which isn't shipped here — but it's a free download. Extract the firmware
container (the largest resource) from the official `Rio600Flash_156.exe` updater and save
it as `data/stock_v156.lok` — step-by-step in [`docs/EXTRACTING.md`](docs/EXTRACTING.md).
**That one file is all you need: no device disassembly, no NOR dump.**

**3. Set the signing key.**

```bash
export RIO600_DSA_X=778329668362650215769006411073924723785561810603
```

**4. Build a custom image.** (To actually change the firmware, edit the `apply_patches()`
function in `tools/build_custom.py`. Left as-is, it just rebuilds and re-signs the stock
image — a good first test.)

```bash
cd tools
python3 build_custom.py
```

You should see:

```
[+] wrote custom_v156.lok
    self-check valid  : True
    DSA verify (LE)   : True
```

**5. Flash it** to an unmodified device.

```bash
python3 flasher.py dryrun --lok custom_v156.lok   # validate, no USB
python3 flasher.py probe                          # is the device connected?
python3 flasher.py flash  --lok custom_v156.lok   # do it
```

The player reboots into your firmware. **A bad image is usually recoverable** — it drops to the
"READY TO UPGRADE" screen, and you can just re-flash.

For the whole journey from the original flasher EXE → extract → decrypt → edit → sign →
flash, follow [`docs/WORKFLOW.md`](docs/WORKFLOW.md).

---

## What's in here

```
tools/
  build_custom.py        build pipeline: decrypt → edit → re-checksum → re-encrypt → sign
  flasher.py             two-pass USB flasher
  crypto.py              the firmware cipher (decrypt/encrypt)
  signer.py              the firmware signer / verifier
  logo.py                boot-logo decode/encode
  extract_signatures.py  pull the stock signature out of a flasher EXE
data/                    the stock firmware you supply (not shipped — see docs/EXTRACTING.md)
crypto-recovery/         the recovered signing key + its DSA group
docs/                    how it works (WORKFLOW, EXTRACTING, CIPHER, DSA, PROTOCOL, …)
```

---

## How it works (short version)

Stock firmware is **encrypted**, carries a **self-checksum**, and is **DSA-signed**, and
the device only accepts an update that passes all three over a quirky two-pass USB
protocol. The toolkit handles each: `crypto.py` does the cipher, `build_custom.py` fixes
the checksum and re-signs with the recovered key, and `flasher.py` speaks the protocol. The
signing private key was recovered with CADO-NFS, which is why custom firmware flashes to a
**stock** device with no hardware modification.

Full detail: [`docs/BACKGROUND.md`](docs/BACKGROUND.md) ·
[`docs/CIPHER.md`](docs/CIPHER.md) · [`docs/DSA.md`](docs/DSA.md) ·
[`docs/PROTOCOL.md`](docs/PROTOCOL.md).

---

## Safety & recovery

- The signature is verified at the **end of pass 1**; the flash is only written in **pass
  2**. A bad signature or wrong sequence aborts **before** anything is written.
- `flasher.py` aborts immediately on any unexpected response.
- Usually the worst case is the device landing in its **"READY TO UPGRADE"** recovery
  screen, which is re-flashable — but see the disclaimer: bricking is possible.

---

## Disclaimer

Independent reverse-engineering of hardware the author owns, for interoperability and
preservation of a long-discontinued (≈1999) device. **No manufacturer firmware is
distributed in this repository** — the tools operate on a firmware container extracted from
the publicly distributed manufacturer flasher and a dump of the author's own device, both
supplied locally by the user (see [`docs/EXTRACTING.md`](docs/EXTRACTING.md)). The recovered
key applies only to this device's firmware-update signature and has no security relevance
to any current system.

**Use entirely at your own risk.** Flashing modified firmware is inherently risky: although
a bad image normally drops the device into its re-flashable recovery screen, a fault while
writing can leave a device **permanently unusable (bricked)**. This software is provided
**as-is, with no warranty of any kind**, and the author accepts **no responsibility** for
bricked or damaged devices, data loss, or any other consequences.
