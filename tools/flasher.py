#!/usr/bin/env python3
"""
flasher.py - two-pass USB flasher for the SONICblue Rio 600.

A naive single-pass flasher sends the .lok ONCE (38 blocks) and cannot complete
the device's two-pass update. This builds and sends the full 78-transfer sequence
the device's update routine expects (verified by firmware disassembly
@ VA 0x10002D60 / receiver @ 0x100031CC):

  idx       transfer            purpose
  --------  ------------------  ----------------------------------------------
  T0        lok[0:0x2000]       header (magic, key blob, version fields)
  T1        lok[0x2000:0x4000]  secondary header  (SKIPPED by device SHA-1)
  T2..T37   36 x 8KB            encrypted firmware  (PASS 1: hashed for DSA)
  T0,T0,T0  pass-2 prologue     3x recv(0); each resets the block index to 0 and
                                CRC-checks vs crc(T0), so all three MUST be T0.
                                sig <- T0[0xC0] (embedded LE); key <- T0[0x10:0x90].
  T1        secondary header    SKIPPED by device
  T2..T37   36 x 8KB            encrypted firmware AGAIN (PASS 2: decrypt -> flash,
                                CRC cross-checked vs pass 1 -> MUST equal pass 1)

Safety model: the device runs the DSA verify at the END of pass 1 and only writes
flash in pass 2. A bad signature/params or wrong sequence aborts BEFORE any flash
write. The only partial-write risk is a fault during pass 2 (recoverable via a
hardware NOR programmer). This tool aborts immediately on any unexpected ACK.

Usage:
  python flasher.py build  --lok custom_v156.lok --out stream78.bin
  python flasher.py dryrun --lok custom_v156.lok
  python flasher.py probe
  python flasher.py flash  --lok custom_v156.lok   [--size 0x4C000] [--no-strict]
"""
import sys, os, time, struct, argparse, zlib

BS         = 0x2000
LOK_TOTAL  = 0x4C000
ACK_MAGIC  = 0x24

# DSA public params q||p||g||y (each little-endian: 20+64+64+64 = 212 bytes),
# verbatim from ROM 0x3C74:0x3D48. The device's DSA verify reads them out of the
# T38 sig block (q@0xE8 p@0xFC g@0x13C y@0x17C) -- NOT from ROM -- so the sig
# transfer must carry them next to r/s.
PARAM_BLOB = bytes.fromhex(
    "0395a43192a02bce9f10c1db7ab642b251368ce041244c084d69945a"
    "ef30c6e36033bb184d8686a5d533ec08b7525c80a0c06fef9379dc5efa58e6b2"
    "e72085e66a7c2344e84398541a04843e030a6ab33d1d35ea8b0374b4db022c02"
    "713f94da77b20156915754885ffaa8440bf8fcdffd2964303b32cfa3c8994351"
    "a2f5fd231151170741dd11e9150ae8977ea091b5c42cd605d73b932006ed9b24"
    "e67ea83088904f4b77deac9afa3a2f481c5cd073710883f55f4051985da5b49f"
    "59f2319e7b0f2ed543c30af7dd474244f8235d1c3766d6ab")
assert len(PARAM_BLOB) == 0xD4

# ---- USB constants (from Rio600Flash_156.exe disasm) -----------------------
VID, PID   = 0x045a, 0x5001
IFACE      = 0
EP_OUT, EP_IN = 0x02, 0x82
CTRL_RT    = 0xC0
RIO_UPDAT  = 0x6b
TIMEOUT_MS = 15_000


def build_transfers(lok: bytes):
    """Return the 78 x 0x2000 transfer payloads. Requires a patched+signed .lok
    (LE signature embedded in T0[0xC0:0xE8])."""
    if len(lok) != LOK_TOTAL:
        sys.exit(f"[!] .lok must be 0x{LOK_TOTAL:X} bytes, got 0x{len(lok):X}")
    if lok[0:8] != b'RIO600\x00\x00':
        sys.exit("[!] .lok magic missing (expected 'RIO600\\0\\0')")

    T0 = lok[0:BS]
    T1 = lok[BS:2 * BS]
    payload = [lok[0x4000 + i * BS: 0x4000 + (i + 1) * BS] for i in range(36)]

    if lok[0xC0:0xE8] == bytes(40):
        sys.exit("[!] T0[0xC0:0xE8] sig is empty - sign the .lok first")

    # PASS 1 : T0, T1, T2..T37   (device hashes T0[0:0xC0]+T2..T37, T1 skipped)
    # PASS 2 prologue: the device issues 3 recv(0) calls (sig, key, reset). Each
    #   resets the block index to 0 and CRC-checks against table[0]=crc(T0), so
    #   all three transfers MUST be T0. The sig is read from T0[0xC0] (embedded
    #   LE), the key blob from T0[0x10:0x90]; the DSA params come from ROM.
    # Then T1 (skipped) and T2..T37 are re-sent for the decrypt+flash-write pass.
    transfers = [T0, T1] + payload + [T0, T0, T0, T1] + payload
    assert len(transfers) == 78
    assert transfers[2:38] == transfers[42:78], "pass1/pass2 payload mismatch (CRC would fail)"
    assert all(len(t) == BS for t in transfers)
    return transfers


def _summary(transfers):
    print(f"[+] {len(transfers)} transfers x 0x{BS:X} = 0x{len(transfers)*BS:X} bytes")
    print(f"    T0  magic   : {transfers[0][:8].hex()}")
    print(f"    sig @T0+C0  : {transfers[0][0xC0:0xC0+8].hex()}.. (LE, embedded)")
    print(f"    pass2[38:42]==T0,T0,T0,T1: {transfers[38]==transfers[0] and transfers[39]==transfers[0] and transfers[40]==transfers[0] and transfers[41]==transfers[1]}")
    print(f"    payload crc : T2={zlib.crc32(transfers[2])&0xffffffff:08x} "
          f"T42={zlib.crc32(transfers[42])&0xffffffff:08x} "
          f"(equal={zlib.crc32(transfers[2])==zlib.crc32(transfers[42])})")


# ---- USB layer -------------------------------------------------------------
def _backend():
    import usb.backend.libusb1 as lb1
    try:
        import libusb
        d = os.path.dirname(libusb.__file__)
        for root, _, files in os.walk(d):
            for f in files:
                if 'libusb-1.0' in f and f.endswith(('.dll', '.so', '.dylib')):
                    be = lb1.get_backend(find_library=lambda x, p=os.path.join(root, f): p)
                    if be:
                        return be
    except Exception:
        pass
    return lb1.get_backend()


def open_device():
    import usb.core, usb.util
    dev = usb.core.find(idVendor=VID, idProduct=PID, backend=_backend())
    if dev is None:
        sys.exit("[!] Rio 600 not found (045a:5001). Plugged in, normal mode?")
    if sys.platform != 'win32':
        try:
            if dev.is_kernel_driver_active(IFACE):
                dev.detach_kernel_driver(IFACE)
        except Exception:
            pass
    dev.set_configuration()
    usb.util.claim_interface(dev, IFACE)
    print(f"[+] Opened Rio 600 bus={dev.bus} addr={dev.address}")
    return dev


def ctrl(dev, req, value=0, index=0):
    return dev.ctrl_transfer(CTRL_RT, req, value, index, 0x0c, timeout=5000)


def bulk_in(dev, n=64, timeout=8000):
    import usb.core
    try:
        return bytes(dev.read(EP_IN, n, timeout=timeout))
    except usb.core.USBTimeoutError:
        return None


def _send_wake(dev):
    """Send the wake opcodes + RIO_UPDAT. Best-effort: when the device is in
    normal mode this makes it switch to update mode and RE-ENUMERATE on USB, so
    transfers here may error as the handle dies -- that's expected."""
    for req in (0x66, 0x61, 0x65, 0x60):
        try: ctrl(dev, req)
        except Exception: pass
    time.sleep(0.1)
    try: ctrl(dev, RIO_UPDAT, value=1)
    except Exception: pass


def _read_ready(dev, attempts=6, timeout=5000):
    for _ in range(attempts):
        ack = bulk_in(dev, 64, timeout)
        if ack:
            return ack
    return None


def reopen(timeout=25):
    """Wait for the device to (re)enumerate and return a fresh open handle."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            return open_device()
        except SystemExit:
            pass
        except Exception:
            pass
        time.sleep(1.0)
    sys.exit(f"[!] device did not re-enumerate within {timeout}s")


def connect_update_mode():
    """Open the device and get it into update mode, transparently handling the
    USB re-enumeration that RIO_UPDAT triggers when starting from normal mode.
    (Previously this required killing + restarting the flasher.)"""
    import usb.util
    print("[*] Connecting / entering update mode...")
    dev = open_device()
    _send_wake(dev)
    ack = _read_ready(dev, attempts=2, timeout=1500)
    if ack:
        print(f"[+] Device ready (already in update mode): {ack[:16].hex()}")
        return dev
    print("[*] Device re-enumerating (normal->update); reconnecting automatically...")
    try:
        usb.util.release_interface(dev, IFACE); usb.util.dispose_resources(dev)
    except Exception:
        pass
    time.sleep(1.5)
    dev = reopen(timeout=25)
    _send_wake(dev)
    ack = _read_ready(dev, attempts=8, timeout=4000)
    print(f"[{'+' if ack else '!'}] Device ready: {ack[:16].hex() if ack else 'no ACK (continuing)'}")
    return dev


def send_size(dev, size):
    buf = bytearray(64)
    struct.pack_into('<I', buf, 0, size)
    print(f"[*] Size header: 0x{size:X}")
    dev.write(EP_OUT, bytes(buf), timeout=10000)
    ack = bulk_in(dev, 64, 10000)
    print(f"[{'+' if ack else '!'}] Size ACK: {ack[:16].hex() if ack else 'none'}")


def _tag(i, n):
    if i < 2:
        return ("T0", "T1")[i]
    if i < 38:
        return f"pay{i-2}"
    return {38: "T0'(sig)", 39: "T0'(key)", 40: "T0'(rst)", 41: "T1'(skip)"}.get(i, f"pay{i-42}(p2)")


def flash(transfers, size, strict=True):
    import usb.util
    dev = connect_update_mode()
    send_size(dev, size)
    print(f"[*] Sending {len(transfers)} transfers (two-pass)...")
    t0 = time.time()
    for i, blk in enumerate(transfers):
        n = dev.write(EP_OUT, blk, timeout=TIMEOUT_MS)
        if n != BS:
            sys.exit(f"\n[!] transfer {i}: short write {n}/{BS}")
        ack = bulk_in(dev, 64, TIMEOUT_MS)
        if ack is None:
            sys.exit(f"\n[!] transfer {i}: NO ACK - aborting (device state unknown)")
        st = ack[1] if ack[1] < 128 else ack[1] - 256
        tag = _tag(i, len(transfers))
        print(f"  [{i:2d}/{len(transfers)}] {tag:>9}  ack={ack[:4].hex()} st={st:+d}")
        if ack[0] != ACK_MAGIC:
            msg = f"[!] transfer {i} ({tag}): ACK[0]=0x{ack[0]:02x} != 0x24  full={ack[:8].hex()}"
            if strict:
                sys.exit(msg + "\n    ABORTING. (pass1 errors happen before any flash write)")
            print(msg)
        if st >= 2:
            print(f"[+] device signalled DONE status {st} at transfer {i}")
            break
    # Finalize: FW_END (0x66) tells the device to leave update mode and reboot
    # into the freshly written firmware. The device may disconnect here.
    print("[*] FW_END (0x66) -> exit update mode + reboot...")
    try:
        ctrl(dev, 0x66)
    except Exception as e:
        print(f"    (FW_END ctrl returned {e} - device likely already rebooting)")
    print(f"[+] Done in {time.time()-t0:.1f}s. Device should reboot showing the new version.")
    time.sleep(3)
    try:
        usb.util.release_interface(dev, IFACE); usb.util.dispose_resources(dev)
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name in ('build', 'dryrun', 'flash'):
        p = sub.add_parser(name)
        p.add_argument('--lok', required=True)
        if name == 'build':
            p.add_argument('--out', required=True)
        if name == 'flash':
            p.add_argument('--size', default=hex(LOK_TOTAL))
            p.add_argument('--no-strict', action='store_true')
    sub.add_parser('probe')
    a = ap.parse_args()

    if a.cmd == 'probe':
        import usb.util
        dev = open_device()
        cfg = dev.get_active_configuration()
        for intf in cfg:
            for ep in intf:
                direction = usb.util.endpoint_direction(ep.bEndpointAddress)
                d = 'IN' if direction == usb.util.ENDPOINT_IN else 'OUT'
                print(f"  EP 0x{ep.bEndpointAddress:02X} {d} pkt={ep.wMaxPacketSize}")
        return

    lok = open(a.lok, 'rb').read()
    transfers = build_transfers(lok)
    _summary(transfers)

    if a.cmd == 'build':
        open(a.out, 'wb').write(b''.join(transfers))
        print(f"[+] wrote {a.out} (0x{len(transfers)*BS:X} bytes)")
    elif a.cmd == 'dryrun':
        print("[*] Dry run OK - transfers built and validated, USB not opened.")
    elif a.cmd == 'flash':
        size = int(a.size, 0)
        flash(transfers, size, strict=not a.no_strict)



if __name__ == '__main__':
    main()
