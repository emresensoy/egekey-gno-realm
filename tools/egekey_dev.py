#!/usr/bin/env python3
"""Server-side helper for the EgeKey board reached through tools/egekey_bridge.py.

Run with the ESP-IDF Python (it has esptool and pyserial):

    tools/egekey_dev.py flash                 # write firmware/build to the board
    tools/egekey_dev.py flash --build DIR     # another build directory (eFuse-burning builds refused)
    tools/egekey_dev.py monitor -t 20 --reset # reset, then log serial output for 20 s
    tools/egekey_dev.py monitor --send info --send test -t 15
    tools/egekey_dev.py reboot-test -n 2      # "reboot" twice, collect EGEKEY_TEST lines
    tools/egekey_dev.py verify                # run host/gnoverify on the collected log

Serial output is appended to logs/serial.log (one file for the whole session).
"""
import argparse
import os
import pathlib
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "firmware" / "build"
LOG = ROOT / "logs" / "serial.log"
URL = os.environ.get("EGEKEY_PORT", "rfc2217://127.0.0.1:47217?ign_set_control")
# socket:// = the StebriTra serial bridge (raw data port; control port = data port + 1 takes
# one text command per connection: "bootloader", "reset", "status").
CTRL = int(os.environ.get("EGEKEY_CTRL", "0")) or (int(URL.rsplit(":", 1)[1]) + 1 if URL.startswith("socket://") else 0)


def ctrl(cmd):
    import socket

    with socket.create_connection(("127.0.0.1", CTRL), timeout=10) as c:
        c.sendall(cmd.encode() + b"\n")
        reply = c.recv(100).decode(errors="replace").strip()
    print(f"control {cmd}: {reply}", flush=True)
    return reply == "ok" or cmd == "status"


def open_port():
    import serial

    s = serial.serial_for_url(URL, timeout=0.2, do_not_open=True)
    s.dtr = False
    s.rts = False
    s.open()
    return s


def hard_reset(s):
    if CTRL:
        ctrl("reset")
        return
    # The bridge turns RTS on -> off into a local hard reset of the ESP32-S3.
    s.rts = True
    time.sleep(0.1)
    s.rts = False


def capture(s, seconds, sends=(), stop_after=None):
    """Reads lines for `seconds`; sends each command after the first output pause."""
    LOG.parent.mkdir(exist_ok=True)
    lines = []
    buf = b""
    pending = list(sends)
    end = time.time() + seconds
    last_rx = time.time()
    with LOG.open("a", encoding="utf-8") as log:
        log.write(f"\n# ---- {time.strftime('%Y-%m-%d %H:%M:%S')} capture {seconds}s sends={list(sends)}\n")
        while time.time() < end:
            data = s.read(4096)
            if data:
                last_rx = time.time()
                buf += data
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    line = raw.decode("utf-8", "replace").rstrip("\r")
                    print(line, flush=True)
                    log.write(line + "\n")
                    lines.append(line)
                    if stop_after and sum(stop_after in l for l in lines) >= 1 and not pending:
                        end = min(end, time.time() + 1.0)
            elif pending and time.time() - last_rx > 1.0:
                cmd = pending.pop(0)
                print(f">>> {cmd}", flush=True)
                log.write(f">>> {cmd}\n")
                s.write((cmd + "\n").encode())
                last_rx = time.time()
    return lines


# Options that make the bootloader or the app burn ESP32-S3 eFuses on first boot (one-time,
# irreversible). The owner forbids any permanent change to the ESP32 or the SE050 (2026-12-13),
# so a build with any of them is never flashed by this tool.
EFUSE_BURNING = (
    "CONFIG_SECURE_BOOT",
    "CONFIG_SECURE_FLASH_ENC_ENABLED",
    "CONFIG_SECURE_DISABLE_ROM_DL_MODE",
    "CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE",
    "CONFIG_NVS_SEC_KEY_PROTECT_USING_HMAC",
)


def efuse_burning_options(build=BUILD):
    header = build / "config" / "sdkconfig.h"
    if not header.exists():
        sys.exit(f"missing {header}: build first")
    found = []
    for line in header.read_text().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "#define" and parts[2] == "1" and parts[1] in EFUSE_BURNING:
            found.append(parts[1])
    return found


def cmd_flash(args):
    build = pathlib.Path(args.build).resolve()
    flash_args = build / "flash_args"
    if not flash_args.exists():
        sys.exit(f"build first: no {flash_args}")
    burning = efuse_burning_options(build)
    if burning:
        sys.exit("refusing to flash: this build would burn eFuses on first boot: " + ", ".join(burning))
    before, after = ("no_reset", "no_reset") if CTRL else ("default_reset", "hard_reset")
    if CTRL and not ctrl("bootloader"):
        sys.exit("bridge could not enter download mode")
    if CTRL:
        time.sleep(2)  # the COM port re-enumerates in download mode
    cmd = [sys.executable, "-m", "esptool", "--chip", "esp32s3", "-p", URL, "-b", "460800",
           "--before", before, "--after", after, "write_flash", "@flash_args"]
    print(" ".join(cmd))
    rc = subprocess.call(cmd, cwd=build)
    if CTRL:
        time.sleep(0.5)
        ctrl("reset")
    sys.exit(rc)


def cmd_monitor(args):
    s = open_port()
    if args.reset:
        hard_reset(s)
    capture(s, args.time, args.send)
    s.close()


def cmd_reboot_test(args):
    s = open_port()
    capture(s, 3, ["info"])
    for i in range(args.n):
        print(f"=== reboot {i + 1}/{args.n}", flush=True)
        s.write(b"reboot\n")
        time.sleep(0.5)
        try:
            capture(s, args.time, stop_after="EGEKEY_OBJECTS")
        except Exception as e:  # the USB port may drop during the restart
            print(f"(port dropped: {e}; reconnecting)")
            s.close()
            time.sleep(2)
            s = open_port()
            capture(s, args.time, stop_after="EGEKEY_OBJECTS")
    s.close()


def cmd_verify(args):
    tool = ROOT / "host" / "gnoverify" / "gnoverify"
    if not tool.exists():
        subprocess.check_call(["/opt/go/bin/go", "build", "-o", str(tool), "."], cwd=tool.parent)
    sys.exit(subprocess.call([str(tool), "-log", str(args.log)]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("flash")
    f.add_argument("--build", default=str(BUILD), help="build directory (default firmware/build)")
    m = sub.add_parser("monitor")
    m.add_argument("-t", "--time", type=float, default=15)
    m.add_argument("--reset", action="store_true", help="hard reset the board first")
    m.add_argument("--send", action="append", default=[], help="command to send (test, info, reboot)")
    r = sub.add_parser("reboot-test")
    r.add_argument("-n", type=int, default=2)
    r.add_argument("-t", "--time", type=float, default=20)
    v = sub.add_parser("verify")
    v.add_argument("--log", default=str(LOG))
    args = ap.parse_args()
    {"flash": cmd_flash, "monitor": cmd_monitor, "reboot-test": cmd_reboot_test, "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    main()
