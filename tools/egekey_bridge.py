#!/usr/bin/env python3
"""EgeKey USB bridge: shares the board's serial port with a build server over SSH.

Run this on the PC the board is plugged into (Windows, macOS or Linux):

    python egekey_bridge.py --ssh me@build-server             # COM7 on Windows
    python egekey_bridge.py --port COM5 --ssh me@build-server

What it does:
  1. Serves the serial port as RFC 2217 on 127.0.0.1:47217 (this PC only).
  2. Opens an SSH reverse tunnel so the server reaches it at 127.0.0.1:47217 (server only).
  3. Performs the ESP32-S3 USB-Serial/JTAG reset sequences locally, because DTR/RTS timing
     does not survive the network. esptool on the server then works with
     --port "rfc2217://127.0.0.1:47217?ign_set_control".

Nothing is listening on a public address: both ends of the tunnel are localhost.
The serial port is opened only while the server is connected, and is free otherwise.
Stop with Ctrl+C.

Needs Python 3.8+ and the OpenSSH client (built into Windows 10/11). pyserial is installed
automatically for the current user if it is missing.
"""
import argparse
import logging
import os
import socket
import subprocess
import sys
import threading
import time

DEFAULT_PORT = "COM7" if sys.platform == "win32" else "/dev/ttyACM0"
TUNNEL_PORT = 47217


def ensure_pyserial():
    try:
        import serial  # noqa: F401
        import serial.rfc2217  # noqa: F401
    except ImportError:
        print("pyserial missing: installing it for this user...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--user", "pyserial"])
        import site
        import importlib

        sys.path.append(site.getusersitepackages())
        importlib.invalidate_caches()


ensure_pyserial()
import serial  # noqa: E402
import serial.rfc2217  # noqa: E402
from serial.rfc2217 import (  # noqa: E402
    COM_PORT_OPTION,
    SET_CONTROL,
    SET_CONTROL_DTR_OFF,
    SET_CONTROL_DTR_ON,
    SET_CONTROL_RTS_OFF,
    SET_CONTROL_RTS_ON,
)

log = logging.getLogger("bridge")


# ---- reset sequences (same as esptool's USBJTAGSerialReset / HardReset with uses_usb) ----
def _rts(port, state):
    port.rts = state
    port.dtr = port.dtr  # Windows usbser.sys sends the line state only on a DTR write


def _dtr(port, state):
    port.dtr = state


def reset_to_bootloader(port):
    _rts(port, False)
    _dtr(port, False)
    time.sleep(0.1)
    _dtr(port, True)
    _rts(port, False)
    time.sleep(0.1)
    _rts(port, True)
    _dtr(port, False)
    _rts(port, True)
    time.sleep(0.1)
    _dtr(port, False)
    _rts(port, False)


def hard_reset(port):
    _rts(port, True)
    time.sleep(0.2)
    _rts(port, False)
    time.sleep(0.2)


class EspPortManager(serial.rfc2217.PortManager):
    """Turns the client's DTR/RTS pattern into a local reset of the ESP32-S3.

    Only transitions count, so connecting (which sends the client's idle line state)
    never resets the chip:
      RTS on, then DTR on while RTS is on  -> reset into the bootloader (esptool connect)
      RTS on, then RTS off with no DTR pulse -> hard reset into the firmware
    The lines themselves are never forwarded; a reset sequence runs locally in a thread.
    """

    def __init__(self, serial_port, connection, logger=None):
        self.rts_on = False
        self.dtr_pulse = False
        self.resetting = threading.Lock()
        super().__init__(serial_port, connection, logger)

    def _run(self, fn, name):
        def worker():
            if not self.resetting.acquire(blocking=False):
                return
            try:
                log.info("%s", name)
                fn(self.serial)
            except (serial.SerialException, OSError) as e:
                log.warning("%s failed: %s", name, e)
            finally:
                self.resetting.release()

        threading.Thread(target=worker, daemon=True).start()

    def _telnet_process_subnegotiation(self, suboption):
        if suboption[0:1] == COM_PORT_OPTION and suboption[1:2] == SET_CONTROL:
            value = suboption[2:3]
            if value == SET_CONTROL_RTS_ON:
                if not self.rts_on:
                    self.dtr_pulse = False
                self.rts_on = True
                return
            if value == SET_CONTROL_DTR_ON:
                if self.rts_on and not self.dtr_pulse:
                    self.dtr_pulse = True
                    self._run(reset_to_bootloader, "reset into bootloader")
                return
            if value == SET_CONTROL_RTS_OFF:
                if self.rts_on and not self.dtr_pulse:
                    self._run(hard_reset, "hard reset (run firmware)")
                self.rts_on = False
                return
            if value == SET_CONTROL_DTR_OFF:
                return
        super()._telnet_process_subnegotiation(suboption)


class Redirector:
    def __init__(self, ser, sock):
        self.serial = ser
        self.socket = sock
        self.alive = True
        self.lock = threading.Lock()
        self.rfc2217 = EspPortManager(self.serial, self, logger=None)

    def write(self, data):  # used by PortManager for telnet replies
        with self.lock:
            self.socket.sendall(data)

    def reader(self):
        while self.alive:
            try:
                data = self.serial.read(self.serial.in_waiting or 1)
                if data:
                    self.write(b"".join(self.rfc2217.escape(data)))
            except (serial.SerialException, OSError) as e:
                # The USB port can drop for a moment when the chip resets: reopen it.
                if not self.alive:
                    break
                log.warning("serial read error (%s): reopening", e)
                self.reopen()
            except socket.error:
                break
        self.alive = False

    def reopen(self):
        try:
            self.serial.close()
        except Exception:
            pass
        for _ in range(40):
            if not self.alive:
                return
            time.sleep(0.25)
            try:
                self.serial.open()
                log.info("serial port reopened")
                return
            except (serial.SerialException, OSError):
                continue
        log.error("serial port did not come back")
        self.alive = False

    def run(self):
        t = threading.Thread(target=self.reader, daemon=True)
        t.start()
        while self.alive:
            try:
                data = self.socket.recv(4096)
            except OSError as e:
                log.info("client socket closed (%s)", e)
                break
            if not data:
                break
            try:
                # filter() also applies line settings (baud, DTR/RTS) to the port.
                payload = b"".join(self.rfc2217.filter(data))
                if payload:
                    self.serial.write(payload)
            except (serial.SerialException, OSError) as e:
                log.warning("serial port error (%s)", e)
        self.alive = False
        t.join(2)


def serve(port_name, listen_port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", listen_port))
    srv.listen(1)
    log.info("RFC 2217 server for %s on 127.0.0.1:%d", port_name, listen_port)
    while True:
        conn, addr = srv.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        log.info("server connected")
        try:
            ser = serial.serial_for_url(port_name, do_not_open=True)
            ser.timeout = 0.05
            ser.dtr = False  # opening must not reset or strap the chip
            ser.rts = False
            ser.open()
        except (serial.SerialException, OSError) as e:
            log.error("cannot open %s: %s (is another program using it?)", port_name, e)
            conn.close()
            continue
        try:
            Redirector(ser, conn).run()
        finally:
            try:
                ser.close()
            except Exception:
                pass
            conn.close()
            log.info("server disconnected; %s released", port_name)


def tunnel(target, remote_port, local_port, extra):
    cmd = ["ssh", "-N", "-o", "StrictHostKeyChecking=accept-new",
           "-o", "ExitOnForwardFailure=yes",
           "-o", "ServerAliveInterval=15",
           "-o", "ServerAliveCountMax=3",
           "-R", f"127.0.0.1:{remote_port}:127.0.0.1:{local_port}"] + extra + [target]
    while True:
        log.info("SSH tunnel: %s", " ".join(cmd))
        try:
            rc = subprocess.call(cmd)
        except FileNotFoundError:
            log.error("ssh not found. Install the OpenSSH client, or run with --no-ssh and add "
                      "-R 127.0.0.1:%d:127.0.0.1:%d to your own SSH connection.", remote_port, local_port)
            return
        log.warning("SSH tunnel ended (code %s); reconnecting in 5 s", rc)
        time.sleep(5)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default=DEFAULT_PORT, help=f"serial port of the board (default {DEFAULT_PORT})")
    ap.add_argument("--ssh", help="SSH target (user@host of the build server); required unless --no-ssh")
    ap.add_argument("--ssh-arg", action="append", default=[], help="extra ssh argument, e.g. --ssh-arg=-i --ssh-arg=key")
    ap.add_argument("--tcp-port", type=int, default=TUNNEL_PORT, help=f"port on both ends (default {TUNNEL_PORT})")
    ap.add_argument("--no-ssh", action="store_true", help="only serve locally; open the tunnel yourself")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    if not args.no_ssh and not args.ssh:
        ap.error("give --ssh user@host, or --no-ssh")

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    threading.Thread(target=serve, args=(args.port, args.tcp_port), daemon=True).start()
    if not args.no_ssh:
        threading.Thread(target=tunnel, args=(args.ssh, args.tcp_port, args.tcp_port, args.ssh_arg),
                         daemon=True).start()
    log.info("bridge running; leave this window open. Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log.info("stopped")


if __name__ == "__main__":
    main()
