#!/usr/bin/env python3
"""
Wireshark extcap module for pit711/v2x2map ESP32-C5 ITS-G5 receiver.

Firmware/bridge serial frame format:
    magic[4] = b"ITS5"
    sec      = u32 little-endian epoch seconds
    usec     = u32 little-endian microseconds
    len      = u16 little-endian payload length
    payload  = raw IEEE 802.11 MAC frame

This extcap writes classic libpcap to Wireshark's FIFO using DLT_IEEE802_11
(link type 105), matching the v2x2map bridge recording format.

Install:
  Linux/macOS:
    pip3 install pyserial
    chmod +x v2x2map_extcap.py
    cp v2x2map_extcap.py ~/.local/lib/wireshark/extcap/   # or Wireshark About > Folders > Extcap path

  Windows:
    pip install pyserial
    Put v2x2map_extcap.py and v2x2map_extcap.bat in Wireshark's extcap folder.

Test without Wireshark:
    ./v2x2map_extcap.py --extcap-interfaces
    ./v2x2map_extcap.py --extcap-interface v2x2map --extcap-dlts
    ./v2x2map_extcap.py --extcap-interface v2x2map --extcap-config
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
import time
from dataclasses import dataclass
from typing import Iterable

MAGIC = b"ITS5"
HEADER_FMT = "<4sIIH"
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 14 bytes
MAX_FRAME_LEN_DEFAULT = 4096
DLT_IEEE802_11 = 105
INTERFACE_VALUE = "v2x2map"
EXTCAP_VERSION = "0.1.5"
DISPLAY_NAME = "V2X2MAP ESP32-C5 ITS-G5"

# Firmware emits this once at boot as a USB-stream sanity check.
# It is not an 802.11 frame, so default behavior is to drop it.
TEST_FRAME = bytes.fromhex("deadbeef0102030405060708090a0b0c")


def looks_like_ieee80211(payload: bytes) -> bool:
    # The 802.11 Frame Control protocol version is stored in bits 0..1 of
    # the first octet and is currently required to be 0. This cheaply rejects
    # framed boot/debug garbage such as DE AD BE EF before Wireshark sees it.
    return len(payload) >= 2 and (payload[0] & 0x03) == 0


ESPRESSIF_VID = 0x303A
FALLBACK_VIDS = {0x10C4, 0x1A86}  # CP210x, CH340

READ_SIZE = 4096
READ_TIMEOUT_SECONDS = 0.5
DEFAULT_RECONNECT_INTERVAL_SECONDS = 1.0
PORT_PRESENCE_CHECK_SECONDS = 1.0

ERROR_USAGE = 0
ERROR_ARG = 1
ERROR_INTERFACE = 2
ERROR_FIFO = 3
ERROR_SERIAL = 4


class CaptureStopped(Exception):
    """Raised when Wireshark closes the FIFO or capture should stop."""


class SerialDisconnected(Exception):
    """Raised when the serial stream drops and should be reopened."""


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr, flush=True)


def log_capture(args: object, *parts: object) -> None:
    """Write capture diagnostics only to an optional log file.

    Wireshark treats stderr from an extcap capture process as a user-visible
    error. Expected USB reset/reconnect events must therefore not go to stderr,
    otherwise a recoverable ESP32 reset creates a modal error popup.
    """
    path = getattr(args, "debug_log", "")
    if not path:
        return
    try:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(path, "a", encoding="utf-8") as fh:
            print(ts, *parts, file=fh, flush=True)
    except Exception:
        pass




def log_capture_path(path: str, *parts: object) -> None:
    if not path:
        return
    try:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(path, "a", encoding="utf-8") as fh:
            print(ts, *parts, file=fh, flush=True)
    except Exception:
        pass

def serial_module():
    try:
        import serial  # type: ignore
        import serial.tools.list_ports  # type: ignore
        return serial
    except Exception:
        return None


@dataclass
class PortInfo:
    device: str
    display: str
    is_default: bool = False


def list_serial_ports() -> list[PortInfo]:
    serial = serial_module()
    if serial is None:
        return []

    ports = []
    comports = list(serial.tools.list_ports.comports())

    # Prefer Espressif USB-Serial-JTAG. Fall back to common USB-UART chips.
    default_device = None
    for p in comports:
        if getattr(p, "vid", None) == ESPRESSIF_VID:
            default_device = p.device
            break
    if default_device is None:
        for p in comports:
            if getattr(p, "vid", None) in FALLBACK_VIDS:
                default_device = p.device
                break
    if default_device is None and comports:
        default_device = comports[0].device

    for p in comports:
        vid = getattr(p, "vid", None)
        pid = getattr(p, "pid", None)
        vid_pid = f" [{vid:04X}:{pid:04X}]" if vid is not None and pid is not None else ""
        desc = getattr(p, "description", "") or "serial device"
        ports.append(PortInfo(
            device=p.device,
            display=f"{p.device} - {desc}{vid_pid}",
            is_default=(p.device == default_device),
        ))
    return ports


def first_serial_port() -> str | None:
    ports = list_serial_ports()
    if not ports:
        return None
    for p in ports:
        if p.is_default:
            return p.device
    return ports[0].device


def serial_port_present(port: str) -> bool:
    if not port:
        return False
    for p in list_serial_ports():
        if p.device == port:
            return True
    return False


def extcap_version() -> None:
    print(f"extcap {{version={EXTCAP_VERSION}}}{{display={DISPLAY_NAME}}}", flush=True)


def extcap_interfaces() -> None:
    extcap_version()
    print(f"interface {{value={INTERFACE_VALUE}}}{{display={DISPLAY_NAME}}}", flush=True)


def extcap_dlts(interface: str) -> None:
    if interface != INTERFACE_VALUE:
        eprint(f"Unsupported interface: {interface}")
        sys.exit(ERROR_INTERFACE)
    print(
        f"dlt {{number={DLT_IEEE802_11}}}"
        "{name=IEEE802_11}"
        "{display=IEEE 802.11 wireless frames}",
        flush=True,
    )


def extcap_config(interface: str) -> None:
    if interface != INTERFACE_VALUE:
        eprint(f"Unsupported interface: {interface}")
        sys.exit(ERROR_INTERFACE)

    ports = list_serial_ports()
    default_port = first_serial_port() or ""

    # editselector lets the user type a path manually if auto-detection misses it.
    print(
        "arg {number=0}{call=--port}{display=Serial port}"
        "{tooltip=ESP32-C5 USB-Serial-JTAG port, for example /dev/ttyACM0 or COM7}"
        "{type=editselector}{required=true}{reload=true}"
        f"{{default={escape_extcap(default_port)}}}",
        flush=True,
    )
    print(
        "arg {number=1}{call=--baud}{display=Baud rate}"
        "{tooltip=Serial baud rate used by the firmware stream}"
        "{type=selector}{default=115200}",
        flush=True,
    )
    print(
        "arg {number=2}{call=--reset-on-start}{display=Reset device on start}"
        "{tooltip=Pulse RTS before reading, useful after flashing or a stuck stream}"
        "{type=booleanflag}{default=false}",
        flush=True,
    )
    print(
        "arg {number=3}{call=--reconnect}{display=Reconnect on USB drop}"
        "{tooltip=Keep the capture open and retry if the board disconnects or resets}"
        "{type=booleanflag}{default=true}",
        flush=True,
    )
    print(
        "arg {number=4}{call=--auto-reselect-port}{display=Auto-reselect serial port}"
        "{tooltip=If the selected port disappears, try the newly detected Espressif serial port}"
        "{type=booleanflag}{default=true}",
        flush=True,
    )
    print(
        "arg {number=5}{call=--reconnect-interval}{display=Reconnect interval seconds}"
        "{tooltip=Delay between serial reopen attempts after a USB reset or disconnect}"
        f"{{type=unsigned}}{{default={int(DEFAULT_RECONNECT_INTERVAL_SECONDS)}}}",
        flush=True,
    )
    print(
        f"arg {{number=6}}{{call=--max-frame-len}}{{display=Max frame length}}"
        "{tooltip=Discard framed payloads larger than this many bytes}"
        f"{{type=unsigned}}{{default={MAX_FRAME_LEN_DEFAULT}}}",
        flush=True,
    )
    print(
        "arg {number=7}{call=--keep-test-frame}{display=Keep firmware test frame}"
        "{tooltip=Do not drop the one-shot DE AD BE EF boot sanity frame}"
        "{type=booleanflag}{default=false}",
        flush=True,
    )
    print(
        "arg {number=8}{call=--keep-invalid-80211}{display=Keep invalid 802.11-version frames}"
        "{tooltip=Normally off. Drops framed boot/debug garbage whose 802.11 protocol version bits are not 0.}"
        "{type=booleanflag}{default=false}",
        flush=True,
    )
    print(
        "arg {number=9}{call=--debug-log}{display=Debug log file}"
        "{tooltip=Optional file path for reconnect/debug messages. Empty disables logging.}"
        "{type=string}{required=false}{default=}",
        flush=True,
    )

    for p in ports:
        print(
            f"value {{arg=0}}{{value={escape_extcap(p.device)}}}"
            f"{{display={escape_extcap(p.display)}}}"
            f"{{default={'true' if p.is_default else 'false'}}}",
            flush=True,
        )

    for baud in (115200, 230400, 460800, 921600, 1000000, 1500000, 2000000):
        print(
            f"value {{arg=1}}{{value={baud}}}{{display={baud}}}"
            f"{{default={'true' if baud == 115200 else 'false'}}}",
            flush=True,
        )


def escape_extcap(value: str) -> str:
    # Extcap fields are braced. Keep it simple and avoid breaking the grammar.
    return str(value).replace("\\", "\\\\").replace("}", "\\}").replace("{", "\\{")


class FrameReader:
    def __init__(self, max_frame_len: int = MAX_FRAME_LEN_DEFAULT):
        self.buf = bytearray()
        self.max_frame_len = max_frame_len

    def reset(self) -> None:
        self.buf.clear()

    def feed(self, chunk: bytes) -> Iterable[tuple[int, int, bytes]]:
        self.buf.extend(chunk)
        while True:
            idx = self.buf.find(MAGIC)
            if idx < 0:
                # Keep up to len(MAGIC)-1 bytes in case the next chunk completes the magic.
                if len(self.buf) > len(MAGIC) - 1:
                    del self.buf[: len(self.buf) - (len(MAGIC) - 1)]
                return
            if idx > 0:
                del self.buf[:idx]
            if len(self.buf) < HEADER_LEN:
                return

            magic, sec, usec, payload_len = struct.unpack_from(HEADER_FMT, self.buf, 0)
            if magic != MAGIC:
                del self.buf[:1]
                continue

            # Resync on bogus length. The v2x2map bridge uses 4096 as its upper bound.
            if payload_len == 0 or payload_len > self.max_frame_len:
                del self.buf[: len(MAGIC)]
                continue

            total_len = HEADER_LEN + payload_len
            if len(self.buf) < total_len:
                return

            payload = bytes(self.buf[HEADER_LEN:total_len])
            del self.buf[:total_len]

            # Clamp obviously bogus usec to keep libpcap readers happy.
            if usec >= 1_000_000:
                usec = 999_999
            yield sec, usec, payload


class PcapWriter:
    GLOBAL_HDR = struct.pack(
        "<IHHIIII",
        0xA1B2C3D4,
        2,
        4,
        0,
        0,
        262144,
        DLT_IEEE802_11,
    )

    def __init__(self, path: str):
        self.path = path
        self.fh = open(path, "wb", buffering=0)
        self.fh.write(self.GLOBAL_HDR)

    def write_packet(self, sec: int, usec: int, payload: bytes) -> None:
        try:
            self.fh.write(struct.pack("<IIII", sec, usec, len(payload), len(payload)))
            self.fh.write(payload)
        except (BrokenPipeError, OSError) as exc:
            raise CaptureStopped(str(exc)) from exc

    def close(self) -> None:
        try:
            self.fh.close()
        except Exception:
            pass


def open_serial(port: str, baud: int):
    serial = serial_module()
    if serial is None:
        raise RuntimeError("pyserial is not installed; run: pip install pyserial")

    ser = serial.Serial(port, baudrate=baud, timeout=READ_TIMEOUT_SECONDS)
    # Avoid bootloader/reset side effects on many ESP boards.
    ser.dtr = False
    ser.rts = False
    time.sleep(0.05)
    return ser


def choose_port(requested_port: str, auto_reselect_port: bool, debug_log: str = "") -> str:
    if requested_port and (not auto_reselect_port or serial_port_present(requested_port)):
        return requested_port

    detected = first_serial_port()
    if detected:
        if requested_port and detected != requested_port:
            log_capture_path(debug_log, f"Selected serial port {requested_port} is unavailable; trying {detected}")
        return detected

    return requested_port


def reopen_serial_loop(
    requested_port: str,
    baud: int,
    reconnect: bool,
    auto_reselect_port: bool,
    reconnect_interval: float,
    debug_log: str = "",
):
    while True:
        port = choose_port(requested_port, auto_reselect_port, debug_log)
        if not port:
            msg = "No serial port selected and no ESP32 serial port auto-detected"
            if not reconnect:
                raise RuntimeError(msg)
            log_capture_path(debug_log, msg)
            time.sleep(reconnect_interval)
            continue

        try:
            ser = open_serial(port, baud)
            log_capture_path(debug_log, f"Connected to {port} @ {baud}")
            return ser, port
        except Exception as exc:
            log_capture_path(debug_log, f"Cannot open serial port {port} @ {baud}: {exc}")
            if not reconnect:
                raise
            time.sleep(reconnect_interval)


def pulse_reset(ser) -> None:
    # Matches the v2x2map bridge style: pulse RTS, then clear input garbage.
    try:
        ser.rts = True
        time.sleep(0.1)
        ser.rts = False
        time.sleep(0.05)
        ser.reset_input_buffer()
    except Exception:
        pass


def close_serial_quietly(ser) -> None:
    try:
        ser.close()
    except Exception:
        pass


def read_live_serial(ser, active_port: str, reconnect: bool) -> bytes:
    serial = serial_module()
    serial_exceptions = (OSError,)
    if serial is not None and hasattr(serial, "SerialException"):
        serial_exceptions = (OSError, serial.SerialException)  # type: ignore[attr-defined]

    try:
        chunk = ser.read(READ_SIZE)
    except serial_exceptions as exc:
        raise SerialDisconnected(f"serial read failed on {active_port}: {exc}") from exc

    # pyserial sometimes returns empty forever after a USB reset instead of raising.
    # Do not treat idle traffic as a disconnect; only reconnect if the OS no longer
    # enumerates the selected device.
    if not chunk and reconnect and active_port and not serial_port_present(active_port):
        raise SerialDisconnected(f"serial port disappeared: {active_port}")

    return chunk


def extcap_capture(
    fifo: str,
    port: str,
    baud: int,
    reset_on_start: bool,
    reconnect: bool,
    auto_reselect_port: bool,
    reconnect_interval: float,
    max_frame_len: int,
    keep_test_frame: bool,
    keep_invalid_80211: bool,
    debug_log: str = "",
) -> int:
    if not fifo:
        eprint("Missing --fifo")
        return ERROR_FIFO

    writer = None
    ser = None
    first_connect = True
    last_port_check = 0.0

    try:
        writer = PcapWriter(fifo)
        reader = FrameReader(max_frame_len=max_frame_len)

        while True:
            try:
                ser, active_port = reopen_serial_loop(
                    requested_port=port,
                    baud=baud,
                    reconnect=reconnect,
                    auto_reselect_port=auto_reselect_port,
                    reconnect_interval=reconnect_interval,
                    debug_log=debug_log,
                )

                # A reconnect can split a frame. Drop partial bytes so the next
                # packet starts from a clean ITS5 boundary.
                reader.reset()

                if reset_on_start and first_connect:
                    pulse_reset(ser)
                    reader.reset()
                first_connect = False
                last_port_check = time.monotonic()

                while True:
                    chunk = read_live_serial(ser, active_port, reconnect)
                    if not chunk:
                        now = time.monotonic()
                        if reconnect and now - last_port_check >= PORT_PRESENCE_CHECK_SECONDS:
                            last_port_check = now
                            if active_port and not serial_port_present(active_port):
                                raise SerialDisconnected(f"serial port disappeared: {active_port}")
                        continue

                    for sec, usec, payload in reader.feed(chunk):
                        if not keep_test_frame and payload == TEST_FRAME:
                            continue
                        if not keep_invalid_80211 and not looks_like_ieee80211(payload):
                            continue
                        writer.write_packet(sec, usec, payload)

            except KeyboardInterrupt:
                return 0
            except CaptureStopped:
                return 0
            except SerialDisconnected as exc:
                log_capture_path(debug_log, f"{exc}; waiting for reconnect")
                reader.reset()
                if ser is not None:
                    close_serial_quietly(ser)
                    ser = None
                if not reconnect:
                    return ERROR_SERIAL
                time.sleep(reconnect_interval)
            except Exception as exc:
                log_capture_path(debug_log, f"Serial capture error: {exc}")
                reader.reset()
                if ser is not None:
                    close_serial_quietly(ser)
                    ser = None
                if not reconnect:
                    return ERROR_SERIAL
                time.sleep(reconnect_interval)
    finally:
        if ser is not None:
            close_serial_quietly(ser)
        if writer is not None:
            writer.close()


def close_fifo(fifo: str) -> None:
    # Lets Wireshark unblock cleanly on startup errors.
    if fifo:
        try:
            with open(fifo, "wb", buffering=0):
                pass
        except Exception:
            pass


def positive_int(value: str) -> int:
    try:
        n = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if n <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return n


def positive_float(value: str) -> float:
    try:
        n = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if n <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=os.path.basename(sys.argv[0]),
        description="Wireshark extcap for V2X2MAP ESP32-C5 ITS-G5 receiver",
    )

    # Wireshark/extcap arguments.
    p.add_argument("--extcap-interfaces", action="store_true")
    p.add_argument("--extcap-interface", default="")
    p.add_argument("--extcap-dlts", action="store_true")
    p.add_argument("--extcap-config", action="store_true")
    p.add_argument("--extcap-version", nargs="?", const="", default=None)
    p.add_argument("--extcap-reload-option", default="")
    p.add_argument("--extcap-capture-filter", default="")
    p.add_argument("--capture", action="store_true")
    p.add_argument("--fifo", default="")
    p.add_argument("--extcap-fifo", default="")
    p.add_argument("--extcap-control-in", default="")
    p.add_argument("--extcap-control-out", default="")

    # Interface-specific arguments.
    p.add_argument("--script-version", default="")
    p.add_argument("--port", default="")
    p.add_argument("--baud", type=positive_int, default=115200)
    p.add_argument("--reset-on-start", action="store_true")
    p.add_argument("--reconnect", dest="reconnect", action="store_true", default=True)
    p.add_argument("--no-reconnect", dest="reconnect", action="store_false")
    p.add_argument("--auto-reselect-port", dest="auto_reselect_port", action="store_true", default=True)
    p.add_argument("--no-auto-reselect-port", dest="auto_reselect_port", action="store_false")
    p.add_argument("--reconnect-interval", type=positive_float, default=DEFAULT_RECONNECT_INTERVAL_SECONDS)
    p.add_argument("--max-frame-len", type=positive_int, default=MAX_FRAME_LEN_DEFAULT)
    p.add_argument("--keep-test-frame", action="store_true")
    p.add_argument("--keep-invalid-80211", action="store_true")
    p.add_argument("--debug-log", default="")

    # Manual utility.
    p.add_argument("--list-ports", action="store_true")

    return p


def main() -> int:
    parser = build_parser()
    args, _unknown = parser.parse_known_args()

    fifo = args.fifo or args.extcap_fifo

    if args.list_ports:
        for p in list_serial_ports():
            print(p.display)
        return 0

    if args.extcap_version is not None and not args.extcap_interfaces:
        extcap_version()
        return 0

    if args.extcap_interfaces or not args.extcap_interface:
        extcap_interfaces()
        return 0

    if args.extcap_interface != INTERFACE_VALUE:
        eprint(f"Unsupported interface: {args.extcap_interface}")
        close_fifo(fifo)
        return ERROR_INTERFACE

    if args.extcap_dlts:
        extcap_dlts(args.extcap_interface)
        return 0

    if args.extcap_config:
        extcap_config(args.extcap_interface)
        return 0

    # This extcap does not implement capture filters. Wireshark display filters still work.
    if args.extcap_capture_filter and not args.capture:
        return 0

    if args.capture:
        return extcap_capture(
            fifo=fifo,
            port=args.port,
            baud=args.baud,
            reset_on_start=args.reset_on_start,
            reconnect=args.reconnect,
            auto_reselect_port=args.auto_reselect_port,
            reconnect_interval=args.reconnect_interval,
            max_frame_len=args.max_frame_len,
            keep_test_frame=args.keep_test_frame,
            keep_invalid_80211=args.keep_invalid_80211,
            debug_log=args.debug_log,
        )

    parser.print_usage(sys.stderr)
    return ERROR_USAGE


if __name__ == "__main__":
    sys.exit(main())
