"""Android (Galaxy) wireless ADB + Linux /dev/uhid virtual Mouse & Keyboard bridge.

Enables zero-app-install, ultra-low-latency mouse & keyboard control over Wireless Debugging
by injecting composite USB HID reports directly into Android's /dev/uhid kernel interface.
"""

from __future__ import annotations

import base64
import logging
import queue
import re
import shlex
import struct
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from shared.protocol import MouseButton, MouseEventType

logger = logging.getLogger(__name__)

# Linux UHID event opcodes (linux/uhid.h)
UHID_DESTROY = 1
UHID_CREATE2 = 11
UHID_INPUT2 = 12
BUS_VIRTUAL = 0x06

# Report IDs for our composite HID device (Mouse + Keyboard)
REPORT_ID_MOUSE = 1
REPORT_ID_KEYBOARD = 2

# Standard USB HID Report Descriptor:
# - Report ID 1: 5-button relative mouse + X/Y (-127..127) + vertical wheel + horizontal pan
# - Report ID 2: Standard 6KRO keyboard (1B modifier bitmask, 1B reserved, 6B key usage array)
COMPOSITE_HID_DESCRIPTOR = bytes(
    [
        # === Mouse Collection (Report ID 1) ===
        0x05, 0x01,        # Usage Page (Generic Desktop)
        0x09, 0x02,        # Usage (Mouse)
        0xA1, 0x01,        # Collection (Application)
        0x85, REPORT_ID_MOUSE,  # Report ID (1)
        0x09, 0x01,        #   Usage (Pointer)
        0xA1, 0x00,        #   Collection (Physical)
        # 5 Mouse Buttons
        0x05, 0x09,        #     Usage Page (Button)
        0x19, 0x01,        #     Usage Minimum (1)
        0x29, 0x05,        #     Usage Maximum (5)
        0x15, 0x00,        #     Logical Minimum (0)
        0x25, 0x01,        #     Logical Maximum (1)
        0x95, 0x05,        #     Report Count (5)
        0x75, 0x01,        #     Report Size (1)
        0x81, 0x02,        #     Input (Data, Variable, Absolute)
        # 3-bit padding
        0x95, 0x01,        #     Report Count (1)
        0x75, 0x03,        #     Report Size (3)
        0x81, 0x01,        #     Input (Constant)
        # Relative X, Y, Vertical Wheel
        0x05, 0x01,        #     Usage Page (Generic Desktop)
        0x09, 0x30,        #     Usage (X)
        0x09, 0x31,        #     Usage (Y)
        0x09, 0x38,        #     Usage (Wheel)
        0x15, 0x81,        #     Logical Minimum (-127)
        0x25, 0x7F,        #     Logical Maximum (127)
        0x75, 0x08,        #     Report Size (8)
        0x95, 0x03,        #     Report Count (3)
        0x81, 0x06,        #     Input (Data, Variable, Relative)
        # Horizontal Wheel (AC Pan)
        0x05, 0x0C,        #     Usage Page (Consumer)
        0x0A, 0x38, 0x02,  #     Usage (AC Pan)
        0x15, 0x81,        #     Logical Minimum (-127)
        0x25, 0x7F,        #     Logical Maximum (127)
        0x75, 0x08,        #     Report Size (8)
        0x95, 0x01,        #     Report Count (1)
        0x81, 0x06,        #     Input (Data, Variable, Relative)
        0xC0,              #   End Collection
        0xC0,              # End Collection
        # === Keyboard Collection (Report ID 2) ===
        0x05, 0x01,        # Usage Page (Generic Desktop)
        0x09, 0x06,        # Usage (Keyboard)
        0xA1, 0x01,        # Collection (Application)
        0x85, REPORT_ID_KEYBOARD,  # Report ID (2)
        # 8 Modifier bits (LCtrl..RGui)
        0x05, 0x07,        #   Usage Page (Keyboard/Keypad)
        0x19, 0xE0,        #   Usage Minimum (224)
        0x29, 0xE7,        #   Usage Maximum (231)
        0x15, 0x00,        #   Logical Minimum (0)
        0x25, 0x01,        #   Logical Maximum (1)
        0x75, 0x01,        #   Report Size (1)
        0x95, 0x08,        #   Report Count (8)
        0x81, 0x02,        #   Input (Data, Variable, Absolute)
        # Reserved byte
        0x95, 0x01,        #   Report Count (1)
        0x75, 0x08,        #   Report Size (8)
        0x81, 0x01,        #   Input (Constant)
        # 6-key rollover array
        0x95, 0x06,        #   Report Count (6)
        0x75, 0x08,        #   Report Size (8)
        0x15, 0x00,        #   Logical Minimum (0)
        0x25, 0xE7,        #   Logical Maximum (231)
        0x05, 0x07,        #   Usage Page (Keyboard/Keypad)
        0x19, 0x00,        #   Usage Minimum (0)
        0x29, 0xE7,        #   Usage Maximum (231)
        0x81, 0x00,        #   Input (Data, Array)
        0xC0,              # End Collection
    ]
)

# Win32 Virtual-Key -> USB HID Usage ID (Page 0x07)
VK_TO_HID_MODIFIER: dict[int, int] = {
    0xA2: 0x01,  # VK_LCONTROL -> Left Ctrl
    0x11: 0x01,  # VK_CONTROL  -> Left Ctrl
    0xA0: 0x02,  # VK_LSHIFT   -> Left Shift
    0x10: 0x02,  # VK_SHIFT    -> Left Shift
    0xA4: 0x04,  # VK_LMENU    -> Left Alt
    0x12: 0x04,  # VK_MENU     -> Left Alt
    0x5B: 0x08,  # VK_LWIN     -> Left GUI (Home on Android)
    0xA3: 0x10,  # VK_RCONTROL -> Right Ctrl
    0xA1: 0x20,  # VK_RSHIFT   -> Right Shift
    0xA5: 0x40,  # VK_RMENU    -> Right Alt (Hangul toggle on Korean Android)
    0x5C: 0x80,  # VK_RWIN     -> Right GUI
}

VK_TO_HID_USAGE: dict[int, int] = {
    **{0x41 + i: 0x04 + i for i in range(26)},
    0x31: 0x1E, 0x32: 0x1F, 0x33: 0x20, 0x34: 0x21, 0x35: 0x22,
    0x36: 0x23, 0x37: 0x24, 0x38: 0x25, 0x39: 0x26, 0x30: 0x27,
    0x0D: 0x28, 0x1B: 0x29, 0x08: 0x2A, 0x09: 0x2B, 0x20: 0x2C,
    0xBD: 0x2D, 0xBB: 0x2E, 0xDB: 0x2F, 0xDD: 0x30, 0xDC: 0x31,
    0xBA: 0x33, 0xDE: 0x34, 0xC0: 0x35, 0xBC: 0x36, 0xBE: 0x37,
    0xBF: 0x38, 0x14: 0x39,
    **{0x70 + i: 0x3A + i for i in range(12)},
    0x2C: 0x46, 0x13: 0x48, 0x2D: 0x49, 0x24: 0x4A, 0x21: 0x4B,
    0x2E: 0x4C, 0x23: 0x4D, 0x22: 0x4E, 0x27: 0x4F, 0x25: 0x50,
    0x28: 0x51, 0x26: 0x52,
    0x15: 0x90, 0x19: 0x91,
    0xAD: 0x7F, 0xAF: 0x80, 0xAE: 0x81,
}


def pack_uhid_create2(
    name: str = "CrossFlow Virtual HID",
    rd_data: bytes = COMPOSITE_HID_DESCRIPTOR,
    vendor: int = 0x18D1,
    product: int = 0xCF01,
) -> bytes:
    """Build a Linux `struct uhid_event` (UHID_CREATE2) binary frame."""
    name_b = name.encode("utf-8")[:127].ljust(128, b"\x00")
    phys_b = b"crossflow/uhid".ljust(64, b"\x00")
    uniq_b = b"cf-uhid-01".ljust(64, b"\x00")
    header = struct.pack(
        "<I128s64s64sHHIIII",
        UHID_CREATE2,
        name_b,
        phys_b,
        uniq_b,
        len(rd_data),
        BUS_VIRTUAL,
        vendor,
        product,
        1,
        0,
    )
    return header + rd_data


def pack_uhid_input2(report: bytes) -> bytes:
    """Build a compact Linux `struct uhid_event` (UHID_INPUT2) binary frame."""
    return struct.pack("<IH", UHID_INPUT2, len(report)) + report


def pack_uhid_destroy() -> bytes:
    """Build a Linux `struct uhid_event` (UHID_DESTROY) binary frame."""
    return struct.pack("<I", UHID_DESTROY)


def pack_mouse_hid_report(buttons_mask: int, dx: int, dy: int, wheel: int = 0, pan: int = 0) -> bytes:
    """Pack a 6-byte HID report for Report ID 1 (Mouse)."""
    def clamp8(v: int) -> int:
        return max(-127, min(127, int(v)))

    return struct.pack(
        "<BBbbbb",
        REPORT_ID_MOUSE,
        buttons_mask & 0x1F,
        clamp8(dx),
        clamp8(dy),
        clamp8(wheel),
        clamp8(pan),
    )


def pack_keyboard_hid_report(modifiers_mask: int, pressed_usages: list[int]) -> bytes:
    """Pack a 9-byte HID report for Report ID 2 (Keyboard)."""
    keys = [u & 0xFF for u in pressed_usages[:6]]
    while len(keys) < 6:
        keys.append(0)
    return struct.pack("<BBB6B", REPORT_ID_KEYBOARD, modifiers_mask & 0xFF, 0, *keys)


def encode_mksh_octal_line(frame: bytes) -> bytes:
    """Encode raw bytes as mksh `print -n` octal escapes (zero subprocess fork per event, #19)."""
    return ("".join(f"\\0{b:03o}" for b in frame) + "\n").encode("ascii")


@dataclass
class AdbDeviceInfo:
    serial: str
    state: str
    model: str = "Android"
    width: int = 1080
    height: int = 2340
    dpi_scale: float = 2.5
    hardware_id: str = ""


def _run_adb(adb_path: str, args: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [adb_path, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=creationflags,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except FileNotFoundError:
        return -1, "", f"ADB 실행 파일을 찾을 수 없습니다: {adb_path}"
    except subprocess.TimeoutExpired:
        return -2, "", "ADB 명령 응답 시간 초과"
    except Exception as exc:
        return -3, "", str(exc)


def adb_pair_wireless(adb_path: str, host_port: str, pairing_code: str) -> tuple[bool, str]:
    """Pair with an Android 11+ device via Wireless Debugging (`adb pair IP:PORT CODE`)."""
    rc, out, err = _run_adb(adb_path, ["pair", host_port.strip(), pairing_code.strip()], timeout=15.0)
    combined = (out + "\n" + err).strip()
    if rc == 0 and ("Successfully paired" in combined or "paired" in combined.lower()):
        return True, combined or "무선 디버깅 페어링 성공"
    return False, combined or "무선 디버깅 페어링 실패"


def adb_connect_wireless(adb_path: str, host_port: str) -> tuple[bool, str]:
    """Connect to an Android device over TCP/IP (`adb connect IP:PORT`)."""
    rc, out, err = _run_adb(adb_path, ["connect", host_port.strip()], timeout=10.0)
    combined = (out + "\n" + err).strip()
    if rc == 0 and ("connected to" in combined.lower() or "already connected" in combined.lower()):
        return True, combined
    return False, combined or "ADB 무선 연결 실패"


def adb_get_device_serialno(adb_path: str, transport_serial: str) -> str:
    """Query hardware-stable device ID (`ro.serialno` / `android_id`) independent of wireless port (#20)."""
    for cmd in (["shell", "getprop", "ro.serialno"], ["shell", "settings", "get", "secure", "android_id"]):
        rc, out, _ = _run_adb(adb_path, ["-s", transport_serial, *cmd], timeout=4.0)
        cleaned = re.sub(r"[^A-Za-z0-9._-]", "", out.strip())
        if rc == 0 and cleaned and cleaned.lower() not in ("unknown", "null", "none"):
            return cleaned
    # Fallback: strip ephemeral port from IP:PORT
    host_only = transport_serial.split(":")[0] if ":" in transport_serial else transport_serial
    return re.sub(r"[^A-Za-z0-9._-]", "_", host_only) or "android"


def adb_query_display(adb_path: str, serial: str) -> tuple[int, int, float]:
    """Query Android screen resolution (`wm size`) and density (`wm density`)."""
    w, h, scale = 1080, 2340, 2.5
    rc, out, _ = _run_adb(adb_path, ["-s", serial, "shell", "wm", "size"], timeout=5.0)
    if rc == 0:
        matches = re.findall(r"(\d+)\s*x\s*(\d+)", out)
        if matches:
            w, h = int(matches[-1][0]), int(matches[-1][1])
    rc2, out2, _ = _run_adb(adb_path, ["-s", serial, "shell", "wm", "density"], timeout=5.0)
    if rc2 == 0:
        dmatches = re.findall(r":\s*(\d+)", out2)
        if dmatches:
            dpi = int(dmatches[-1])
            if dpi > 0:
                scale = round(dpi / 160.0, 2)
    return w, h, scale


def adb_list_devices(adb_path: str = "adb") -> list[AdbDeviceInfo]:
    """Return all currently connected ADB devices (USB or Wireless)."""
    rc, out, _ = _run_adb(adb_path, ["devices", "-l"], timeout=5.0)
    if rc != 0:
        return []
    devices: list[AdbDeviceInfo] = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        model = serial
        for token in parts[2:]:
            if token.startswith("model:"):
                model = token.split(":", 1)[1].replace("_", " ")
                break
        w, h, scale = (1080, 2340, 2.5)
        hw_id = ""
        if state == "device":
            w, h, scale = adb_query_display(adb_path, serial)
            hw_id = adb_get_device_serialno(adb_path, serial)
        devices.append(
            AdbDeviceInfo(
                serial=serial,
                state=state,
                model=model,
                width=w,
                height=h,
                dpi_scale=scale,
                hardware_id=hw_id,
            )
        )
    return devices


class AdbUhidBridge:
    """Implements VirtualTargetBridge for controlling an Android device via ADB + /dev/uhid.

    Improvements:
    - Zero-fork `mksh` builtin `print -n` loop on Android (falls back to `base64 -d` if unsupported) (#19).
    - Mouse move delta coalescing (~8ms) to keep wireless ADB latency crisp under high-DPI mice (#19).
    - Dedicated process-exit watcher + `is_connected` notification so ADB crashes immediately
      release remote mode even without mouse/keyboard input (#1).
    """

    def __init__(
        self,
        device_id: str,
        serial: str,
        adb_path: str = "adb",
        screen_width: int = 1080,
        screen_height: int = 2340,
        mouse_scale: float = 1.0,
        on_return_to_server: Optional[Callable[[str, str, float], None]] = None,
        on_disconnected: Optional[Callable[[str, str], None]] = None,
        coalesce_interval_sec: float = 0.008,
        write_timeout_sec: float = 1.0,
    ) -> None:
        self.device_id = device_id
        self.serial = serial
        self.adb_path = adb_path
        self.screen_width = max(320, int(screen_width))
        self.screen_height = max(320, int(screen_height))
        self.mouse_scale = max(0.2, float(mouse_scale))
        self.on_return_to_server = on_return_to_server
        self.on_disconnected = on_disconnected
        self._coalesce_interval = max(0.0, float(coalesce_interval_sec))
        self._write_timeout_sec = max(0.2, float(write_timeout_sec))

        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._connected = False
        self._uhid_active = False
        self._uhid_encoding = "base64"  # "mksh_octal" (zero-fork) or "base64"
        self._active_screen = False
        self._disconnect_notified = False
        self._intentional_disconnect = False

        # Dedicated async pipe writer so blocking stdin writes NEVER hold _lock (Issue #1-D)
        self._write_queue: queue.Queue[Optional[bytes]] = queue.Queue(maxsize=256)
        self._writer_thread: Optional[threading.Thread] = None
        self._write_started_at: float = 0.0

        # HID state
        self._mouse_buttons = 0
        self._kbd_modifiers = 0
        self._pressed_usages: list[int] = []

        # Mouse coalescing state + trailing flush timer (#19, Issue #1-K)
        self._pending_dx = 0
        self._pending_dy = 0
        self._last_move_flush = 0.0
        self._flush_timer: Optional[threading.Timer] = None

        # Virtual cursor tracking for return-edge detection
        self._entry_edge = "right"
        self._vx = self.screen_width / 2.0
        self._vy = self.screen_height / 2.0
        self._return_overshoot_px = 18.0

    @property
    def is_connected(self) -> bool:
        """Lock-free health check so watchdog / mouse hook NEVER block on a stalled ADB pipe (Issue #1-D)."""
        if not self._connected:
            return False
        proc = self._proc
        if proc is not None and proc.poll() is not None:
            self._handle_broken_pipe("Android ADB 프로세스 종료 감지")
            return False
        started = self._write_started_at
        if started > 0.0 and (time.monotonic() - started) > self._write_timeout_sec:
            self._abort_stalled_proc(proc, "Android ADB 파이프 응답 시간 초과")
            return False
        return True

    def _abort_stalled_proc(self, proc: Optional[subprocess.Popen[bytes]], reason: str) -> None:
        self._handle_broken_pipe(reason)
        if proc is not None:
            def _killer() -> None:
                try:
                    proc.kill()
                except Exception:
                    pass
            threading.Thread(target=_killer, daemon=True).start()

    def _start_writer_thread(self, proc: subprocess.Popen[bytes]) -> None:
        """Dedicated thread performing all blocking proc.stdin writes outside self._lock (Issue #1-D)."""
        wq: queue.Queue[Optional[bytes]] = queue.Queue(maxsize=256)
        self._write_queue = wq
        self._write_started_at = 0.0

        def _writer() -> None:
            while True:
                item = wq.get()
                if item is None:
                    # Send clean EOF after draining queued UHID_DESTROY so remote shell exits cleanly (Issue #1-P)
                    try:
                        if proc.stdin is not None:
                            proc.stdin.close()
                    except Exception:
                        pass
                    break
                if proc.stdin is None or proc.poll() is not None:
                    self._handle_broken_pipe("Android ADB 파이프 종료")
                    break
                self._write_started_at = time.monotonic()
                try:
                    proc.stdin.write(item)
                    proc.stdin.flush()
                except Exception:
                    self._write_started_at = 0.0
                    self._handle_broken_pipe("Android ADB 파이프 쓰기 실패")
                    break
                self._write_started_at = 0.0

        t = threading.Thread(target=_writer, name=f"CrossFlow-ADBWrite-{self.device_id}", daemon=True)
        self._writer_thread = t
        t.start()

    def _enqueue_pipe_bytes(self, data: bytes) -> bool:
        if not self._connected:
            return False
        started = self._write_started_at
        if started > 0.0 and (time.monotonic() - started) > self._write_timeout_sec:
            self._abort_stalled_proc(self._proc, "Android ADB 파이프 응답 시간 초과")
            return False
        try:
            self._write_queue.put_nowait(data)
            return True
        except queue.Full:
            self._abort_stalled_proc(self._proc, "Android ADB 송신 버퍼 가득 참")
            return False

    def _start_proc_watcher(self, proc: subprocess.Popen[bytes]) -> None:
        """Wait for subprocess termination in background and trigger on_disconnected immediately (#1)."""
        def _watcher() -> None:
            try:
                proc.wait()
            except Exception:
                pass
            with self._lock:
                still_mine = self._proc is proc
                intentional = self._intentional_disconnect
            if still_mine and not intentional:
                self._handle_broken_pipe("Android ADB 프로세스 종료")

        threading.Thread(target=_watcher, name=f"CrossFlow-ADBWatch-{self.device_id}", daemon=True).start()

    def connect(self) -> tuple[bool, str]:
        """Connect to Android over ADB and register the /dev/uhid composite HID device."""
        with self._lock:
            self.disconnect()
            self._disconnect_notified = False
            self._intentional_disconnect = False

            w, h, _ = adb_query_display(self.adb_path, self.serial)
            self.screen_width = w
            self.screen_height = h

            # Prefer zero-fork mksh builtin `print -n` (verified inline); fallback to base64 -d (#19)
            shell_cmd = (
                "exec 3<>/dev/uhid 2>/dev/null || { echo UHID_DENIED; exit 11; }; "
                "if [ \"$(print -n '\\0014\\0000' 2>/dev/null | wc -c)\" = \"2\" ]; then "
                "echo UHID_READY_OCTAL; "
                "while IFS= read -r line; do "
                "[ -z \"$line\" ] && continue; "
                "print -n -- \"$line\" >&3; "
                "done; "
                "else "
                "echo UHID_READY_B64; "
                "while IFS= read -r line; do "
                "[ -z \"$line\" ] && continue; "
                "printf '%s' \"$line\" | base64 -d >&3; "
                "done; "
                "fi"
            )
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = subprocess.Popen(
                    [self.adb_path, "-s", self.serial, "shell", "-T", shell_cmd],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    creationflags=creationflags,
                )
            except Exception as exc:
                return False, f"ADB 프로세스 실행 실패: {exc}"

            ready_line = ""
            if proc.stdout is not None:
                read_done = threading.Event()
                holder: list[str] = []

                def _reader() -> None:
                    try:
                        raw = proc.stdout.readline()  # type: ignore[union-attr]
                        holder.append(raw.decode("utf-8", errors="replace").strip())
                    except Exception:
                        pass
                    finally:
                        read_done.set()

                threading.Thread(target=_reader, daemon=True).start()
                if read_done.wait(timeout=3.0) and holder:
                    ready_line = holder[0]

            if ready_line in ("UHID_READY_OCTAL", "UHID_READY_B64"):
                self._proc = proc
                self._connected = True
                self._uhid_active = True
                self._uhid_encoding = "mksh_octal" if ready_line == "UHID_READY_OCTAL" else "base64"
                self._start_writer_thread(proc)
                self._start_proc_watcher(proc)
                self._write_uhid_frame(pack_uhid_create2())
                mode_label = "zero-fork mksh" if self._uhid_encoding == "mksh_octal" else "base64"
                logger.info(
                    "Android UHID bridge ready on %s (%dx%d, %s)",
                    self.serial,
                    self.screen_width,
                    self.screen_height,
                    mode_label,
                )
                return True, f"Android UHID 가상 마우스/키보드 연결 완료 ({self.screen_width}x{self.screen_height}, {mode_label})"

            try:
                proc.terminate()
            except Exception:
                pass

            rc, out, err = _run_adb(self.adb_path, ["-s", self.serial, "get-state"], timeout=4.0)
            if rc == 0 and "device" in out:
                fallback_proc = subprocess.Popen(
                    [self.adb_path, "-s", self.serial, "shell", "-T"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=creationflags,
                )
                self._proc = fallback_proc
                self._connected = True
                self._uhid_active = False
                self._start_writer_thread(fallback_proc)
                self._start_proc_watcher(fallback_proc)
                return (
                    True,
                    "ADB 연결됨 (/dev/uhid 권한 제한으로 호환 input 모드로 동작합니다. Android 11+ 무선 디버깅 권장)",
                )

            return False, f"Android 기기({self.serial})에 연결할 수 없습니다: {err or ready_line}"

    def _cancel_flush_timer_locked(self) -> None:
        timer = self._flush_timer
        self._flush_timer = None
        if timer is not None:
            try:
                timer.cancel()
            except Exception:
                pass

    def _schedule_flush_timer_locked(self) -> None:
        if self._flush_timer is not None or self._coalesce_interval <= 0.0:
            return
        timer = threading.Timer(self._coalesce_interval, self._on_flush_timer)
        timer.daemon = True
        self._flush_timer = timer
        timer.start()

    def _on_flush_timer(self) -> None:
        with self._lock:
            self._flush_timer = None
            if self._connected and self._active_screen:
                self._flush_pending_move_locked()

    def disconnect(self) -> None:
        with self._lock:
            self._intentional_disconnect = True
            self._active_screen = False
            self._cancel_flush_timer_locked()
            proc = self._proc
            was_uhid = self._uhid_active
            encoding = self._uhid_encoding
            wq = self._write_queue
            writer_thread = self._writer_thread
            self._proc = None
            self._writer_thread = None
            self._connected = False
            self._uhid_active = False
            self._mouse_buttons = 0
            self._kbd_modifiers = 0
            self._pressed_usages.clear()
            self._pending_dx = 0
            self._pending_dy = 0
            self._write_started_at = 0.0

        # Enqueue UHID_DESTROY + sentinel asynchronously so disconnect() NEVER blocks
        # the GUI thread on a full/hung ADB pipe (Issue #1-M).
        if proc is not None and was_uhid and proc.poll() is None:
            frame = pack_uhid_destroy()
            line = (
                encode_mksh_octal_line(frame)
                if encoding == "mksh_octal"
                else (base64.b64encode(frame) + b"\n")
            )
            try:
                wq.put_nowait(line)
            except queue.Full:
                pass
        try:
            wq.put_nowait(None)
        except queue.Full:
            pass

        writer_drained = True
        if writer_thread is not None and writer_thread.is_alive() and threading.current_thread() is not writer_thread:
            writer_thread.join(timeout=0.25)
            writer_drained = not writer_thread.is_alive()

        if proc is not None:
            # If writer drained UHID_DESTROY + EOF cleanly, briefly let remote shell exit naturally (Issue #1-P);
            # otherwise (hung pipe, Issue #1-M) terminate immediately without extra waiting.
            if writer_drained and proc.poll() is None:
                try:
                    proc.wait(timeout=0.15)
                except Exception:
                    pass
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=0.5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

    def _write_uhid_frame(self, frame: bytes) -> bool:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            self._handle_broken_pipe("Android ADB 파이프 종료")
            return False
        if self._uhid_encoding == "mksh_octal":
            line = encode_mksh_octal_line(frame)
        else:
            line = base64.b64encode(frame) + b"\n"
        return self._enqueue_pipe_bytes(line)

    def _handle_broken_pipe(self, reason: str = "Android ADB 연결 끊김") -> None:
        should_notify = False
        with self._lock:
            self._cancel_flush_timer_locked()
            if self._connected or not self._disconnect_notified:
                should_notify = not self._disconnect_notified and not self._intentional_disconnect
                self._disconnect_notified = True
            self._connected = False
            self._uhid_active = False
            self._active_screen = False
            self._pending_dx = 0
            self._pending_dy = 0
            self._write_started_at = 0.0
            try:
                self._write_queue.put_nowait(None)
            except Exception:
                pass

        if should_notify and self.on_disconnected:
            threading.Thread(
                target=self.on_disconnected,
                args=(self.device_id, reason),
                daemon=True,
            ).start()

    def _flush_pending_move_locked(self) -> None:
        self._cancel_flush_timer_locked()
        if self._pending_dx == 0 and self._pending_dy == 0:
            return
        rem_x, rem_y = self._pending_dx, self._pending_dy
        self._pending_dx = 0
        self._pending_dy = 0
        self._last_move_flush = time.monotonic()
        if not self._uhid_active:
            return
        while rem_x != 0 or rem_y != 0:
            step_x = max(-127, min(127, rem_x))
            step_y = max(-127, min(127, rem_y))
            if not self._write_uhid_frame(pack_uhid_input2(pack_mouse_hid_report(self._mouse_buttons, step_x, step_y))):
                break
            rem_x -= step_x
            rem_y -= step_y

    # ------------------------------------------------------------------
    # VirtualTargetBridge implementation
    # ------------------------------------------------------------------
    def on_enter_screen(self, entry_edge: str, norm_pos: float) -> None:
        with self._lock:
            self._entry_edge = entry_edge
            norm = min(max(float(norm_pos), 0.0), 1.0)
            inset = 12.0
            if entry_edge == "left":
                self._vx, self._vy = inset, norm * self.screen_height
            elif entry_edge == "right":
                self._vx, self._vy = self.screen_width - inset, norm * self.screen_height
            elif entry_edge == "top":
                self._vx, self._vy = norm * self.screen_width, inset
            else:
                self._vx, self._vy = norm * self.screen_width, self.screen_height - inset
            self._pending_dx = 0
            self._pending_dy = 0
            self._active_screen = True

            if self._uhid_active:
                self._write_uhid_frame(pack_uhid_input2(pack_mouse_hid_report(0, 1, 0)))

    def on_leave_screen(self) -> None:
        with self._lock:
            self._active_screen = False
            self._pending_dx = 0
            self._pending_dy = 0
        self.release_all_keys()

    def send_mouse(self, event_type: MouseEventType, button: MouseButton, dx: int, dy: int) -> None:
        with self._lock:
            if not self._connected or not self._active_screen:
                return

            if event_type == MouseEventType.MOVE:
                sdx = int(round(dx * self.mouse_scale))
                sdy = int(round(dy * self.mouse_scale))
                self._vx += sdx
                self._vy += sdy

                ov = self._return_overshoot_px
                returned_edge: Optional[str] = None
                norm = 0.5
                if self._entry_edge == "left" and self._vx < -ov:
                    returned_edge = "left"
                    norm = self._vy / max(self.screen_height, 1)
                elif self._entry_edge == "right" and self._vx > self.screen_width + ov:
                    returned_edge = "right"
                    norm = self._vy / max(self.screen_height, 1)
                elif self._entry_edge == "top" and self._vy < -ov:
                    returned_edge = "top"
                    norm = self._vx / max(self.screen_width, 1)
                elif self._entry_edge == "bottom" and self._vy > self.screen_height + ov:
                    returned_edge = "bottom"
                    norm = self._vx / max(self.screen_width, 1)

                if returned_edge is not None:
                    self._active_screen = False
                    self._pending_dx = 0
                    self._pending_dy = 0
                    self.release_all_keys()
                    norm = min(max(norm, 0.0), 1.0)
                    if self.on_return_to_server:
                        threading.Thread(
                            target=self.on_return_to_server,
                            args=(self.device_id, returned_edge, norm),
                            daemon=True,
                        ).start()
                    return

                self._vx = min(max(self._vx, 0.0), float(self.screen_width))
                self._vy = min(max(self._vy, 0.0), float(self.screen_height))

                if self._uhid_active:
                    self._pending_dx += sdx
                    self._pending_dy += sdy
                    now = time.monotonic()
                    if (
                        self._coalesce_interval <= 0.0
                        or (now - self._last_move_flush) >= self._coalesce_interval
                        or abs(self._pending_dx) >= 120
                        or abs(self._pending_dy) >= 120
                    ):
                        self._flush_pending_move_locked()
                    else:
                        # Arm trailing timer so final delta flushes even when movement stops (Issue #1-K)
                        self._schedule_flush_timer_locked()
                return

            # Flush any pending mouse movement before button/wheel events so click lands at exact spot
            self._flush_pending_move_locked()

            if event_type in (MouseEventType.BUTTON_DOWN, MouseEventType.BUTTON_UP):
                bit = {
                    MouseButton.LEFT: 0x01,
                    MouseButton.RIGHT: 0x02,
                    MouseButton.MIDDLE: 0x04,
                    MouseButton.X1: 0x08,
                    MouseButton.X2: 0x10,
                }.get(button, 0)
                if not bit:
                    return
                if event_type == MouseEventType.BUTTON_DOWN:
                    self._mouse_buttons |= bit
                else:
                    self._mouse_buttons &= ~bit

                if self._uhid_active:
                    self._write_uhid_frame(
                        pack_uhid_input2(pack_mouse_hid_report(self._mouse_buttons, 0, 0))
                    )
                elif event_type == MouseEventType.BUTTON_DOWN and button == MouseButton.LEFT:
                    self._send_fallback_shell(f"input tap {int(self._vx)} {int(self._vy)}")
                elif event_type == MouseEventType.BUTTON_DOWN and button == MouseButton.RIGHT:
                    self._send_fallback_shell("input keyevent 4")
                return

            if event_type == MouseEventType.WHEEL:
                step = 1 if dy > 0 else (-1 if dy < 0 else 0)
                if step and self._uhid_active:
                    self._write_uhid_frame(
                        pack_uhid_input2(pack_mouse_hid_report(self._mouse_buttons, 0, 0, wheel=step))
                    )
                return

            if event_type == MouseEventType.HWHEEL:
                step = 1 if dx > 0 else (-1 if dx < 0 else 0)
                if step and self._uhid_active:
                    self._write_uhid_frame(
                        pack_uhid_input2(pack_mouse_hid_report(self._mouse_buttons, 0, 0, pan=step))
                    )

    def send_key(self, vk_code: int, scan_code: int, is_down: bool, is_extended: bool) -> None:
        with self._lock:
            if not self._connected or not self._active_screen:
                return
            self._flush_pending_move_locked()

            mod_bit = VK_TO_HID_MODIFIER.get(vk_code)
            if mod_bit is not None:
                if is_down:
                    self._kbd_modifiers |= mod_bit
                else:
                    self._kbd_modifiers &= ~mod_bit
                if self._uhid_active:
                    self._write_uhid_frame(
                        pack_uhid_input2(pack_keyboard_hid_report(self._kbd_modifiers, self._pressed_usages))
                    )
                return

            usage = VK_TO_HID_USAGE.get(vk_code)
            if usage is None:
                return

            if is_down:
                if usage not in self._pressed_usages and len(self._pressed_usages) < 6:
                    self._pressed_usages.append(usage)
            else:
                if usage in self._pressed_usages:
                    self._pressed_usages.remove(usage)

            if self._uhid_active:
                self._write_uhid_frame(
                    pack_uhid_input2(pack_keyboard_hid_report(self._kbd_modifiers, self._pressed_usages))
                )
            elif is_down:
                if vk_code == 0x1B:
                    self._send_fallback_shell("input keyevent 4")
                elif vk_code == 0x0D:
                    self._send_fallback_shell("input keyevent 66")
                elif vk_code == 0x08:
                    self._send_fallback_shell("input keyevent 67")

    def release_all_keys(self) -> None:
        with self._lock:
            had_state = bool(self._mouse_buttons or self._kbd_modifiers or self._pressed_usages)
            self._mouse_buttons = 0
            self._kbd_modifiers = 0
            self._pressed_usages.clear()
            if had_state and self._uhid_active and self._connected:
                self._write_uhid_frame(pack_uhid_input2(pack_mouse_hid_report(0, 0, 0)))
                self._write_uhid_frame(pack_uhid_input2(pack_keyboard_hid_report(0, [])))

    def send_clipboard(self, text: str) -> None:
        """Push text (PC -> Android one-way) using `cmd clipboard set` (Android 12+)."""
        if not self.is_connected or not text:
            return
        trimmed = text[:8192]
        quoted = shlex.quote(trimmed)
        threading.Thread(
            target=_run_adb,
            args=(self.adb_path, ["-s", self.serial, "shell", f"cmd clipboard set {quoted}"]),
            kwargs={"timeout": 4.0},
            daemon=True,
        ).start()

    def _send_fallback_shell(self, cmd: str) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            return
        self._enqueue_pipe_bytes((cmd + "\n").encode("utf-8"))
