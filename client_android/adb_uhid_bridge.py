"""Android (Galaxy) wireless ADB + Linux /dev/uhid virtual Mouse & Keyboard bridge.

Enables zero-app-install, ultra-low-latency mouse & keyboard control over Wireless Debugging
by injecting composite USB HID reports directly into Android's /dev/uhid kernel interface.
"""

from __future__ import annotations

import base64
import logging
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
    # Letters A-Z (0x41..0x5A -> 0x04..0x1D)
    **{0x41 + i: 0x04 + i for i in range(26)},
    # Digits 1-9, 0
    0x31: 0x1E, 0x32: 0x1F, 0x33: 0x20, 0x34: 0x21, 0x35: 0x22,
    0x36: 0x23, 0x37: 0x24, 0x38: 0x25, 0x39: 0x26, 0x30: 0x27,
    # Control & editing keys
    0x0D: 0x28,  # Enter
    0x1B: 0x29,  # Escape (Back on Android)
    0x08: 0x2A,  # Backspace
    0x09: 0x2B,  # Tab
    0x20: 0x2C,  # Space
    0xBD: 0x2D,  # - _
    0xBB: 0x2E,  # = +
    0xDB: 0x2F,  # [ {
    0xDD: 0x30,  # ] }
    0xDC: 0x31,  # \ |
    0xBA: 0x33,  # ; :
    0xDE: 0x34,  # ' "
    0xC0: 0x35,  # ` ~
    0xBC: 0x36,  # , <
    0xBE: 0x37,  # . >
    0xBF: 0x38,  # / ?
    0x14: 0x39,  # Caps Lock
    # Function keys F1-F12
    **{0x70 + i: 0x3A + i for i in range(12)},
    # Navigation
    0x2C: 0x46,  # Print Screen
    0x13: 0x48,  # Pause
    0x2D: 0x49,  # Insert
    0x24: 0x4A,  # Home
    0x21: 0x4B,  # Page Up
    0x2E: 0x4C,  # Delete
    0x23: 0x4D,  # End
    0x22: 0x4E,  # Page Down
    0x27: 0x4F,  # Right Arrow
    0x25: 0x50,  # Left Arrow
    0x28: 0x51,  # Down Arrow
    0x26: 0x52,  # Up Arrow
    # Korean Hangul / Hanja keys (Android Lang1 / Lang2)
    0x15: 0x90,  # VK_HANGUL -> Keyboard LANG1
    0x19: 0x91,  # VK_HANJA  -> Keyboard LANG2
    # Media keys
    0xAD: 0x7F,  # Volume Mute
    0xAF: 0x80,  # Volume Up
    0xAE: 0x81,  # Volume Down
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
        1,  # version
        0,  # country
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


@dataclass
class AdbDeviceInfo:
    serial: str
    state: str
    model: str = "Android"
    width: int = 1080
    height: int = 2340
    dpi_scale: float = 2.5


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
        if state == "device":
            w, h, scale = adb_query_display(adb_path, serial)
        devices.append(AdbDeviceInfo(serial=serial, state=state, model=model, width=w, height=h, dpi_scale=scale))
    return devices


class AdbUhidBridge:
    """Implements VirtualTargetBridge for controlling an Android device via ADB + /dev/uhid.

    Architecture:
    - Spawns a persistent `adb -s <serial> shell -T` pipe that holds `/dev/uhid` open on fd 3.
    - Streams base64-encoded single-frame `uhid_event` structs over stdin -> zero binary framing loss,
      zero APK installation required on the Galaxy device.
    - Tracks virtual cursor coordinates on the Android screen so pushing past the entry edge
      returns control smoothly to the Windows main PC.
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
    ) -> None:
        self.device_id = device_id
        self.serial = serial
        self.adb_path = adb_path
        self.screen_width = max(320, int(screen_width))
        self.screen_height = max(320, int(screen_height))
        self.mouse_scale = max(0.2, float(mouse_scale))
        self.on_return_to_server = on_return_to_server
        self.on_disconnected = on_disconnected

        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._connected = False
        self._uhid_active = False
        self._active_screen = False

        # HID state
        self._mouse_buttons = 0
        self._kbd_modifiers = 0
        self._pressed_usages: list[int] = []

        # Virtual cursor tracking for return-edge detection
        self._entry_edge = "right"
        self._vx = self.screen_width / 2.0
        self._vy = self.screen_height / 2.0
        self._return_overshoot_px = 18.0

    @property
    def is_connected(self) -> bool:
        with self._lock:
            if not self._connected:
                return False
            if self._proc is not None and self._proc.poll() is not None:
                self._connected = False
                self._uhid_active = False
                return False
            return True

    def connect(self) -> tuple[bool, str]:
        """Connect to Android over ADB and register the /dev/uhid composite HID device."""
        with self._lock:
            self.disconnect()

            # Refresh real screen dimensions if reachable
            w, h, _ = adb_query_display(self.adb_path, self.serial)
            self.screen_width = w
            self.screen_height = h

            # Persistent shell script holding /dev/uhid open on fd 3; each stdin line is base64 uhid_event
            shell_cmd = (
                "exec 3<>/dev/uhid 2>/dev/null || { echo UHID_DENIED; exit 11; }; "
                "echo UHID_READY; "
                "while IFS= read -r line; do "
                "[ -z \"$line\" ] && continue; "
                "printf '%s' \"$line\" | base64 -d >&3; "
                "done"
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

            # Wait briefly for UHID_READY / UHID_DENIED handshake line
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

            if ready_line == "UHID_READY":
                self._proc = proc
                self._connected = True
                self._uhid_active = True
                # Register composite Mouse + Keyboard HID descriptor
                self._write_uhid_frame(pack_uhid_create2())
                logger.info("Android UHID bridge ready on %s (%dx%d)", self.serial, self.screen_width, self.screen_height)
                return True, f"Android UHID 가상 마우스/키보드 연결 완료 ({self.screen_width}x{self.screen_height})"

            # Clean up failed UHID shell and fall back to standard ADB shell verification
            try:
                proc.terminate()
            except Exception:
                pass

            rc, out, err = _run_adb(self.adb_path, ["-s", self.serial, "get-state"], timeout=4.0)
            if rc == 0 and "device" in out:
                # Start fallback persistent shell (input keyevent / tap)
                self._proc = subprocess.Popen(
                    [self.adb_path, "-s", self.serial, "shell", "-T"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=creationflags,
                )
                self._connected = True
                self._uhid_active = False
                return (
                    True,
                    "ADB 연결됨 (/dev/uhid 권한 제한으로 호환 input 모드로 동작합니다. Android 11+ 무선 디버깅 권장)",
                )

            return False, f"Android 기기({self.serial})에 연결할 수 없습니다: {err or ready_line}"

    def disconnect(self) -> None:
        with self._lock:
            self._active_screen = False
            proc = self._proc
            was_uhid = self._uhid_active
            self._proc = None
            self._connected = False
            self._uhid_active = False
            self._mouse_buttons = 0
            self._kbd_modifiers = 0
            self._pressed_usages.clear()

        if proc is not None:
            try:
                if was_uhid and proc.stdin and proc.poll() is None:
                    b64 = base64.b64encode(pack_uhid_destroy()).decode("ascii") + "\n"
                    proc.stdin.write(b64.encode("ascii"))
                    proc.stdin.flush()
            except Exception:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _write_uhid_frame(self, frame: bytes) -> bool:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            self._handle_broken_pipe()
            return False
        try:
            line = base64.b64encode(frame) + b"\n"
            proc.stdin.write(line)
            proc.stdin.flush()
            return True
        except Exception:
            self._handle_broken_pipe()
            return False

    def _handle_broken_pipe(self) -> None:
        was_connected = self._connected
        self._connected = False
        self._uhid_active = False
        self._active_screen = False
        if was_connected and self.on_disconnected:
            threading.Thread(
                target=self.on_disconnected,
                args=(self.device_id, "Android ADB 연결 끊김"),
                daemon=True,
            ).start()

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
            self._active_screen = True

            # Wake Android cursor subtly on enter so pointer becomes immediately visible
            if self._uhid_active:
                self._write_uhid_frame(pack_uhid_input2(pack_mouse_hid_report(0, 1, 0)))

    def on_leave_screen(self) -> None:
        with self._lock:
            self._active_screen = False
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

                # Check return edge back to Windows server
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
                    # Split deltas > 127 into sequential HID reports so rapid swipes never clip
                    rem_x, rem_y = sdx, sdy
                    while rem_x != 0 or rem_y != 0:
                        step_x = max(-127, min(127, rem_x))
                        step_y = max(-127, min(127, rem_y))
                        self._write_uhid_frame(
                            pack_uhid_input2(pack_mouse_hid_report(self._mouse_buttons, step_x, step_y))
                        )
                        rem_x -= step_x
                        rem_y -= step_y
                return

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
                    self._send_fallback_shell("input keyevent 4")  # KEYCODE_BACK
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
                # Minimal fallback mapping for non-UHID devices
                if vk_code == 0x1B:
                    self._send_fallback_shell("input keyevent 4")   # BACK
                elif vk_code == 0x0D:
                    self._send_fallback_shell("input keyevent 66")  # ENTER
                elif vk_code == 0x08:
                    self._send_fallback_shell("input keyevent 67")  # DEL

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
        """Push text to Android clipboard using `cmd clipboard` (Android 12+)."""
        if not self.is_connected or not text:
            return
        # Limit length for safe shell argument invocation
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
        try:
            proc.stdin.write((cmd + "\n").encode("utf-8"))
            proc.stdin.flush()
        except Exception:
            self._handle_broken_pipe()
