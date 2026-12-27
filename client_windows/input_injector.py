"""Win32 SendInput mouse/keyboard replay and return-edge detection for Windows clients."""

from __future__ import annotations

import ctypes
import logging
import sys
import threading
import time
from ctypes import wintypes
from typing import Optional

from client_windows.cursor_overlay import SoftwareCursorOverlay, is_os_cursor_visible
from server_windows.monitor_info import compute_virtual_bounds, enable_dpi_awareness, get_monitors
from shared.protocol import MouseButton, MouseEventType, MousePacket

logger = logging.getLogger(__name__)

# SendInput types
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
INPUT_HARDWARE = 2

# Mouse flags
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_XDOWN = 0x0080
MOUSEEVENTF_XUP = 0x0100
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x01000
MOUSEEVENTF_VIRTUALDESK = 0x4000
MOUSEEVENTF_ABSOLUTE = 0x8000

XBUTTON1 = 0x0001
XBUTTON2 = 0x0002

# Keyboard flags
KEYEVENTF_EXTENDEDKEY = 0x0001
KEYEVENTF_KEYUP = 0x0002

ULONG_PTR = ctypes.c_size_t


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", _MOUSEINPUT),
        ("ki", _KEYBDINPUT),
        ("hi", _HARDWAREINPUT),
    ]


class _INPUT(ctypes.Structure):
    _fields_ = [
        ("type", wintypes.DWORD),
        ("union", _INPUT_UNION),
    ]


class _POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


def _mouse_button_flags(button: MouseButton, is_down: bool) -> tuple[int, int]:
    if button == MouseButton.LEFT:
        return (MOUSEEVENTF_LEFTDOWN if is_down else MOUSEEVENTF_LEFTUP), 0
    if button == MouseButton.RIGHT:
        return (MOUSEEVENTF_RIGHTDOWN if is_down else MOUSEEVENTF_RIGHTUP), 0
    if button == MouseButton.MIDDLE:
        return (MOUSEEVENTF_MIDDLEDOWN if is_down else MOUSEEVENTF_MIDDLEUP), 0
    if button == MouseButton.X1:
        return (MOUSEEVENTF_XDOWN if is_down else MOUSEEVENTF_XUP), XBUTTON1
    if button == MouseButton.X2:
        return (MOUSEEVENTF_XDOWN if is_down else MOUSEEVENTF_XUP), XBUTTON2
    return 0, 0


class WindowsInputInjector:
    """Replays remote mouse and keyboard events via Win32 SendInput and detects return edges.

    Safety guarantees:
    - Tracks both pressed keys AND pressed mouse buttons (#4) and releases all on leave/disconnect.
    - Ignores late key-down / button-down events arriving when inactive (#6-2).
    """

    def __init__(self, return_overshoot_px: int = 3) -> None:
        enable_dpi_awareness()
        self._lock = threading.RLock()
        self._active = False
        self._entry_edge = "left"
        self._return_overshoot_px = max(1, int(return_overshoot_px))
        self._pressed_keys: set[tuple[int, int, bool]] = set()
        self._pressed_buttons: set[MouseButton] = set()
        self._bounds = (0, 0, 1920, 1080)
        self._cur_x: int = 960
        self._cur_y: int = 540
        self._entered_at: float = 0.0
        self._soft_cursor = SoftwareCursorOverlay()
        self._use_soft_cursor: bool = False
        self._last_cursor_vis_check: float = 0.0
        self.refresh_screen_bounds()

    @property
    def is_active(self) -> bool:
        return self._active

    def refresh_screen_bounds(self) -> tuple[int, int, int, int]:
        monitors = get_monitors()
        self._bounds = compute_virtual_bounds(monitors)
        return self._bounds

    def get_primary_screen_meta(self) -> tuple[int, int, float]:
        monitors = get_monitors()
        _, _, w, h = compute_virtual_bounds(monitors)
        dpi = monitors[0].dpi_scale if monitors else 1.0
        return int(w), int(h), float(dpi)

    def _get_cursor_pos(self) -> tuple[int, int]:
        if sys.platform != "win32":
            return (0, 0)
        pt = _POINT()
        if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
            return int(pt.x), int(pt.y)
        return (0, 0)

    def _set_cursor_pos(self, x: int, y: int) -> None:
        if sys.platform != "win32":
            return
        try:
            ctypes.windll.user32.SetCursorPos(int(x), int(y))
        except Exception:
            pass

    def _send_input(self, inp: _INPUT) -> None:
        if sys.platform != "win32":
            return
        ctypes.windll.user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))

    def _wake_os_cursor(self) -> None:
        """Send a 1px relative MOUSEEVENTF_MOVE so Windows 11 unhides its pointer sprite."""
        if sys.platform != "win32":
            return
        inp = _INPUT(type=INPUT_MOUSE)
        inp.union.mi = _MOUSEINPUT(dx=1, dy=0, mouseData=0, dwFlags=MOUSEEVENTF_MOVE)
        self._send_input(inp)

    def _sync_cursor_visibility(self, force: bool = False) -> None:
        """Ensure a visible cursor exists: wake OS cursor, or enable click-through software cursor overlay."""
        if sys.platform != "win32":
            return
        now = time.monotonic()
        if not force and (now - self._last_cursor_vis_check) < 0.25:
            if self._use_soft_cursor:
                self._soft_cursor.show_at(self._cur_x, self._cur_y)
            return
        self._last_cursor_vis_check = now
        if is_os_cursor_visible():
            if self._use_soft_cursor:
                self._use_soft_cursor = False
                self._soft_cursor.hide()
        else:
            # Try waking OS cursor with a 1px relative move, then re-check
            self._wake_os_cursor()
            if is_os_cursor_visible():
                if self._use_soft_cursor:
                    self._use_soft_cursor = False
                    self._soft_cursor.hide()
            else:
                # Windows still refuses to draw hardware cursor (e.g., no physical mouse attached)
                self._use_soft_cursor = True
                self._soft_cursor.show_at(self._cur_x, self._cur_y)

    def _move_cursor_absolute(self, x: int, y: int) -> None:
        """Move cursor to exact virtual desktop pixel via SendInput ABSOLUTE|VIRTUALDESK.

        Advantages over relative MOUSEEVENTF_MOVE and SetCursorPos:
        - 1:1 native pixel speed (no Windows double pointer deceleration/acceleration).
        - Always sets LLMHF_INJECTED so the target PC's own LowLevelInputHook ignores it.
        """
        min_x, min_y, width, height = self._bounds
        cx = min(max(int(x), min_x), min_x + max(width - 1, 0))
        cy = min(max(int(y), min_y), min_y + max(height - 1, 0))
        self._cur_x = cx
        self._cur_y = cy

        abs_x = int(round((cx - min_x) * 65535.0 / max(width - 1, 1)))
        abs_y = int(round((cy - min_y) * 65535.0 / max(height - 1, 1)))
        inp = _INPUT(type=INPUT_MOUSE)
        inp.union.mi = _MOUSEINPUT(
            dx=abs_x,
            dy=abs_y,
            mouseData=0,
            dwFlags=MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        )
        self._send_input(inp)
        if self._use_soft_cursor:
            self._soft_cursor.show_at(cx, cy)

    def enter_screen(
        self,
        entry_edge: str,
        norm_pos: float,
        exact_pos: Optional[tuple[int, int]] = None,
    ) -> tuple[int, int]:
        """Activate remote control on this host and warp cursor via injected absolute SendInput."""
        with self._lock:
            min_x, min_y, width, height = self.refresh_screen_bounds()
            norm = min(max(float(norm_pos), 0.0), 1.0)
            inset = 10

            if exact_pos is not None:
                x, y = int(exact_pos[0]), int(exact_pos[1])
            elif entry_edge == "left":
                x = min_x + inset
                y = min_y + int(norm * max(height - 1, 1))
            elif entry_edge == "right":
                x = min_x + width - 1 - inset
                y = min_y + int(norm * max(height - 1, 1))
            elif entry_edge == "top":
                x = min_x + int(norm * max(width - 1, 1))
                y = min_y + inset
            else:  # bottom
                x = min_x + int(norm * max(width - 1, 1))
                y = min_y + height - 1 - inset

            x = min(max(x, min_x + 2), min_x + width - 3)
            y = min(max(y, min_y + 2), min_y + height - 3)

            self._entry_edge = entry_edge
            self._entered_at = time.monotonic()
            self._active = True
            self._wake_os_cursor()
            self._move_cursor_absolute(x, y)
            self._sync_cursor_visibility(force=True)
            logger.info("Entered screen via %s at (%d, %d) [soft_cursor=%s]", entry_edge, x, y, self._use_soft_cursor)
            return x, y

    def leave_screen(self) -> None:
        """Deactivate remote control, hide software cursor if active, and release held inputs (#4)."""
        with self._lock:
            self._active = False
            self._use_soft_cursor = False
        self._soft_cursor.hide()
        self.release_all_inputs()

    def inject_mouse_button(self, button: MouseButton, is_down: bool) -> None:
        """Inject a mouse button press/release while tracking held state (#4, #6-2)."""
        if button == MouseButton.NONE:
            return
        with self._lock:
            if is_down and not self._active:
                return
            if is_down:
                self._pressed_buttons.add(button)
            else:
                if not self._active and button not in self._pressed_buttons:
                    return
                self._pressed_buttons.discard(button)

            flag, mdata = _mouse_button_flags(button, is_down)
            if flag:
                inp = _INPUT(type=INPUT_MOUSE)
                inp.union.mi = _MOUSEINPUT(dx=0, dy=0, mouseData=mdata, dwFlags=flag)
                self._send_input(inp)

    def inject_mouse(self, pkt: MousePacket) -> Optional[tuple[str, float]]:
        """Inject a mouse event. Returns (return_edge, norm_pos) if cursor crosses back to server."""
        with self._lock:
            if not self._active:
                return None

            if pkt.event_type == MouseEventType.MOVE:
                min_x, min_y, width, height = self._bounds
                max_x = min_x + width - 1
                max_y = min_y + height - 1
                nx = self._cur_x + pkt.dx
                ny = self._cur_y + pkt.dy
                ov = self._return_overshoot_px

                # Brief anti-bounce grace (120ms) after enter_screen so residual edge swipe never bounces right back
                can_return = (time.monotonic() - self._entered_at) >= 0.12
                if can_return:
                    if self._entry_edge == "left" and nx < min_x - ov:
                        norm = (self._cur_y - min_y) / max(height - 1, 1)
                        self.leave_screen()
                        return ("left", min(max(norm, 0.0), 1.0))
                    if self._entry_edge == "right" and nx > max_x + ov:
                        norm = (self._cur_y - min_y) / max(height - 1, 1)
                        self.leave_screen()
                        return ("right", min(max(norm, 0.0), 1.0))
                    if self._entry_edge == "top" and ny < min_y - ov:
                        norm = (self._cur_x - min_x) / max(width - 1, 1)
                        self.leave_screen()
                        return ("top", min(max(norm, 0.0), 1.0))
                    if self._entry_edge == "bottom" and ny > max_y + ov:
                        norm = (self._cur_x - min_x) / max(width - 1, 1)
                        self.leave_screen()
                        return ("bottom", min(max(norm, 0.0), 1.0))

                self._move_cursor_absolute(nx, ny)
                self._sync_cursor_visibility(force=False)
                return None

            if pkt.event_type in (MouseEventType.BUTTON_DOWN, MouseEventType.BUTTON_UP):
                self.inject_mouse_button(pkt.button, pkt.event_type == MouseEventType.BUTTON_DOWN)
                return None

            if pkt.event_type == MouseEventType.WHEEL:
                inp = _INPUT(type=INPUT_MOUSE)
                inp.union.mi = _MOUSEINPUT(
                    dx=0, dy=0, mouseData=wintypes.DWORD(pkt.dy & 0xFFFFFFFF), dwFlags=MOUSEEVENTF_WHEEL
                )
                self._send_input(inp)
                return None

            if pkt.event_type == MouseEventType.HWHEEL:
                inp = _INPUT(type=INPUT_MOUSE)
                inp.union.mi = _MOUSEINPUT(
                    dx=0, dy=0, mouseData=wintypes.DWORD(pkt.dx & 0xFFFFFFFF), dwFlags=MOUSEEVENTF_HWHEEL
                )
                self._send_input(inp)
                return None

        return None

    def inject_key(self, vk_code: int, scan_code: int, is_down: bool, is_extended: bool) -> None:
        """Inject a keyboard key down/up event via Win32 SendInput.

        Ignores late key-down events when screen is inactive (#6-2).
        """
        key_tuple = (int(vk_code), int(scan_code), bool(is_extended))
        with self._lock:
            if is_down and not self._active:
                return
            if is_down:
                self._pressed_keys.add(key_tuple)
            else:
                if not self._active and key_tuple not in self._pressed_keys:
                    return
                self._pressed_keys.discard(key_tuple)

            flags = 0
            if is_extended:
                flags |= KEYEVENTF_EXTENDEDKEY
            if not is_down:
                flags |= KEYEVENTF_KEYUP

            inp = _INPUT(type=INPUT_KEYBOARD)
            inp.union.ki = _KEYBDINPUT(
                wVk=int(vk_code) & 0xFFFF,
                wScan=int(scan_code) & 0xFFFF,
                dwFlags=flags,
                time=0,
                dwExtraInfo=0,
            )
            self._send_input(inp)

    def release_all_buttons(self) -> None:
        """Emit button-up events for all mouse buttons currently tracked as pressed (#4)."""
        with self._lock:
            held = list(self._pressed_buttons)
            self._pressed_buttons.clear()
        for button in held:
            flag, mdata = _mouse_button_flags(button, is_down=False)
            if flag:
                inp = _INPUT(type=INPUT_MOUSE)
                inp.union.mi = _MOUSEINPUT(dx=0, dy=0, mouseData=mdata, dwFlags=flag)
                self._send_input(inp)

    def release_all_keys(self) -> None:
        """Emit key-up and button-up events for all tracked inputs (#4)."""
        with self._lock:
            held_keys = list(self._pressed_keys)
            self._pressed_keys.clear()
        for vk_code, scan_code, is_extended in held_keys:
            flags = KEYEVENTF_KEYUP | (KEYEVENTF_EXTENDEDKEY if is_extended else 0)
            inp = _INPUT(type=INPUT_KEYBOARD)
            inp.union.ki = _KEYBDINPUT(
                wVk=vk_code & 0xFFFF,
                wScan=scan_code & 0xFFFF,
                dwFlags=flags,
                time=0,
                dwExtraInfo=0,
            )
            self._send_input(inp)
        self.release_all_buttons()

    def release_all_inputs(self) -> None:
        """Alias releasing all held keys and mouse buttons."""
        self.release_all_keys()
