"""Win32 WH_MOUSE_LL / WH_KEYBOARD_LL low-level hooks with safe unhook and Panic Switch."""

from __future__ import annotations

import atexit
import ctypes
import logging
import sys
import threading
import weakref
from ctypes import wintypes
from typing import Callable, Optional

from shared.protocol import MouseButton, MouseEventType

logger = logging.getLogger(__name__)

# Hook constants
WH_KEYBOARD_LL = 13
WH_MOUSE_LL = 14
WM_QUIT = 0x0012

# Mouse messages
WM_MOUSEMOVE = 0x0200
WM_LBUTTONDOWN = 0x0201
WM_LBUTTONUP = 0x0202
WM_RBUTTONDOWN = 0x0204
WM_RBUTTONUP = 0x0205
WM_MBUTTONDOWN = 0x0207
WM_MBUTTONUP = 0x0208
WM_MOUSEWHEEL = 0x020A
WM_XBUTTONDOWN = 0x020B
WM_XBUTTONUP = 0x020C
WM_MOUSEHWHEEL = 0x020E

# Keyboard messages
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105

# Flags
LLMHF_INJECTED = 0x00000001
LLKHF_EXTENDED = 0x00000001
LLKHF_INJECTED = 0x00000010

# Virtual keys for Panic Switch
VK_ESCAPE = 0x1B
VK_SCROLL = 0x91
VK_CONTROL = 0x11
VK_LCONTROL = 0xA2
VK_RCONTROL = 0xA3
VK_MENU = 0x12
VK_LMENU = 0xA4
VK_RMENU = 0xA5
VK_SHIFT = 0x10
VK_LSHIFT = 0xA0
VK_RSHIFT = 0xA1
VK_LWIN = 0x5B
VK_RWIN = 0x5C

LRESULT = ctypes.c_ssize_t
ULONG_PTR = ctypes.c_size_t


class _POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class _MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("pt", _POINT),
        ("mouseData", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class _KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


_HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)

# Track live hook instances for guaranteed atexit cleanup
_ACTIVE_HOOKS: list[weakref.ref["LowLevelInputHook"]] = []


def _cleanup_all_hooks() -> None:
    for ref in list(_ACTIVE_HOOKS):
        inst = ref()
        if inst is not None:
            try:
                inst.stop()
            except Exception:
                pass


atexit.register(_cleanup_all_hooks)


def set_cursor_pos(x: int, y: int) -> bool:
    """Safely warp the Windows cursor to (x, y)."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.user32.SetCursorPos(int(x), int(y)))
    except Exception:
        return False


def get_cursor_pos() -> tuple[int, int]:
    """Return current Windows cursor position (x, y)."""
    if sys.platform != "win32":
        return (0, 0)
    pt = _POINT()
    if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
        return int(pt.x), int(pt.y)
    return (0, 0)


class LowLevelInputHook:
    """Manages Win32 WH_MOUSE_LL and WH_KEYBOARD_LL on a dedicated message-loop thread.

    - In LOCAL mode: observes mouse movement to detect screen edge transitions without blocking input.
    - In REMOTE mode: parks the local cursor at an anchor coordinate, suppresses local input,
      and streams relative mouse deltas, clicks, wheel events, and keystrokes to callbacks.
    - Panic Switch (`Scroll Lock` or `Ctrl+Alt+Esc`) always overrides REMOTE mode immediately.
    """

    def __init__(
        self,
        on_local_mouse_move: Optional[Callable[[int, int], None]] = None,
        on_remote_mouse: Optional[Callable[[MouseEventType, MouseButton, int, int], None]] = None,
        on_remote_key: Optional[Callable[[int, int, bool, bool], None]] = None,
        on_panic: Optional[Callable[[str], None]] = None,
        anchor_pos: tuple[int, int] = (960, 540),
        mouse_sensitivity: float = 1.0,
    ) -> None:
        self.on_local_mouse_move = on_local_mouse_move
        self.on_remote_mouse = on_remote_mouse
        self.on_remote_key = on_remote_key
        self.on_panic = on_panic

        self._anchor_x, self._anchor_y = int(anchor_pos[0]), int(anchor_pos[1])
        self._mouse_sensitivity = float(mouse_sensitivity)

        self._remote_mode = False
        self._lock = threading.RLock()
        self._pressed_vks: set[int] = set()

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._thread_id: Optional[int] = None
        self._ready_event = threading.Event()
        self._mouse_hook: Optional[int] = None
        self._kbd_hook: Optional[int] = None

        # Keep strong references to ctypes callbacks so GC never collects them
        self._mouse_proc_ref: Optional[object] = None
        self._kbd_proc_ref: Optional[object] = None

        _ACTIVE_HOOKS.append(weakref.ref(self))

    @property
    def is_remote_mode(self) -> bool:
        return self._remote_mode

    def set_anchor(self, x: int, y: int) -> None:
        with self._lock:
            self._anchor_x = int(x)
            self._anchor_y = int(y)

    def set_mouse_sensitivity(self, sensitivity: float) -> None:
        with self._lock:
            self._mouse_sensitivity = max(0.1, min(5.0, float(sensitivity)))

    def enter_remote_mode(self) -> None:
        """Lock local input and anchor cursor at primary monitor center."""
        with self._lock:
            if self._remote_mode:
                return
            self._pressed_vks.clear()
            set_cursor_pos(self._anchor_x, self._anchor_y)
            self._remote_mode = True
            logger.info("InputHook -> REMOTE mode (anchor=%d,%d)", self._anchor_x, self._anchor_y)

    def exit_remote_mode(self, restore_pos: Optional[tuple[int, int]] = None) -> None:
        """Immediately restore local Windows input control."""
        with self._lock:
            was_remote = self._remote_mode
            self._remote_mode = False
            self._pressed_vks.clear()
        if restore_pos is not None:
            set_cursor_pos(restore_pos[0], restore_pos[1])
        if was_remote:
            logger.info("InputHook -> LOCAL mode (restore=%s)", restore_pos)

    def start(self) -> bool:
        """Start the Win32 hook thread and install WH_MOUSE_LL + WH_KEYBOARD_LL."""
        if sys.platform != "win32":
            logger.warning("LowLevelInputHook is only supported on Windows.")
            return False
        if self._running:
            return True

        self._running = True
        self._ready_event.clear()
        self._thread = threading.Thread(target=self._hook_loop, name="CrossFlow-InputHook", daemon=True)
        self._thread.start()
        self._ready_event.wait(timeout=3.0)
        return self._mouse_hook is not None and self._kbd_hook is not None

    def stop(self) -> None:
        """Unhook cleanly and terminate the hook message loop."""
        self.exit_remote_mode()
        self._running = False
        tid = self._thread_id
        if sys.platform == "win32" and tid:
            try:
                ctypes.windll.user32.PostThreadMessageW(tid, WM_QUIT, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=2.0)
        self._thread = None
        self._thread_id = None

    def _is_ctrl_pressed(self) -> bool:
        return bool(self._pressed_vks.intersection({VK_CONTROL, VK_LCONTROL, VK_RCONTROL}))

    def _is_alt_pressed(self) -> bool:
        return bool(self._pressed_vks.intersection({VK_MENU, VK_LMENU, VK_RMENU}))

    def _trigger_panic(self, reason: str) -> None:
        self.exit_remote_mode()
        cb = self.on_panic
        if cb:
            # Dispatch on worker thread so we never block the Windows low-level hook callback!
            threading.Thread(target=cb, args=(reason,), daemon=True).start()

    def _hook_loop(self) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32

        user32.SetWindowsHookExW.argtypes = [ctypes.c_int, _HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
        user32.SetWindowsHookExW.restype = ctypes.c_void_p
        user32.CallNextHookEx.argtypes = [ctypes.c_void_p, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
        user32.CallNextHookEx.restype = LRESULT
        user32.UnhookWindowsHookEx.argtypes = [ctypes.c_void_p]
        user32.UnhookWindowsHookEx.restype = wintypes.BOOL

        self._thread_id = kernel32.GetCurrentThreadId()

        def mouse_proc(n_code: int, w_param: int, l_param: int) -> int:
            if n_code >= 0:
                info = ctypes.cast(l_param, ctypes.POINTER(_MSLLHOOKSTRUCT)).contents
                # Ignore our own SetCursorPos / injected events
                if not (info.flags & LLMHF_INJECTED):
                    if not self._remote_mode:
                        if w_param == WM_MOUSEMOVE:
                            cb = self.on_local_mouse_move
                            if cb:
                                try:
                                    cb(int(info.pt.x), int(info.pt.y))
                                except Exception:
                                    pass
                    else:
                        self._handle_remote_mouse(w_param, info)
                        return 1  # Suppress local mouse action
            return int(user32.CallNextHookEx(self._mouse_hook, n_code, w_param, l_param))

        def kbd_proc(n_code: int, w_param: int, l_param: int) -> int:
            if n_code >= 0:
                info = ctypes.cast(l_param, ctypes.POINTER(_KBDLLHOOKSTRUCT)).contents
                if not (info.flags & LLKHF_INJECTED):
                    vk = int(info.vkCode)
                    scan = int(info.scanCode)
                    is_down = w_param in (WM_KEYDOWN, WM_SYSKEYDOWN)
                    is_up = w_param in (WM_KEYUP, WM_SYSKEYUP)
                    is_extended = bool(info.flags & LLKHF_EXTENDED)

                    if is_down:
                        self._pressed_vks.add(vk)
                    elif is_up:
                        self._pressed_vks.discard(vk)

                    if self._remote_mode:
                        # Emergency Panic Switch: Scroll Lock OR Ctrl+Alt+Esc
                        if is_down and (
                            vk == VK_SCROLL
                            or (vk == VK_ESCAPE and self._is_ctrl_pressed() and self._is_alt_pressed())
                        ):
                            self._trigger_panic("비상 탈출 단축키 입력")
                            return 1

                        if is_down or is_up:
                            cb = self.on_remote_key
                            if cb:
                                try:
                                    cb(vk, scan, is_down, is_extended)
                                except Exception:
                                    pass
                        return 1  # Suppress local keyboard action
            return int(user32.CallNextHookEx(self._kbd_hook, n_code, w_param, l_param))

        self._mouse_proc_ref = _HOOKPROC(mouse_proc)
        self._kbd_proc_ref = _HOOKPROC(kbd_proc)

        self._mouse_hook = user32.SetWindowsHookExW(WH_MOUSE_LL, self._mouse_proc_ref, None, 0)
        self._kbd_hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._kbd_proc_ref, None, 0)
        if not self._mouse_hook or not self._kbd_hook:
            logger.error("Failed to install Win32 low-level hooks (mouse=%s, kbd=%s)", self._mouse_hook, self._kbd_hook)
        self._ready_event.set()

        msg = wintypes.MSG()
        try:
            while self._running:
                ret = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if ret <= 0:
                    break
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            if self._mouse_hook:
                user32.UnhookWindowsHookEx(self._mouse_hook)
                self._mouse_hook = None
            if self._kbd_hook:
                user32.UnhookWindowsHookEx(self._kbd_hook)
                self._kbd_hook = None
            self._remote_mode = False
            logger.info("Win32 low-level hooks cleanly unhooked.")

    def _handle_remote_mouse(self, w_param: int, info: _MSLLHOOKSTRUCT) -> None:
        cb = self.on_remote_mouse
        if cb is None:
            return
        try:
            if w_param == WM_MOUSEMOVE:
                raw_dx = int(info.pt.x) - self._anchor_x
                raw_dy = int(info.pt.y) - self._anchor_y
                if raw_dx == 0 and raw_dy == 0:
                    return
                if self._mouse_sensitivity != 1.0:
                    dx = int(round(raw_dx * self._mouse_sensitivity))
                    dy = int(round(raw_dy * self._mouse_sensitivity))
                    if dx == 0 and raw_dx != 0:
                        dx = 1 if raw_dx > 0 else -1
                    if dy == 0 and raw_dy != 0:
                        dy = 1 if raw_dy > 0 else -1
                else:
                    dx, dy = raw_dx, raw_dy
                cb(MouseEventType.MOVE, MouseButton.NONE, dx, dy)
            elif w_param == WM_LBUTTONDOWN:
                cb(MouseEventType.BUTTON_DOWN, MouseButton.LEFT, 0, 0)
            elif w_param == WM_LBUTTONUP:
                cb(MouseEventType.BUTTON_UP, MouseButton.LEFT, 0, 0)
            elif w_param == WM_RBUTTONDOWN:
                cb(MouseEventType.BUTTON_DOWN, MouseButton.RIGHT, 0, 0)
            elif w_param == WM_RBUTTONUP:
                cb(MouseEventType.BUTTON_UP, MouseButton.RIGHT, 0, 0)
            elif w_param == WM_MBUTTONDOWN:
                cb(MouseEventType.BUTTON_DOWN, MouseButton.MIDDLE, 0, 0)
            elif w_param == WM_MBUTTONUP:
                cb(MouseEventType.BUTTON_UP, MouseButton.MIDDLE, 0, 0)
            elif w_param == WM_XBUTTONDOWN:
                xbtn = (info.mouseData >> 16) & 0xFFFF
                btn = MouseButton.X1 if xbtn == 1 else MouseButton.X2
                cb(MouseEventType.BUTTON_DOWN, btn, 0, 0)
            elif w_param == WM_XBUTTONUP:
                xbtn = (info.mouseData >> 16) & 0xFFFF
                btn = MouseButton.X1 if xbtn == 1 else MouseButton.X2
                cb(MouseEventType.BUTTON_UP, btn, 0, 0)
            elif w_param == WM_MOUSEWHEEL:
                delta = ctypes.c_short((info.mouseData >> 16) & 0xFFFF).value
                cb(MouseEventType.WHEEL, MouseButton.NONE, 0, int(delta))
            elif w_param == WM_MOUSEHWHEEL:
                delta = ctypes.c_short((info.mouseData >> 16) & 0xFFFF).value
                cb(MouseEventType.HWHEEL, MouseButton.NONE, int(delta), 0)
        except Exception:
            pass
