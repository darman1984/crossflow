"""Native Win32 click-through software cursor overlay for PCs where Windows hides the OS cursor.

On Windows 10/11 PCs without a physical USB mouse attached (or in tablet/touchpad-only mode),
SendInput moves the logical pointer (hover/click work) while Windows refuses to render the
hardware cursor sprite (`GetCursorInfo().flags & CURSOR_SHOWING == 0` or `SM_MOUSEPRESENT == 0`).
This overlay draws a crisp, zero-focus, click-through pointer arrow directly via signed OS DLLs.
"""

from __future__ import annotations

import ctypes
import sys
import threading
from ctypes import wintypes
from typing import Optional

# Win32 constants
SM_MOUSEPRESENT = 19
CURSOR_SHOWING = 0x00000001

WS_POPUP = 0x80000000
WS_EX_TOPMOST = 0x00000008
WS_EX_TRANSPARENT = 0x00000020
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_LAYERED = 0x00080000
WS_EX_NOACTIVATE = 0x08000000

LWA_COLORKEY = 0x00000001
SW_HIDE = 0
SWP_NOSIZE = 0x0001
SWP_NOACTIVATE = 0x0010
SWP_SHOWWINDOW = 0x0040
HWND_TOPMOST = -1

WM_DESTROY = 0x0002
WM_PAINT = 0x000F
WM_CLOSE = 0x0010
WM_USER = 0x0400
WM_OVERLAY_UPDATE = WM_USER + 30

PS_SOLID = 0
COLORKEY_MAGENTA = 0x00FF00FF  # RGB(255, 0, 255)

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_void_p, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class _CURSORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("hCursor", ctypes.c_void_p),
        ("ptScreenPos", wintypes.POINT),
    ]


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", ctypes.c_void_p),
        ("hIcon", ctypes.c_void_p),
        ("hCursor", ctypes.c_void_p),
        ("hbrBackground", ctypes.c_void_p),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class _PAINTSTRUCT(ctypes.Structure):
    _fields_ = [
        ("hdc", ctypes.c_void_p),
        ("fErase", wintypes.BOOL),
        ("rcPaint", wintypes.RECT),
        ("fRestore", wintypes.BOOL),
        ("fIncUpdate", wintypes.BOOL),
        ("rgbReserved", ctypes.c_byte * 32),
    ]


def is_os_cursor_visible() -> bool:
    """Return True if Windows currently reports a visible hardware/DWM cursor sprite."""
    if sys.platform != "win32":
        return True
    try:
        user32 = ctypes.windll.user32
        if not user32.GetSystemMetrics(SM_MOUSEPRESENT):
            return False
        ci = _CURSORINFO(cbSize=ctypes.sizeof(_CURSORINFO))
        if user32.GetCursorInfo(ctypes.byref(ci)):
            return bool(ci.flags & CURSOR_SHOWING)
    except Exception:
        pass
    return True


class SoftwareCursorOverlay:
    """Thread-safe, click-through topmost arrow window following injected remote coordinates."""

    _cls_seq = 0
    SIZE = 24

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hwnd: Optional[int] = None
        self._running = False
        self._ready = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._wndproc_ref: Optional[object] = None

        self._visible = False
        self._x = 0
        self._y = 0

    def _ensure_started(self) -> bool:
        if sys.platform != "win32":
            return False
        with self._lock:
            if self._running:
                return self._hwnd is not None
            self._running = True
            self._ready.clear()
        self._thread = threading.Thread(target=self._run_loop, name="CrossFlow-CursorOverlay", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2.0)
        return self._hwnd is not None

    def show_at(self, x: int, y: int) -> None:
        if sys.platform != "win32":
            return
        if not self._ensure_started():
            return
        with self._lock:
            self._visible = True
            self._x = int(x)
            self._y = int(y)
            hwnd = self._hwnd
        if hwnd:
            try:
                ctypes.windll.user32.PostMessageW(ctypes.c_void_p(hwnd), WM_OVERLAY_UPDATE, 0, 0)
            except Exception:
                pass

    def hide(self) -> None:
        with self._lock:
            if not self._visible:
                return
            self._visible = False
            hwnd = self._hwnd
        if sys.platform == "win32" and hwnd:
            try:
                ctypes.windll.user32.PostMessageW(ctypes.c_void_p(hwnd), WM_OVERLAY_UPDATE, 0, 0)
            except Exception:
                pass

    def stop(self) -> None:
        self._running = False
        hwnd = self._hwnd
        if sys.platform == "win32" and hwnd:
            try:
                ctypes.windll.user32.PostMessageW(ctypes.c_void_p(hwnd), WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=1.5)
        self._thread = None

    def _run_loop(self) -> None:
        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32
        kernel32 = ctypes.windll.kernel32

        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = ctypes.c_void_p
        user32.RegisterClassW.argtypes = [ctypes.POINTER(_WNDCLASSW)]
        user32.RegisterClassW.restype = wintypes.ATOM
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ]
        user32.CreateWindowExW.restype = ctypes.c_void_p
        user32.DefWindowProcW.argtypes = [ctypes.c_void_p, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = LRESULT
        user32.SetLayeredWindowAttributes.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_ubyte, wintypes.DWORD]
        user32.SetWindowPos.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, ctypes.c_int, wintypes.UINT,
        ]
        user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
        user32.BeginPaint.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PAINTSTRUCT)]
        user32.BeginPaint.restype = ctypes.c_void_p
        user32.EndPaint.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PAINTSTRUCT)]
        user32.FillRect.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.RECT), ctypes.c_void_p]
        gdi32.CreateSolidBrush.argtypes = [wintypes.DWORD]
        gdi32.CreateSolidBrush.restype = ctypes.c_void_p
        gdi32.CreatePen.argtypes = [ctypes.c_int, ctypes.c_int, wintypes.DWORD]
        gdi32.CreatePen.restype = ctypes.c_void_p
        gdi32.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        gdi32.SelectObject.restype = ctypes.c_void_p
        gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
        gdi32.Polygon.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.POINT), ctypes.c_int]

        # Crisp pointer arrow polygon with tip at (0, 0)
        arrow_pts = (wintypes.POINT * 7)(
            wintypes.POINT(0, 0),
            wintypes.POINT(0, 18),
            wintypes.POINT(4, 14),
            wintypes.POINT(8, 21),
            wintypes.POINT(11, 19),
            wintypes.POINT(7, 13),
            wintypes.POINT(13, 13),
        )

        SoftwareCursorOverlay._cls_seq += 1
        cls_name = f"CrossFlowSoftCursor_{SoftwareCursorOverlay._cls_seq}"
        hinst = kernel32.GetModuleHandleW(None)

        def wndproc(hwnd_ptr: int, msg: int, wparam: int, lparam: int) -> int:
            if msg == WM_OVERLAY_UPDATE:
                with self._lock:
                    vis, x, y = self._visible, self._x, self._y
                if vis:
                    user32.SetWindowPos(
                        ctypes.c_void_p(hwnd_ptr),
                        ctypes.c_void_p(HWND_TOPMOST),
                        x,
                        y,
                        self.SIZE,
                        self.SIZE,
                        SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    )
                else:
                    user32.ShowWindow(ctypes.c_void_p(hwnd_ptr), SW_HIDE)
                return 0
            elif msg == WM_PAINT:
                ps = _PAINTSTRUCT()
                hdc = user32.BeginPaint(ctypes.c_void_p(hwnd_ptr), ctypes.byref(ps))
                if hdc:
                    bg_brush = gdi32.CreateSolidBrush(COLORKEY_MAGENTA)
                    rect = wintypes.RECT(0, 0, self.SIZE, self.SIZE)
                    user32.FillRect(ctypes.c_void_p(hdc), ctypes.byref(rect), ctypes.c_void_p(bg_brush))
                    gdi32.DeleteObject(ctypes.c_void_p(bg_brush))

                    pen = gdi32.CreatePen(PS_SOLID, 2, 0x00000000)      # Black outline
                    brush = gdi32.CreateSolidBrush(0x00FFFFFF)         # White fill
                    old_pen = gdi32.SelectObject(ctypes.c_void_p(hdc), ctypes.c_void_p(pen))
                    old_brush = gdi32.SelectObject(ctypes.c_void_p(hdc), ctypes.c_void_p(brush))
                    gdi32.Polygon(ctypes.c_void_p(hdc), arrow_pts, 7)
                    gdi32.SelectObject(ctypes.c_void_p(hdc), ctypes.c_void_p(old_pen))
                    gdi32.SelectObject(ctypes.c_void_p(hdc), ctypes.c_void_p(old_brush))
                    gdi32.DeleteObject(ctypes.c_void_p(pen))
                    gdi32.DeleteObject(ctypes.c_void_p(brush))
                    user32.EndPaint(ctypes.c_void_p(hwnd_ptr), ctypes.byref(ps))
                return 0
            elif msg == WM_CLOSE:
                user32.DestroyWindow(ctypes.c_void_p(hwnd_ptr))
                return 0
            elif msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(ctypes.c_void_p(hwnd_ptr), msg, wparam, lparam))

        self._wndproc_ref = WNDPROC(wndproc)
        wc = _WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        user32.RegisterClassW(ctypes.byref(wc))

        ex_style = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
        hwnd = user32.CreateWindowExW(
            ex_style, cls_name, cls_name, WS_POPUP, 0, 0, self.SIZE, self.SIZE, None, None, hinst, None
        )
        if not hwnd:
            self._ready.set()
            return

        user32.SetLayeredWindowAttributes(ctypes.c_void_p(hwnd), COLORKEY_MAGENTA, 255, LWA_COLORKEY)
        self._hwnd = int(hwnd)
        self._ready.set()

        msg = wintypes.MSG()
        try:
            while self._running:
                ret = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if ret <= 0:
                    break
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            self._hwnd = None
