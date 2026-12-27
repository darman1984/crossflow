"""Native Win32 System Tray icon (Shell_NotifyIconW) using pure Python ctypes.

Uses only signed Microsoft Windows OS DLLs (user32, shell32, gdi32, kernel32), so it works
cleanly under Windows 11 Smart App Control without PyQt6 or third-party tray packages.
"""

from __future__ import annotations

import ctypes
import logging
import sys
import threading
from ctypes import wintypes
from dataclasses import dataclass
from typing import Callable, Optional

logger = logging.getLogger(__name__)

# Win32 constants
WM_NULL = 0x0000
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_TRAY_UPDATE = WM_USER + 21
WM_TRAY_BALLOON = WM_USER + 22

WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002

NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010
NIIF_INFO = 0x00000001

MF_STRING = 0x00000000
MF_GRAYED = 0x00000001
MF_SEPARATOR = 0x00000800

TPM_LEFTALIGN = 0x0000
TPM_BOTTOMALIGN = 0x0020
TPM_RETURNCMD = 0x0100
TPM_RIGHTBUTTON = 0x0002

IDI_APPLICATION = 32512

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_void_p, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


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


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", ctypes.c_void_p),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", ctypes.c_void_p),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", _GUID),
        ("hBalloonIcon", ctypes.c_void_p),
    ]


class _ICONINFO(ctypes.Structure):
    _fields_ = [
        ("fIcon", wintypes.BOOL),
        ("xHotspot", wintypes.DWORD),
        ("yHotspot", wintypes.DWORD),
        ("hbmMask", ctypes.c_void_p),
        ("hbmColor", ctypes.c_void_p),
    ]


class _POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


@dataclass
class TrayMenuItem:
    label: str
    callback: Optional[Callable[[], None]] = None
    enabled: bool = True
    separator: bool = False


def _create_colored_icon(color_hex: str) -> Optional[int]:
    """Create a crisp 16x16 solid rounded-square Win32 HICON (BGRA)."""
    if sys.platform != "win32":
        return None
    try:
        hx = color_hex.lstrip("#")
        r = int(hx[0:2], 16)
        g = int(hx[2:4], 16)
        b = int(hx[4:6], 16)

        size = 16
        pixels = bytearray(size * size * 4)
        for y in range(size):
            for x in range(size):
                idx = (y * size + x) * 4
                # Corner cut for rounded look
                in_corner = (x in (0, size - 1) and y in (0, size - 1))
                # Inner white monitor dot/bars
                in_inner = (4 <= x <= 6 and 5 <= y <= 10) or (9 <= x <= 11 and 5 <= y <= 10)
                if in_corner:
                    pixels[idx : idx + 4] = bytes([0, 0, 0, 0])
                elif in_inner:
                    pixels[idx : idx + 4] = bytes([255, 255, 255, 255])
                else:
                    pixels[idx : idx + 4] = bytes([b, g, r, 255])

        gdi32 = ctypes.windll.gdi32
        user32 = ctypes.windll.user32

        gdi32.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, wintypes.UINT, wintypes.UINT, ctypes.c_void_p]
        gdi32.CreateBitmap.restype = ctypes.c_void_p
        gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
        user32.CreateIconIndirect.argtypes = [ctypes.POINTER(_ICONINFO)]
        user32.CreateIconIndirect.restype = ctypes.c_void_p

        buf = (ctypes.c_ubyte * len(pixels)).from_buffer(pixels)
        hbm_color = gdi32.CreateBitmap(size, size, 1, 32, ctypes.byref(buf))
        mask_bytes = (ctypes.c_ubyte * (size * 2))(*([0] * (size * 2)))
        hbm_mask = gdi32.CreateBitmap(size, size, 1, 1, ctypes.byref(mask_bytes))

        info = _ICONINFO(fIcon=True, xHotspot=0, yHotspot=0, hbmMask=hbm_mask, hbmColor=hbm_color)
        hicon = user32.CreateIconIndirect(ctypes.byref(info))

        if hbm_color:
            gdi32.DeleteObject(hbm_color)
        if hbm_mask:
            gdi32.DeleteObject(hbm_mask)
        return int(hicon) if hicon else None
    except Exception:
        return None


class Win32TrayIcon:
    """Thread-safe native Windows system tray icon with right-click popup menu and balloon alerts."""

    _class_counter = 0

    def __init__(
        self,
        tooltip: str,
        color_hex: str = "#2563EB",
        menu_builder: Optional[Callable[[], list[TrayMenuItem]]] = None,
        on_activate: Optional[Callable[[], None]] = None,
    ) -> None:
        self._tooltip = tooltip[:127]
        self._color_hex = color_hex
        self._menu_builder = menu_builder
        self._on_activate = on_activate

        self._lock = threading.Lock()
        self._hwnd: Optional[int] = None
        self._hicon: Optional[int] = None
        self._custom_icon = False
        self._running = False
        self._ready = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._wndproc_ref: Optional[object] = None

        self._pending_balloon: Optional[tuple[str, str]] = None

    def start(self) -> bool:
        if sys.platform != "win32" or self._running:
            return False
        self._running = True
        self._ready.clear()
        self._thread = threading.Thread(target=self._run_loop, name="CrossFlow-Win32Tray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3.0)
        return self._hwnd is not None

    def stop(self) -> None:
        self._running = False
        hwnd = self._hwnd
        if sys.platform == "win32" and hwnd:
            try:
                user32 = ctypes.windll.user32
                user32.PostMessageW.argtypes = [ctypes.c_void_p, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
                user32.PostMessageW(ctypes.c_void_p(hwnd), WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=2.0)
        self._thread = None

    def update(self, tooltip: Optional[str] = None, color_hex: Optional[str] = None) -> None:
        with self._lock:
            if tooltip is not None:
                self._tooltip = tooltip[:127]
            if color_hex is not None:
                self._color_hex = color_hex
            hwnd = self._hwnd
        if sys.platform == "win32" and hwnd:
            try:
                ctypes.windll.user32.PostMessageW(ctypes.c_void_p(hwnd), WM_TRAY_UPDATE, 0, 0)
            except Exception:
                pass

    def show_balloon(self, title: str, message: str) -> None:
        with self._lock:
            self._pending_balloon = (title[:63], message[:255])
            hwnd = self._hwnd
        if sys.platform == "win32" and hwnd:
            try:
                ctypes.windll.user32.PostMessageW(ctypes.c_void_p(hwnd), WM_TRAY_BALLOON, 0, 0)
            except Exception:
                pass

    def _apply_icon(self, color_hex: str) -> int:
        user32 = ctypes.windll.user32
        user32.DestroyIcon.argtypes = [ctypes.c_void_p]
        user32.LoadIconW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        user32.LoadIconW.restype = ctypes.c_void_p

        old_icon = self._hicon
        old_custom = self._custom_icon

        new_icon = _create_colored_icon(color_hex)
        if new_icon:
            self._hicon = new_icon
            self._custom_icon = True
        else:
            self._hicon = int(user32.LoadIconW(None, ctypes.c_void_p(IDI_APPLICATION)))
            self._custom_icon = False

        if old_icon and old_custom:
            try:
                user32.DestroyIcon(ctypes.c_void_p(old_icon))
            except Exception:
                pass
        return self._hicon

    def _run_loop(self) -> None:
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32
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
        user32.DestroyWindow.argtypes = [ctypes.c_void_p]
        user32.PostMessageW.argtypes = [ctypes.c_void_p, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
        user32.CreatePopupMenu.restype = ctypes.c_void_p
        user32.AppendMenuW.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
        user32.TrackPopupMenu.argtypes = [
            ctypes.c_void_p, wintypes.UINT, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
        ]
        user32.TrackPopupMenu.restype = wintypes.BOOL
        user32.DestroyMenu.argtypes = [ctypes.c_void_p]
        shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
        shell32.Shell_NotifyIconW.restype = wintypes.BOOL

        Win32TrayIcon._class_counter += 1
        cls_name = f"CrossFlowTrayWindow_{Win32TrayIcon._class_counter}"
        hinst = kernel32.GetModuleHandleW(None)

        def _make_nid(flags: int) -> _NOTIFYICONDATAW:
            with self._lock:
                tip = self._tooltip
            nid = _NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            nid.hWnd = ctypes.c_void_p(self._hwnd)
            nid.uID = 1
            nid.uFlags = flags
            nid.uCallbackMessage = WM_TRAYICON
            nid.hIcon = ctypes.c_void_p(self._hicon)
            nid.szTip = tip
            return nid

        def _show_context_menu(hwnd_ptr: int) -> None:
            builder = self._menu_builder
            if builder is None:
                return
            try:
                items = builder()
            except Exception:
                return
            hmenu = user32.CreatePopupMenu()
            if not hmenu:
                return
            callbacks: dict[int, Callable[[], None]] = {}
            try:
                for idx, item in enumerate(items, start=1001):
                    if item.separator:
                        user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
                    else:
                        flags = MF_STRING | (0 if item.enabled else MF_GRAYED)
                        user32.AppendMenuW(hmenu, flags, idx, item.label)
                        if item.callback is not None:
                            callbacks[idx] = item.callback

                pt = _POINT()
                user32.GetCursorPos(ctypes.byref(pt))
                user32.SetForegroundWindow(ctypes.c_void_p(hwnd_ptr))
                cmd = user32.TrackPopupMenu(
                    hmenu,
                    TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_RIGHTBUTTON,
                    pt.x,
                    pt.y,
                    0,
                    ctypes.c_void_p(hwnd_ptr),
                    None,
                )
                user32.PostMessageW(ctypes.c_void_p(hwnd_ptr), WM_NULL, 0, 0)
                if cmd and cmd in callbacks:
                    try:
                        callbacks[cmd]()
                    except Exception as exc:
                        logger.debug("Tray menu callback error: %s", exc)
            finally:
                user32.DestroyMenu(hmenu)

        def wndproc(hwnd_ptr: int, msg: int, wparam: int, lparam: int) -> int:
            if msg == WM_TRAYICON:
                ev = lparam & 0xFFFF
                if ev in (WM_LBUTTONDBLCLK, WM_LBUTTONUP):
                    if self._on_activate:
                        try:
                            self._on_activate()
                        except Exception:
                            pass
                elif ev == WM_RBUTTONUP:
                    _show_context_menu(hwnd_ptr)
                return 0
            elif msg == WM_TRAY_UPDATE:
                with self._lock:
                    color = self._color_hex
                self._apply_icon(color)
                nid = _make_nid(NIF_ICON | NIF_TIP)
                shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
                return 0
            elif msg == WM_TRAY_BALLOON:
                with self._lock:
                    balloon = self._pending_balloon
                    self._pending_balloon = None
                if balloon:
                    nid = _make_nid(NIF_INFO)
                    nid.szInfoTitle = balloon[0]
                    nid.szInfo = balloon[1]
                    nid.dwInfoFlags = NIIF_INFO
                    shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
                return 0
            elif msg == WM_CLOSE:
                user32.DestroyWindow(ctypes.c_void_p(hwnd_ptr))
                return 0
            elif msg == WM_DESTROY:
                nid = _make_nid(0)
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(ctypes.c_void_p(hwnd_ptr), msg, wparam, lparam))

        self._wndproc_ref = WNDPROC(wndproc)
        wc = _WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        user32.RegisterClassW(ctypes.byref(wc))

        hwnd = user32.CreateWindowExW(0, cls_name, cls_name, 0, 0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            self._ready.set()
            return

        self._hwnd = int(hwnd)
        with self._lock:
            color = self._color_hex
        self._apply_icon(color)
        nid = _make_nid(NIF_MESSAGE | NIF_ICON | NIF_TIP)
        shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))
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
            if self._hicon and self._custom_icon:
                try:
                    user32.DestroyIcon(ctypes.c_void_p(self._hicon))
                except Exception:
                    pass
            self._hwnd = None
            self._hicon = None
            self._custom_icon = False
