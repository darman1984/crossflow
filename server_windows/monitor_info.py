"""Win32 EnumDisplayMonitors-based multi-monitor and per-monitor DPI discovery."""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from typing import Iterable

from shared.device_store import MonitorRect

_DPI_INITIALIZED = False


def enable_dpi_awareness() -> None:
    """Enable Per-Monitor V2 DPI awareness so Win32 coordinates match physical pixels."""
    global _DPI_INITIALIZED
    if _DPI_INITIALIZED or sys.platform != "win32":
        return
    _DPI_INITIALIZED = True
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        user32 = ctypes.windll.user32
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        # PROCESS_PER_MONITOR_DPI_AWARE = 2
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


class _MONITORINFOEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", wintypes.RECT),
        ("rcWork", wintypes.RECT),
        ("dwFlags", wintypes.DWORD),
        ("szDevice", wintypes.WCHAR * 32),
    ]


def _get_monitor_dpi_scale(hmonitor: int) -> float:
    """Return effective DPI scale factor (e.g., 1.0, 1.25, 1.5, 2.0) for a monitor."""
    try:
        shcore = ctypes.windll.shcore
        dpi_x = wintypes.UINT(96)
        dpi_y = wintypes.UINT(96)
        # MDT_EFFECTIVE_DPI = 0
        hr = shcore.GetDpiForMonitor(
            ctypes.c_void_p(hmonitor),
            0,
            ctypes.byref(dpi_x),
            ctypes.byref(dpi_y),
        )
        if hr == 0 and dpi_x.value > 0:
            return round(dpi_x.value / 96.0, 2)
    except Exception:
        pass
    return 1.0


def get_monitors() -> list[MonitorRect]:
    """Enumerate all active Windows monitors with coordinates and per-monitor DPI."""
    if sys.platform != "win32":
        return [
            MonitorRect(
                monitor_id="MONITOR_1",
                name="Primary Display",
                x=0,
                y=0,
                width=1920,
                height=1080,
                dpi_scale=1.0,
                is_primary=True,
            )
        ]

    enable_dpi_awareness()
    monitors: list[MonitorRect] = []
    user32 = ctypes.windll.user32

    MONITORENUMPROC = ctypes.WINFUNCTYPE(
        wintypes.BOOL,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.RECT),
        wintypes.LPARAM,
    )

    def _callback(hmonitor: int, _hdc: int, _lprect: object, _lparam: int) -> bool:
        info = _MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(_MONITORINFOEXW)
        if user32.GetMonitorInfoW(ctypes.c_void_p(hmonitor), ctypes.byref(info)):
            rect = info.rcMonitor
            width = rect.right - rect.left
            height = rect.bottom - rect.top
            is_primary = bool(info.dwFlags & 0x1)  # MONITORINFOF_PRIMARY
            device_name = info.szDevice or f"DISPLAY{len(monitors) + 1}"
            dpi_scale = _get_monitor_dpi_scale(hmonitor)
            monitors.append(
                MonitorRect(
                    monitor_id=device_name,
                    name=f"모니터 {len(monitors) + 1}" + (" (주)" if is_primary else ""),
                    x=int(rect.left),
                    y=int(rect.top),
                    width=int(width),
                    height=int(height),
                    dpi_scale=dpi_scale,
                    is_primary=is_primary,
                )
            )
        return True

    cb = MONITORENUMPROC(_callback)
    user32.EnumDisplayMonitors(None, None, cb, 0)

    if not monitors:
        w = int(user32.GetSystemMetrics(0)) or 1920
        h = int(user32.GetSystemMetrics(1)) or 1080
        monitors.append(
            MonitorRect(
                monitor_id="DISPLAY1",
                name="모니터 1 (주)",
                x=0,
                y=0,
                width=w,
                height=h,
                dpi_scale=1.0,
                is_primary=True,
            )
        )

    monitors.sort(key=lambda m: (not m.is_primary, m.x, m.y))
    return monitors


def compute_virtual_bounds(monitors: Iterable[MonitorRect]) -> tuple[int, int, int, int]:
    """Return (x, y, width, height) bounding box covering all monitors."""
    mon_list = list(monitors)
    if not mon_list:
        return (0, 0, 1920, 1080)
    min_x = min(m.x for m in mon_list)
    min_y = min(m.y for m in mon_list)
    max_x = max(m.x + m.width for m in mon_list)
    max_y = max(m.y + m.height for m in mon_list)
    return (min_x, min_y, max_x - min_x, max_y - min_y)


def get_primary_monitor(monitors: Iterable[MonitorRect]) -> MonitorRect:
    """Return the primary monitor, or the first monitor as fallback."""
    mon_list = list(monitors)
    for m in mon_list:
        if m.is_primary:
            return m
    if mon_list:
        return mon_list[0]
    return MonitorRect("DISPLAY1", "모니터 1 (주)", 0, 0, 1920, 1080, 1.0, True)
