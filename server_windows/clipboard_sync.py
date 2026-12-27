"""Bidirectional Windows text clipboard monitor & injector using Win32 ctypes."""

from __future__ import annotations

import ctypes
import hashlib
import logging
import sys
import threading
import time
from ctypes import wintypes
from typing import Callable, Optional

from shared.config import MAX_CLIPBOARD_BYTES

logger = logging.getLogger(__name__)

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


def read_clipboard_text() -> Optional[str]:
    """Read UTF-16 text from the Windows clipboard safely."""
    if sys.platform != "win32":
        return None
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    user32.GetClipboardData.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]

    if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return None
    if not user32.OpenClipboard(None):
        return None
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            text = ctypes.wstring_at(ptr)
            return text
        finally:
            kernel32.GlobalUnlock(handle)
    except Exception:
        return None
    finally:
        user32.CloseClipboard()


def write_clipboard_text(text: str) -> bool:
    """Write UTF-16 text to the Windows clipboard safely."""
    if sys.platform != "win32":
        return False
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p

    encoded = (text + "\x00").encode("utf-16-le")
    for _ in range(5):
        if user32.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        return False

    hmem = None
    try:
        user32.EmptyClipboard()
        hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not hmem:
            return False
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            return False
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            kernel32.GlobalUnlock(hmem)
        if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
            kernel32.GlobalFree(hmem)
            return False
        hmem = None  # Ownership transferred to Windows
        return True
    except Exception:
        if hmem:
            kernel32.GlobalFree(hmem)
        return False
    finally:
        user32.CloseClipboard()


def _text_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


class ClipboardSyncManager:
    """Watches local clipboard sequence changes and applies remote clipboard updates without echo."""

    def __init__(
        self,
        on_local_change: Callable[[str], None],
        enabled: bool = True,
        max_bytes: int = MAX_CLIPBOARD_BYTES,
        poll_interval_sec: float = 0.15,
    ) -> None:
        self._on_local_change = on_local_change
        self.enabled = enabled
        self.max_bytes = max_bytes
        self._poll_interval = poll_interval_sec

        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_seq: int = -1
        self._last_digest: str = ""

    def start(self) -> None:
        if self._running or sys.platform != "win32":
            return
        self._running = True
        try:
            self._last_seq = int(ctypes.windll.user32.GetClipboardSequenceNumber())
            current = read_clipboard_text()
            if current is not None:
                self._last_digest = _text_digest(current)
        except Exception:
            self._last_seq = 0
        self._thread = threading.Thread(target=self._poll_loop, name="CrossFlow-Clipboard", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def apply_remote_text(self, text: str) -> bool:
        """Apply text received from a remote peer while suppressing echo broadcast."""
        if not self.enabled or text is None:
            return False
        if len(text.encode("utf-8", errors="replace")) > self.max_bytes:
            return False
        digest = _text_digest(text)
        with self._lock:
            if digest == self._last_digest:
                return True
            self._last_digest = digest
            ok = write_clipboard_text(text)
            if ok and sys.platform == "win32":
                try:
                    self._last_seq = int(ctypes.windll.user32.GetClipboardSequenceNumber())
                except Exception:
                    pass
            return ok

    def _poll_loop(self) -> None:
        user32 = ctypes.windll.user32
        while self._running:
            time.sleep(self._poll_interval)
            if not self.enabled:
                continue
            try:
                seq = int(user32.GetClipboardSequenceNumber())
            except Exception:
                continue
            with self._lock:
                if seq == self._last_seq:
                    continue
                self._last_seq = seq
                text = read_clipboard_text()
                if not text:
                    continue
                if len(text.encode("utf-8", errors="replace")) > self.max_bytes:
                    continue
                digest = _text_digest(text)
                if digest == self._last_digest:
                    continue
                self._last_digest = digest

            try:
                self._on_local_change(text)
            except Exception as exc:
                logger.debug("Clipboard callback error: %s", exc)
