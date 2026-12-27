"""Bidirectional Windows text clipboard monitor & injector using Win32 ctypes."""

from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import sys
import threading
import time
from ctypes import wintypes
from typing import Callable, Optional

from shared.config import MAX_CLIPBOARD_BYTES, MAX_TCP_MESSAGE_BYTES

logger = logging.getLogger(__name__)

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
_CLIPBOARD_JSON_HEADROOM = 4096


def sanitize_clipboard_text(text: str, max_bytes: int = MAX_CLIPBOARD_BYTES) -> Optional[str]:
    """Sanitize lone UTF-16 surrogates and enforce both raw UTF-8 and JSON-escaped frame limits (Issue #1-H)."""
    if not isinstance(text, str) or not text:
        return None
    # Replace any unpaired surrogates from Windows clipboard so UTF-8 JSON encoding never fails
    cleaned = text.encode("utf-8", errors="replace").decode("utf-8")
    raw_len = len(cleaned.encode("utf-8"))
    if raw_len > max_bytes:
        return None
    # Also guard against JSON escape expansion (e.g., 1 MiB of '\n' expands to 2 MiB of '\\n')
    json_len = len(json.dumps(cleaned, ensure_ascii=False).encode("utf-8"))
    max_wire = min(MAX_TCP_MESSAGE_BYTES - _CLIPBOARD_JSON_HEADROOM, max_bytes * 2)
    if json_len > max_wire:
        return None
    return cleaned


def try_read_clipboard_text() -> tuple[bool, Optional[str]]:
    """Read UTF-16 text from Windows clipboard.

    Returns:
      (True, text)  - read succeeded and text was present
      (True, None)  - clipboard accessible, but does not contain Unicode text
      (False, None) - clipboard temporarily locked/busy (caller should retry)
    """
    if sys.platform != "win32":
        return True, None
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    user32.GetClipboardData.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]

    if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return True, None
    if not user32.OpenClipboard(None):
        return False, None
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return False, None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return False, None
        try:
            text = ctypes.wstring_at(ptr)
            return True, text
        finally:
            kernel32.GlobalUnlock(handle)
    except Exception:
        return False, None
    finally:
        user32.CloseClipboard()


def read_clipboard_text() -> Optional[str]:
    """Convenience wrapper returning clipboard text or None."""
    _ok, text = try_read_clipboard_text()
    return text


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
    """Watches local clipboard sequence changes and applies remote clipboard updates without echo.

    Resilient against transient clipboard locks (#10):
    - `_last_seq` is updated only AFTER a read succeeds (retries on next tick if busy).
    - `_last_digest` is updated only AFTER a remote write succeeds.
    """

    def __init__(
        self,
        on_local_change: Callable[[str], None],
        enabled: bool = True,
        max_bytes: int = MAX_CLIPBOARD_BYTES,
        poll_interval_sec: float = 0.15,
        read_fn: Optional[Callable[[], tuple[bool, Optional[str]]]] = None,
        write_fn: Optional[Callable[[str], bool]] = None,
        seq_fn: Optional[Callable[[], int]] = None,
    ) -> None:
        self._on_local_change = on_local_change
        self.enabled = enabled
        self.max_bytes = max_bytes
        self._poll_interval = poll_interval_sec
        self._read_fn = read_fn or try_read_clipboard_text
        self._write_fn = write_fn or write_clipboard_text
        self._seq_fn = seq_fn or self._default_seq_fn

        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_seq: int = -1
        self._last_digest: str = ""

    @staticmethod
    def _default_seq_fn() -> int:
        if sys.platform != "win32":
            return 0
        return int(ctypes.windll.user32.GetClipboardSequenceNumber())

    def start(self) -> None:
        if self._running or sys.platform != "win32":
            return
        self._running = True
        try:
            self._last_seq = self._seq_fn()
            ok, current = self._read_fn()
            if ok and current is not None:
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
        sanitized = sanitize_clipboard_text(text, self.max_bytes)
        if sanitized is None:
            return False
        digest = _text_digest(sanitized)
        with self._lock:
            if digest == self._last_digest:
                return True
            ok = self._write_fn(sanitized)
            if not ok:
                # Do NOT advance _last_digest on failure so retries succeed (#10)
                return False
            self._last_digest = digest
            try:
                self._last_seq = self._seq_fn()
            except Exception:
                pass
            return True

    def poll_once(self) -> bool:
        """Execute a single clipboard poll step. Returns True if local change was broadcast."""
        if not self.enabled:
            return False
        try:
            seq = self._seq_fn()
        except Exception:
            return False

        text_to_emit: Optional[str] = None
        with self._lock:
            if seq == self._last_seq:
                return False
            ok, text = self._read_fn()
            if not ok:
                # Clipboard temporarily locked by another app; do NOT advance _last_seq (#10)
                return False
            self._last_seq = seq
            if not text:
                return False
            sanitized = sanitize_clipboard_text(text, self.max_bytes)
            if sanitized is None:
                return False
            digest = _text_digest(sanitized)
            if digest == self._last_digest:
                return False
            self._last_digest = digest
            text_to_emit = sanitized

        if text_to_emit is not None:
            try:
                self._on_local_change(text_to_emit)
                return True
            except Exception as exc:
                logger.debug("Clipboard callback error: %s", exc)
        return False

    def _poll_loop(self) -> None:
        while self._running:
            time.sleep(self._poll_interval)
            self.poll_once()
