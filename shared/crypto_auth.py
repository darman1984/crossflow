"""6-digit PIN pairing and HMAC-SHA256 session authentication for CrossFlow."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Optional


def generate_pin(length: int = 6) -> str:
    """Generate a cryptographically secure numeric PIN (default 6 digits)."""
    upper = 10**length
    return f"{secrets.randbelow(upper):0{length}d}"


def generate_psk(num_bytes: int = 32) -> str:
    """Generate a 256-bit pre-shared key encoded as hex."""
    return secrets.token_hex(num_bytes)


def generate_nonce(num_bytes: int = 16) -> str:
    """Generate a random challenge nonce encoded as hex."""
    return secrets.token_hex(num_bytes)


def compute_hmac(psk: str, nonce: str, device_id: str) -> str:
    """Compute HMAC-SHA256(psk, f'{nonce}:{device_id}')."""
    key = psk.encode("utf-8")
    msg = f"{nonce}:{device_id}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def verify_hmac(psk: str, nonce: str, device_id: str, signature: str) -> bool:
    """Constant-time verification of a client's challenge response."""
    if not psk or not nonce or not device_id or not signature:
        return False
    expected = compute_hmac(psk, nonce, device_id)
    return hmac.compare_digest(expected, signature.strip().lower())


def derive_session_tag(psk: str, nonce: str) -> int:
    """Derive a non-zero 1-byte tag (1..255) for fast UDP mouse packet filtering."""
    digest = hmac.new(psk.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).digest()
    tag = digest[0]
    return tag if tag != 0 else 1


@dataclass
class PairingState:
    pin: str
    expires_at: float
    attempts_left: int


class PairingManager:
    """Thread-safe manager for server-side temporary 6-digit PIN pairing sessions."""

    def __init__(self, ttl_seconds: float = 120.0, max_attempts: int = 5) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_attempts = max_attempts
        self._lock = threading.Lock()
        self._state: Optional[PairingState] = None

    def start_pairing(self, ttl_seconds: Optional[float] = None) -> PairingState:
        """Start a fresh 6-digit PIN pairing window."""
        ttl = ttl_seconds if ttl_seconds is not None else self._ttl_seconds
        with self._lock:
            self._state = PairingState(
                pin=generate_pin(6),
                expires_at=time.monotonic() + ttl,
                attempts_left=self._max_attempts,
            )
            return PairingState(
                pin=self._state.pin,
                expires_at=self._state.expires_at,
                attempts_left=self._state.attempts_left,
            )

    def cancel_pairing(self) -> None:
        with self._lock:
            self._state = None

    def get_active_state(self) -> Optional[PairingState]:
        with self._lock:
            if self._state is None:
                return None
            if time.monotonic() > self._state.expires_at or self._state.attempts_left <= 0:
                self._state = None
                return None
            return PairingState(
                pin=self._state.pin,
                expires_at=self._state.expires_at,
                attempts_left=self._state.attempts_left,
            )

    def remaining_seconds(self) -> float:
        state = self.get_active_state()
        if state is None:
            return 0.0
        return max(0.0, state.expires_at - time.monotonic())

    def verify_pin(self, candidate_pin: str) -> tuple[bool, str]:
        """Verify a submitted PIN. Consumes the session on success or exhaustion."""
        with self._lock:
            if self._state is None:
                return False, "서버에서 페어링 모드가 활성화되어 있지 않습니다."
            now = time.monotonic()
            if now > self._state.expires_at:
                self._state = None
                return False, "페어링 PIN 유효 시간이 만료되었습니다."
            if self._state.attempts_left <= 0:
                self._state = None
                return False, "PIN 입력 횟수를 초과했습니다."

            cleaned = (candidate_pin or "").strip()
            if hmac.compare_digest(self._state.pin, cleaned):
                self._state = None
                return True, "페어링 성공"

            self._state.attempts_left -= 1
            remaining = self._state.attempts_left
            if remaining <= 0:
                self._state = None
                return False, "PIN이 일치하지 않아 페어링 세션이 종료되었습니다."
            return False, f"PIN이 일치하지 않습니다. (남은 시도: {remaining}회)"
