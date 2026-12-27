"""CrossFlow Security v2: X25519 key exchange, PIN-bound encrypted pairing,
mutual HMAC-SHA256 authentication, AES-256-GCM TCP encryption, and 64-bit UDP MAC.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

UDP_MAC_SIZE = 8  # 64-bit truncated HMAC-SHA256 per UDP mouse packet
ENCRYPTED_FRAME_VERSION = 0x01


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


# ------------------------------------------------------------------
# Ephemeral X25519 Diffie-Hellman helpers
# ------------------------------------------------------------------
def generate_ephemeral_keypair() -> tuple[X25519PrivateKey, str]:
    """Generate an ephemeral X25519 private key and its 32-byte hex public key."""
    priv = X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub_bytes.hex()


def compute_x25519_shared_secret(priv: X25519PrivateKey, peer_pub_hex: str) -> bytes:
    """Compute 32-byte X25519 shared secret from local private key and peer hex public key."""
    pub_bytes = bytes.fromhex(peer_pub_hex.strip())
    if len(pub_bytes) != 32:
        raise ValueError("Invalid X25519 public key length")
    peer_pub = X25519PublicKey.from_public_bytes(pub_bytes)
    return priv.exchange(peer_pub)


# ------------------------------------------------------------------
# CPace Balanced PAKE over Curve25519 (Elligator 2 + X25519, Issue #1-E)
# Prevents offline PIN brute-force by BOTH active rogue servers and rogue clients.
# ------------------------------------------------------------------
_CURVE25519_P = (1 << 255) - 19
_CURVE25519_A = 486662
_ZERO_32 = b"\x00" * 32


def _len_prefix(part: bytes) -> bytes:
    return struct.pack(">I", len(part)) + part


def cpace_map_to_curve25519(pin: str, server_nonce: str, server_id: str) -> bytes:
    """Deterministically hash (PIN, server_nonce, server_id) to a Curve25519 u-coordinate via Elligator 2."""
    seed = (
        b"CrossFlow-CPace-Curve25519-v1"
        + _len_prefix(pin.strip().encode("utf-8"))
        + _len_prefix(server_nonce.strip().encode("utf-8"))
        + _len_prefix(server_id.strip().encode("utf-8"))
    )
    digest = hashlib.sha512(seed).digest()
    r = int.from_bytes(digest[:32], "little") % _CURVE25519_P
    denom = (1 + 2 * r * r) % _CURVE25519_P
    d = 0 if denom == 0 else (-_CURVE25519_A * pow(denom, _CURVE25519_P - 2, _CURVE25519_P)) % _CURVE25519_P
    e = (pow(d, 3, _CURVE25519_P) + _CURVE25519_A * d * d + d) % _CURVE25519_P
    # Legendre symbol chi(e) == 1 (or 0) => d is on curve; otherwise -d - A is guaranteed on curve
    chi = pow(e, (_CURVE25519_P - 1) // 2, _CURVE25519_P)
    u = d if chi in (0, 1) else (-d - _CURVE25519_A) % _CURVE25519_P
    return u.to_bytes(32, "little")


def cpace_scalar_mult(priv: X25519PrivateKey, point_32b: bytes) -> bytes:
    """Multiply a Curve25519 point by a clamped scalar (cofactor-cleared) and reject low-order zero outputs."""
    if len(point_32b) != 32:
        raise ValueError("Invalid Curve25519 point length")
    out = priv.exchange(X25519PublicKey.from_public_bytes(point_32b))
    if hmac.compare_digest(out, _ZERO_32):
        raise ValueError("Contributory check failed: low-order Curve25519 point")
    return out


def cpace_generate_message(pin: str, server_nonce: str, server_id: str) -> tuple[X25519PrivateKey, str]:
    """Generate an ephemeral CPace private scalar and public point Y=[y]G or X=[x]G (hex)."""
    generator = cpace_map_to_curve25519(pin, server_nonce, server_id)
    priv = X25519PrivateKey.generate()
    pub_point = cpace_scalar_mult(priv, generator)
    return priv, pub_point.hex()


def cpace_derive_pairing_key(
    priv: X25519PrivateKey,
    peer_point_hex: str,
    server_nonce: str,
    client_nonce: str,
    server_point_hex: str,
    client_point_hex: str,
    server_id: str,
    device_id: str,
) -> bytes:
    """Compute the shared CPace pairing key K = [scalar] * peer_point -> ISK -> HKDF-SHA256."""
    peer_bytes = bytes.fromhex(peer_point_hex.strip())
    shared_point = cpace_scalar_mult(priv, peer_bytes)
    transcript = (
        b"CrossFlow-CPace-ISK-v1"
        + _len_prefix(shared_point)
        + _len_prefix(server_nonce.encode("utf-8"))
        + _len_prefix(client_nonce.encode("utf-8"))
        + _len_prefix(server_point_hex.lower().encode("utf-8"))
        + _len_prefix(client_point_hex.lower().encode("utf-8"))
        + _len_prefix(server_id.encode("utf-8"))
        + _len_prefix(device_id.encode("utf-8"))
    )
    isk = hashlib.sha512(transcript).digest()
    salt = f"{server_nonce}:{client_nonce}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"crossflow-cpace-pairing-key-v1",
    ).derive(isk)


# ------------------------------------------------------------------
# PIN-bound Pairing Key Derivation & Encrypted PSK Delivery (#13)
# ------------------------------------------------------------------
def derive_pairing_key(
    shared_secret: bytes,
    pin: str,
    server_nonce: str,
    client_nonce: str,
) -> bytes:
    """Derive a 32-byte pairing key from X25519 shared secret + 6-digit PIN + nonces.

    Neither the PIN nor the PSK is ever transmitted in plaintext on the wire.
    """
    salt = f"{server_nonce}:{client_nonce}".encode("utf-8")
    # Harden PIN with PBKDF2 before mixing with DH shared secret
    pin_stretched = hashlib.pbkdf2_hmac("sha256", pin.strip().encode("utf-8"), salt, 100_000, dklen=32)
    ikm = shared_secret + pin_stretched
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"crossflow-v2-pairing-key",
    ).derive(ikm)


def compute_pair_client_proof(
    pair_key: bytes,
    server_nonce: str,
    client_nonce: str,
    server_pub_hex: str,
    client_pub_hex: str,
    device_id: str,
) -> str:
    msg = f"pair-client:{server_nonce}:{client_nonce}:{server_pub_hex}:{client_pub_hex}:{device_id}".encode("utf-8")
    return hmac.new(pair_key, msg, hashlib.sha256).hexdigest()


def compute_pair_server_proof(
    pair_key: bytes,
    server_nonce: str,
    client_nonce: str,
    server_pub_hex: str,
    client_pub_hex: str,
    server_id: str,
    device_id: str,
) -> str:
    msg = (
        f"pair-server:{server_nonce}:{client_nonce}:{server_pub_hex}:{client_pub_hex}:{server_id}:{device_id}"
    ).encode("utf-8")
    return hmac.new(pair_key, msg, hashlib.sha256).hexdigest()


def encrypt_psk_for_pairing(pair_key: bytes, psk: str, aad: bytes) -> str:
    """Encrypt newly issued PSK using AES-256-GCM under the PIN-bound pairing key."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(pair_key).encrypt(nonce, psk.encode("utf-8"), aad)
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt_psk_from_pairing(pair_key: bytes, encrypted_b64: str, aad: bytes) -> str:
    """Decrypt server-issued PSK using AES-256-GCM under the PIN-bound pairing key."""
    raw = base64.b64decode(encrypted_b64.encode("ascii"))
    if len(raw) < 12 + 16:
        raise ValueError("Invalid encrypted PSK envelope")
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(pair_key).decrypt(nonce, ct, aad).decode("utf-8")


# ------------------------------------------------------------------
# Mutual Authentication HMACs (#14)
# ------------------------------------------------------------------
def compute_hmac(psk: str, nonce: str, device_id: str) -> str:
    """Legacy/utility HMAC-SHA256(psk, f'{nonce}:{device_id}')."""
    return hmac.new(psk.encode("utf-8"), f"{nonce}:{device_id}".encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac(psk: str, nonce: str, device_id: str, signature: str) -> bool:
    if not psk or not nonce or not device_id or not signature:
        return False
    expected = compute_hmac(psk, nonce, device_id)
    return hmac.compare_digest(expected, signature.strip().lower())


def compute_mutual_client_hmac(
    psk: str,
    server_nonce: str,
    client_nonce: str,
    server_pub_hex: str,
    client_pub_hex: str,
    device_id: str,
) -> str:
    msg = (
        f"auth-client-v2:{server_nonce}:{client_nonce}:{server_pub_hex}:{client_pub_hex}:{device_id}"
    ).encode("utf-8")
    return hmac.new(psk.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def compute_mutual_server_hmac(
    psk: str,
    server_nonce: str,
    client_nonce: str,
    server_pub_hex: str,
    client_pub_hex: str,
    server_id: str,
    device_id: str,
) -> str:
    msg = (
        f"auth-server-v2:{server_nonce}:{client_nonce}:{server_pub_hex}:{client_pub_hex}:{server_id}:{device_id}"
    ).encode("utf-8")
    return hmac.new(psk.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_hex_digest(expected: str, candidate: str) -> bool:
    if not expected or not candidate:
        return False
    return hmac.compare_digest(expected.strip().lower(), candidate.strip().lower())


def derive_session_tag(psk: str, nonce: str) -> int:
    """Derive a non-zero 1-byte session tag (1..255)."""
    digest = hmac.new(psk.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).digest()
    tag = digest[0]
    return tag if tag != 0 else 1


# ------------------------------------------------------------------
# Per-Session Directional Keys & AES-256-GCM Cipher (#13, #15)
# ------------------------------------------------------------------
@dataclass(frozen=True)
class SessionKeys:
    s2c_tcp_key: bytes  # 32B AES-256-GCM key (server -> client)
    c2s_tcp_key: bytes  # 32B AES-256-GCM key (client -> server)
    udp_mac_key: bytes  # 32B HMAC-SHA256 key (server -> client UDP mouse packets)
    c2s_udp_mac_key: bytes  # 32B HMAC-SHA256 key (client -> server UDP mouse packets)


def derive_session_keys(
    shared_secret: bytes,
    psk: str,
    server_nonce: str,
    client_nonce: str,
    device_id: str,
) -> SessionKeys:
    """Derive forward-secret directional AES-256-GCM keys and bidirectional UDP MAC keys via HKDF-SHA256."""
    salt = f"{server_nonce}:{client_nonce}:{device_id}".encode("utf-8")
    ikm = shared_secret + psk.encode("utf-8")
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=128,
        salt=salt,
        info=b"crossflow-v2-session-keys",
    ).derive(ikm)
    return SessionKeys(
        s2c_tcp_key=material[0:32],
        c2s_tcp_key=material[32:64],
        udp_mac_key=material[64:96],
        c2s_udp_mac_key=material[96:128],
    )


class SessionCipher:
    """Thread-safe AES-256-GCM directional stream cipher with monotonic replay protection (#13)."""

    def __init__(self, send_key: bytes, recv_key: bytes, is_server: bool) -> None:
        self._send_aead = AESGCM(send_key)
        self._recv_aead = AESGCM(recv_key)
        self._send_dir = 1 if is_server else 2
        self._recv_dir = 2 if is_server else 1
        self._send_seq = 0
        self._recv_seq = 0
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()

    def encrypt_frame(self, plaintext: bytes) -> bytes:
        with self._send_lock:
            seq = self._send_seq
            self._send_seq += 1
            nonce = struct.pack(">IQ", self._send_dir, seq)
            aad = struct.pack(">BIQ", ENCRYPTED_FRAME_VERSION, self._send_dir, seq)
            ct = self._send_aead.encrypt(nonce, plaintext, aad)
            return struct.pack(">BQ", ENCRYPTED_FRAME_VERSION, seq) + ct

    def decrypt_frame(self, wire_bytes: bytes) -> bytes:
        if len(wire_bytes) < 1 + 8 + 16:
            raise ValueError("Encrypted TCP frame too short")
        ver, seq = struct.unpack_from(">BQ", wire_bytes, 0)
        if ver != ENCRYPTED_FRAME_VERSION:
            raise ValueError(f"Unsupported encrypted frame version: {ver}")
        ct = wire_bytes[9:]
        with self._recv_lock:
            if seq != self._recv_seq:
                raise ValueError(f"Unexpected encrypted TCP sequence: got {seq}, expected {self._recv_seq}")
            nonce = struct.pack(">IQ", self._recv_dir, seq)
            aad = struct.pack(">BIQ", ENCRYPTED_FRAME_VERSION, self._recv_dir, seq)
            plaintext = self._recv_aead.decrypt(nonce, ct, aad)
            self._recv_seq += 1
            return plaintext


def compute_udp_mac(udp_mac_key: bytes, packet_11b: bytes) -> bytes:
    """Compute 8-byte truncated HMAC-SHA256 MAC over an 11-byte mouse packet (#15)."""
    return hmac.new(udp_mac_key, packet_11b, hashlib.sha256).digest()[:UDP_MAC_SIZE]


def verify_udp_mac(udp_mac_key: bytes, packet_11b: bytes, mac_8b: bytes) -> bool:
    """Constant-time verification of a UDP mouse packet's 8-byte MAC (#15)."""
    if not udp_mac_key or len(mac_8b) != UDP_MAC_SIZE:
        return False
    expected = compute_udp_mac(udp_mac_key, packet_11b)
    return hmac.compare_digest(expected, mac_8b)


# ------------------------------------------------------------------
# Server-side 6-digit PIN Pairing Session Manager
# ------------------------------------------------------------------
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

    def verify_with_pin(self, verifier: Callable[[str], bool]) -> tuple[bool, str, Optional[str]]:
        """Verify a cryptographic PIN proof without exposing plaintext PIN on the wire (#13).

        `verifier(active_pin)` returns True iff the client's proof matches `active_pin`.
        Returns (accepted, reason, matched_pin_or_None).
        """
        with self._lock:
            if self._state is None:
                return False, "서버에서 페어링 모드가 활성화되어 있지 않습니다.", None
            if time.monotonic() > self._state.expires_at:
                self._state = None
                return False, "페어링 PIN 유효 시간이 만료되었습니다.", None
            if self._state.attempts_left <= 0:
                self._state = None
                return False, "PIN 입력 횟수를 초과했습니다.", None

            active_pin = self._state.pin
            try:
                matched = bool(verifier(active_pin))
            except Exception:
                matched = False

            if matched:
                self._state = None
                return True, "페어링 성공", active_pin

            self._state.attempts_left -= 1
            remaining = self._state.attempts_left
            if remaining <= 0:
                self._state = None
                return False, "PIN이 일치하지 않아 페어링 세션이 종료되었습니다.", None
            return False, f"PIN이 일치하지 않습니다. (남은 시도: {remaining}회)", None

    def verify_pin(self, candidate_pin: str) -> tuple[bool, str]:
        """Direct PIN verification helper (kept for compatibility & unit tests)."""
        cleaned = (candidate_pin or "").strip()
        ok, msg, _ = self.verify_with_pin(lambda active_pin: hmac.compare_digest(active_pin, cleaned))
        return ok, msg
