"""Wire protocol serialization for CrossFlow.

- UDP Mouse Channel (port 45102): Exact 11-byte big-endian binary struct `>BBhhIB`.
- TCP Control Channel (port 45101): 4-byte length prefix (`>I`) + UTF-8 JSON envelope.
- UDP Discovery Channel (port 45100): Compact UTF-8 JSON datagrams with magic tag.
"""

from __future__ import annotations

import json
import socket
import struct
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Any, Optional

from .config import MAX_TCP_MESSAGE_BYTES
from .crypto_auth import UDP_MAC_SIZE, SessionCipher, compute_udp_mac, verify_udp_mac

# Exact 11-byte binary mouse packet layout:
#   packet_type (uint8,  1B)
#   button      (uint8,  1B)
#   dx          (int16,  2B)
#   dy          (int16,  2B)
#   seq         (uint32, 4B)
#   session_tag (uint8,  1B)
# Total = 11 bytes. Authenticated UDP packet = 11B + 8B HMAC-SHA256 = 19 bytes (#15).
MOUSE_PACKET_FORMAT = ">BBhhIB"
MOUSE_PACKET_SIZE = struct.calcsize(MOUSE_PACKET_FORMAT)
assert MOUSE_PACKET_SIZE == 11, f"Expected 11-byte mouse packet, got {MOUSE_PACKET_SIZE}"
AUTHENTICATED_MOUSE_PACKET_SIZE = MOUSE_PACKET_SIZE + UDP_MAC_SIZE
assert AUTHENTICATED_MOUSE_PACKET_SIZE == 19

TCP_HEADER_FORMAT = ">I"
TCP_HEADER_SIZE = struct.calcsize(TCP_HEADER_FORMAT)

DISCOVERY_MAGIC = "CROSSFLOW_DISCOVERY_V1"


class MouseEventType(IntEnum):
    MOVE = 1
    BUTTON_DOWN = 2
    BUTTON_UP = 3
    WHEEL = 4
    HWHEEL = 5


class MouseButton(IntEnum):
    NONE = 0
    LEFT = 1
    RIGHT = 2
    MIDDLE = 3
    X1 = 4
    X2 = 5


class MessageType(StrEnum):
    # UDP Discovery
    DISCOVER_PING = "discover_ping"
    DISCOVER_PONG = "discover_pong"

    # Pairing & Session Authentication
    PAIR_REQUEST = "pair_request"
    PAIR_RESPONSE = "pair_response"
    AUTH_CHALLENGE = "auth_challenge"
    AUTH_RESPONSE = "auth_response"
    AUTH_RESULT = "auth_result"

    # KVM Focus Switching
    ENTER_SCREEN = "enter_screen"
    LEAVE_SCREEN = "leave_screen"
    PANIC_RELEASE = "panic_release"

    # Keyboard & Reliable Button Control
    KEY_EVENT = "key_event"
    MOUSE_BUTTON = "mouse_button"
    RELEASE_ALL_KEYS = "release_all_keys"

    # Clipboard
    CLIPBOARD_TEXT = "clipboard_text"

    # Keepalive & Metadata
    HEARTBEAT = "heartbeat"
    HEARTBEAT_ACK = "heartbeat_ack"
    SCREEN_INFO = "screen_info"
    PEER_EDGE_INFO = "peer_edge_info"


class ProtocolError(ValueError):
    """Raised when a packet cannot be parsed or violates wire invariants."""


@dataclass(slots=True)
class MousePacket:
    event_type: MouseEventType
    button: MouseButton
    dx: int
    dy: int
    seq: int
    session_tag: int


def _clamp_int16(value: int) -> int:
    if value < -32768:
        return -32768
    if value > 32767:
        return 32767
    return int(value)


def pack_mouse_packet(
    event_type: MouseEventType | int,
    button: MouseButton | int,
    dx: int,
    dy: int,
    seq: int,
    session_tag: int,
) -> bytes:
    """Serialize a mouse event into an exact 11-byte binary packet."""
    return struct.pack(
        MOUSE_PACKET_FORMAT,
        int(event_type) & 0xFF,
        int(button) & 0xFF,
        _clamp_int16(dx),
        _clamp_int16(dy),
        int(seq) & 0xFFFFFFFF,
        int(session_tag) & 0xFF,
    )


def unpack_mouse_packet(data: bytes) -> MousePacket:
    """Deserialize an 11-byte binary mouse packet."""
    if len(data) != MOUSE_PACKET_SIZE:
        raise ProtocolError(
            f"Invalid mouse packet length: expected {MOUSE_PACKET_SIZE}, got {len(data)}"
        )
    raw_type, raw_button, dx, dy, seq, session_tag = struct.unpack(MOUSE_PACKET_FORMAT, data)
    try:
        ev_type = MouseEventType(raw_type)
    except ValueError as exc:
        raise ProtocolError(f"Unknown mouse event type: {raw_type}") from exc
    try:
        btn = MouseButton(raw_button)
    except ValueError as exc:
        raise ProtocolError(f"Unknown mouse button: {raw_button}") from exc
    return MousePacket(
        event_type=ev_type,
        button=btn,
        dx=dx,
        dy=dy,
        seq=seq,
        session_tag=session_tag,
    )


def pack_authenticated_mouse_packet(
    event_type: MouseEventType | int,
    button: MouseButton | int,
    dx: int,
    dy: int,
    seq: int,
    session_tag: int,
    udp_mac_key: bytes,
) -> bytes:
    """Serialize a 19-byte authenticated mouse packet (11B payload + 8B HMAC-SHA256, #15)."""
    raw = pack_mouse_packet(event_type, button, dx, dy, seq, session_tag)
    return raw + compute_udp_mac(udp_mac_key, raw)


def unpack_authenticated_mouse_packet(data: bytes, udp_mac_key: bytes) -> MousePacket:
    """Verify 8-byte MAC in constant time and deserialize a 19-byte mouse packet (#15)."""
    if len(data) != AUTHENTICATED_MOUSE_PACKET_SIZE:
        raise ProtocolError(
            f"Invalid authenticated mouse packet length: expected {AUTHENTICATED_MOUSE_PACKET_SIZE}, got {len(data)}"
        )
    raw, mac = data[:MOUSE_PACKET_SIZE], data[MOUSE_PACKET_SIZE:]
    if not verify_udp_mac(udp_mac_key, raw, mac):
        raise ProtocolError("UDP mouse packet MAC verification failed")
    return unpack_mouse_packet(raw)


def is_seq_newer(seq: int, last_seq: int) -> bool:
    """Compare uint32 sequence numbers with wraparound awareness."""
    if last_seq < 0:
        return True
    diff = (seq - last_seq) & 0xFFFFFFFF
    return 0 < diff < 0x80000000


ENCRYPTED_FRAME_OVERHEAD = 1 + 8 + 16  # 1B version + 8B seq + 16B AES-GCM tag


def encode_tcp_message(
    msg_type: MessageType | str,
    payload: Optional[dict[str, Any]] = None,
    cipher: Optional[SessionCipher] = None,
) -> bytes:
    """Encode a JSON message with a 4-byte big-endian length header (optionally AES-256-GCM encrypted)."""
    envelope = {
        "type": str(msg_type),
        "payload": payload if payload is not None else {},
    }
    body = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    # Validate max size BEFORE encrypting so rejected frames never advance cipher._send_seq (Issue #1-N)
    projected_size = len(body) + (ENCRYPTED_FRAME_OVERHEAD if cipher is not None else 0)
    if projected_size > MAX_TCP_MESSAGE_BYTES:
        raise ProtocolError(f"TCP message exceeds max size ({projected_size} > {MAX_TCP_MESSAGE_BYTES})")
    if cipher is not None:
        body = cipher.encrypt_frame(body)
    return struct.pack(TCP_HEADER_FORMAT, len(body)) + body


def decode_tcp_payload(raw_json: bytes) -> dict[str, Any]:
    """Decode raw UTF-8 JSON bytes into a validated message envelope."""
    try:
        obj = json.loads(raw_json.decode("utf-8"))
    except Exception as exc:
        raise ProtocolError(f"Malformed TCP JSON payload: {exc}") from exc
    if not isinstance(obj, dict) or "type" not in obj:
        raise ProtocolError("TCP JSON envelope missing required 'type' field")
    payload = obj.get("payload")
    if payload is None:
        obj["payload"] = {}
    elif not isinstance(payload, dict):
        raise ProtocolError("TCP JSON envelope 'payload' must be a dict")
    return obj


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    """Read exactly n bytes from a TCP socket, returning None on clean EOF."""
    chunks = bytearray()
    while len(chunks) < n:
        chunk = sock.recv(n - len(chunks))
        if not chunk:
            if not chunks:
                return None
            raise ConnectionError("Unexpected EOF while reading framed TCP message")
        chunks.extend(chunk)
    return bytes(chunks)


def recv_tcp_message(sock: socket.socket) -> Optional[dict[str, Any]]:
    """Read and decode a single length-prefixed JSON message from a TCP socket."""
    header = _recv_exact(sock, TCP_HEADER_SIZE)
    if header is None:
        return None
    (length,) = struct.unpack(TCP_HEADER_FORMAT, header)
    if length == 0 or length > MAX_TCP_MESSAGE_BYTES:
        raise ProtocolError(f"Invalid TCP frame length: {length}")
    body = _recv_exact(sock, length)
    if body is None:
        raise ConnectionError("Unexpected EOF while reading TCP frame body")
    return decode_tcp_payload(body)


class TcpMessageReader:
    """Stateful per-connection framed TCP reader resilient to socket timeouts and partial reads."""

    def __init__(
        self,
        sock: socket.socket,
        chunk_size: int = 4096,
        cipher: Optional[SessionCipher] = None,
    ) -> None:
        self._sock = sock
        self._chunk_size = max(512, int(chunk_size))
        self._buf = bytearray()
        self._cipher = cipher

    def set_cipher(self, cipher: SessionCipher) -> None:
        """Enable AES-256-GCM decryption for all subsequent frames on this connection (#13)."""
        self._cipher = cipher

    def _try_pop_message(self) -> Optional[dict[str, Any]]:
        if len(self._buf) < TCP_HEADER_SIZE:
            return None
        (length,) = struct.unpack_from(TCP_HEADER_FORMAT, self._buf, 0)
        if length == 0 or length > MAX_TCP_MESSAGE_BYTES:
            raise ProtocolError(f"Invalid TCP frame length: {length}")
        total = TCP_HEADER_SIZE + length
        if len(self._buf) < total:
            return None
        body = bytes(self._buf[TCP_HEADER_SIZE:total])
        del self._buf[:total]
        if self._cipher is not None:
            try:
                body = self._cipher.decrypt_frame(body)
            except Exception as exc:
                raise ProtocolError(f"Encrypted TCP frame decryption failed: {exc}") from exc
        return decode_tcp_payload(body)

    def recv_message(self) -> Optional[dict[str, Any]]:
        """Read next complete framed message.

        Preserves any buffered partial bytes across socket.timeout so delayed frames
        never corrupt stream framing. Returns None on clean EOF with empty buffer.
        """
        while True:
            msg = self._try_pop_message()
            if msg is not None:
                return msg
            chunk = self._sock.recv(self._chunk_size)
            if not chunk:
                if not self._buf:
                    return None
                raise ConnectionError("Unexpected EOF while reading framed TCP message")
            self._buf.extend(chunk)


def send_tcp_message(
    sock: socket.socket,
    msg_type: MessageType | str,
    payload: Optional[dict[str, Any]] = None,
    cipher: Optional[SessionCipher] = None,
) -> None:
    """Encode and transmit a single framed JSON message over TCP."""
    frame = encode_tcp_message(msg_type, payload, cipher=cipher)
    sock.sendall(frame)


def disable_udp_connreset(sock: socket.socket) -> None:
    """Disable Windows SIO_UDP_CONNRESET (10054) on UDP sockets so ICMP unreachable never breaks recvfrom."""
    try:
        # SIO_UDP_CONNRESET = 0x9800000C
        if hasattr(sock, "ioctl"):
            sock.ioctl(0x9800000C, False)
    except Exception:
        pass


def set_exclusive_addr(sock: socket.socket) -> None:
    """Prevent duplicate port binding on Windows using SO_EXCLUSIVEADDRUSE (SO_REUSEADDR on POSIX)."""
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            return
        except OSError:
            pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except OSError:
        pass


def encode_discovery_packet(
    msg_type: MessageType | str,
    payload: Optional[dict[str, Any]] = None,
) -> bytes:
    """Encode a UDP LAN discovery datagram."""
    envelope = {
        "magic": DISCOVERY_MAGIC,
        "type": str(msg_type),
        "payload": payload if payload is not None else {},
    }
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def decode_discovery_packet(data: bytes) -> Optional[dict[str, Any]]:
    """Decode a UDP LAN discovery datagram; returns None if magic doesn't match."""
    try:
        obj = json.loads(data.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(obj, dict) or obj.get("magic") != DISCOVERY_MAGIC:
        return None
    if "type" not in obj:
        return None
    if not isinstance(obj.get("payload"), dict):
        obj["payload"] = {}
    return obj
