"""CrossFlow server networking: UDP discovery (45100), encrypted TCP control (45101), authenticated UDP mouse (45102)."""

from __future__ import annotations

import errno
import logging
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Protocol

from shared.config import (
    APP_VERSION,
    CONTROL_PORT,
    DISCOVERY_PORT,
    HEARTBEAT_TIMEOUT_SEC,
    MOUSE_UDP_PORT,
    AppSettings,
)
from shared.crypto_auth import (
    PairingManager,
    SessionCipher,
    compute_mutual_client_hmac,
    compute_mutual_server_hmac,
    compute_pair_client_proof,
    compute_pair_server_proof,
    compute_x25519_shared_secret,
    cpace_derive_pairing_key,
    cpace_generate_message,
    derive_session_keys,
    derive_session_tag,
    encrypt_psk_for_pairing,
    generate_ephemeral_keypair,
    generate_nonce,
    generate_psk,
    verify_hex_digest,
)
from shared.device_store import DeviceRecord, DeviceStore, TopologyStore
from shared.protocol import (
    AUTHENTICATED_MOUSE_PACKET_SIZE,
    MessageType,
    MouseButton,
    MouseEventType,
    MousePacket,
    ProtocolError,
    TcpMessageReader,
    decode_discovery_packet,
    disable_udp_connreset,
    encode_discovery_packet,
    encode_tcp_message,
    is_seq_newer,
    pack_authenticated_mouse_packet,
    pack_mouse_packet,
    send_tcp_message,
    set_exclusive_addr,
    unpack_authenticated_mouse_packet,
)
from server_windows.clipboard_sync import sanitize_clipboard_text

logger = logging.getLogger(__name__)

_CLOSED_SOCKET_ERRNOS = {errno.EBADF, 10038}  # EBADF / WSAENOTSOCK


class VirtualTargetBridge(Protocol):
    """Interface for non-TCP targets such as Android ADB+UHID devices."""

    device_id: str

    @property
    def is_connected(self) -> bool: ...

    def on_enter_screen(self, entry_edge: str, norm_pos: float) -> None: ...
    def on_leave_screen(self) -> None: ...
    def send_mouse(self, event_type: MouseEventType, button: MouseButton, dx: int, dy: int) -> None: ...
    def send_key(self, vk_code: int, scan_code: int, is_down: bool, is_extended: bool) -> None: ...
    def release_all_keys(self) -> None: ...
    def send_clipboard(self, text: str) -> None: ...


@dataclass
class ClientSession:
    device_id: str
    device_name: str
    device_type: str
    sock: socket.socket
    ip: str
    udp_port: int
    session_tag: int
    cipher: Optional[SessionCipher] = None
    udp_mac_key: bytes = b""
    c2s_udp_mac_key: bytes = b""
    last_c2s_mouse_seq: int = -1
    last_heartbeat: float = field(default_factory=time.monotonic)
    send_lock: threading.Lock = field(default_factory=threading.Lock)
    mouse_seq: int = 0
    closed: bool = False
    timeout_notified: bool = False

    def send_tcp(self, msg_type: MessageType | str, payload: Optional[dict[str, Any]] = None) -> bool:
        with self.send_lock:
            if self.closed:
                return False
            # Separate encoding/validation errors from socket I/O errors so oversized/bad
            # clipboard payloads never tear down a healthy TCP session (Issue #1-H).
            try:
                frame = encode_tcp_message(msg_type, payload, cipher=self.cipher)
            except (ProtocolError, ValueError, UnicodeError) as exc:
                logger.warning("Dropping unencodable TCP message (%s) for %s: %s", msg_type, self.device_id, exc)
                return False
            try:
                self.sock.sendall(frame)
                return True
            except OSError:
                self.closed = True
                try:
                    self.sock.close()
                except Exception:
                    pass
                return False


class CrossFlowNetServer:
    """Multi-channel network server with X25519 pairing, mutual auth, AES-256-GCM TCP, and HMAC UDP."""

    def __init__(
        self,
        settings: AppSettings,
        device_store: DeviceStore,
        topology_store: TopologyStore,
        pairing_manager: PairingManager,
        on_clients_changed: Optional[Callable[[], None]] = None,
        on_remote_leave: Optional[Callable[[str, str, float], None]] = None,
        on_remote_clipboard: Optional[Callable[[str, str], None]] = None,
        on_active_client_lost: Optional[Callable[[str, str], None]] = None,
        on_peer_enter_server: Optional[Callable[[str, str, float], None]] = None,
        on_peer_mouse_packet: Optional[Callable[[str, MousePacket], None]] = None,
        on_peer_mouse_button: Optional[Callable[[str, MouseButton, bool], None]] = None,
        on_peer_key_event: Optional[Callable[[str, int, int, bool, bool], None]] = None,
        on_peer_release_inputs: Optional[Callable[[str], None]] = None,
        on_peer_release_server: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self.settings = settings
        self.device_store = device_store
        self.topology_store = topology_store
        self.pairing_manager = pairing_manager

        self.on_clients_changed = on_clients_changed
        self.on_remote_leave = on_remote_leave
        self.on_remote_clipboard = on_remote_clipboard
        self.on_active_client_lost = on_active_client_lost
        self.on_peer_enter_server = on_peer_enter_server
        self.on_peer_mouse_packet = on_peer_mouse_packet
        self.on_peer_mouse_button = on_peer_mouse_button
        self.on_peer_key_event = on_peer_key_event
        self.on_peer_release_inputs = on_peer_release_inputs
        self.on_peer_release_server = on_peer_release_server

        self._running = False
        self._lock = threading.RLock()
        self._sessions: dict[str, ClientSession] = {}
        self._virtual_targets: dict[str, VirtualTargetBridge] = {}
        self._active_target_id: Optional[str] = None
        self._remote_controller_id: Optional[str] = None

        self._tcp_sock: Optional[socket.socket] = None
        self._udp_disc_sock: Optional[socket.socket] = None
        self._udp_mouse_sock: Optional[socket.socket] = None
        self._udp_mouse_port: int = settings.mouse_port or MOUSE_UDP_PORT
        self._threads: list[threading.Thread] = []
        self._clipboard_seq = 0

    @property
    def active_target_id(self) -> Optional[str]:
        with self._lock:
            return self._active_target_id

    @property
    def remote_controller_id(self) -> Optional[str]:
        with self._lock:
            return self._remote_controller_id

    def set_active_target(self, device_id: Optional[str]) -> None:
        with self._lock:
            self._active_target_id = device_id

    def set_remote_controller(self, device_id: Optional[str]) -> None:
        with self._lock:
            self._remote_controller_id = device_id

    def clear_active_target_if(self, device_id: str) -> bool:
        with self._lock:
            if self._active_target_id == device_id:
                self._active_target_id = None
                return True
            return False

    def clear_remote_controller_if(self, device_id: str) -> bool:
        with self._lock:
            if self._remote_controller_id == device_id:
                self._remote_controller_id = None
                return True
            return False

    def register_virtual_target(self, bridge: VirtualTargetBridge) -> None:
        with self._lock:
            self._virtual_targets[bridge.device_id] = bridge
        self._notify_clients_changed()

    def unregister_virtual_target(self, device_id: str) -> None:
        with self._lock:
            self._virtual_targets.pop(device_id, None)
        self._notify_clients_changed()

    def get_connected_device_ids(self) -> set[str]:
        # Snapshot virtual targets under _lock, then check is_connected OUTSIDE _lock
        # so a stalled ADB bridge can never block server _lock or the mouse hook (Issue #1-D).
        with self._lock:
            ids = {
                did
                for did, sess in self._sessions.items()
                if not sess.closed and not self.device_store.is_blocked(did)
            }
            vtargets = list(self._virtual_targets.items())

        for did, bridge in vtargets:
            if bridge.is_connected and not self.device_store.is_blocked(did):
                ids.add(did)
        return ids

    def is_device_connected(self, device_id: str) -> bool:
        return device_id in self.get_connected_device_ids()

    def start(self) -> None:
        if self._running:
            return
        self._running = True

        self._udp_mouse_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        set_exclusive_addr(self._udp_mouse_sock)
        disable_udp_connreset(self._udp_mouse_sock)
        try:
            self._udp_mouse_sock.bind(("0.0.0.0", self.settings.mouse_port or MOUSE_UDP_PORT))
        except OSError as exc:
            logger.warning(
                "Could not bind UDP mouse port %d (%s); using ephemeral port",
                self.settings.mouse_port,
                exc,
            )
            self._udp_mouse_sock.bind(("0.0.0.0", 0))
        self._udp_mouse_sock.settimeout(0.5)
        self._udp_mouse_port = int(self._udp_mouse_sock.getsockname()[1])

        t_disc = threading.Thread(target=self._discovery_loop, name="CrossFlow-Discovery", daemon=True)
        t_tcp = threading.Thread(target=self._tcp_accept_loop, name="CrossFlow-TCPAccept", daemon=True)
        t_udp_rx = threading.Thread(target=self._udp_mouse_recv_loop, name="CrossFlow-ServerUDPRx", daemon=True)
        t_wd = threading.Thread(target=self._watchdog_loop, name="CrossFlow-Watchdog", daemon=True)
        self._threads = [t_disc, t_tcp, t_udp_rx, t_wd]
        for t in self._threads:
            t.start()
        logger.info(
            "CrossFlowNetServer started (disc=%d, tcp=%d, udp_mouse=%d)",
            self.settings.discovery_port,
            self.settings.control_port,
            self._udp_mouse_port,
        )

    def stop(self) -> None:
        self._running = False
        for s in (self._tcp_sock, self._udp_disc_sock, self._udp_mouse_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        self._tcp_sock = None
        self._udp_disc_sock = None
        self._udp_mouse_sock = None

        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
            self._active_target_id = None
            self._remote_controller_id = None
        for sess in sessions:
            try:
                sess.send_tcp(MessageType.RELEASE_ALL_KEYS, {})
                sess.send_tcp(MessageType.PANIC_RELEASE, {"reason": "server_shutdown"})
                sess.sock.close()
            except Exception:
                pass
        for t in list(self._threads):
            if t.is_alive() and threading.current_thread() is not t:
                t.join(timeout=1.5)
        self._threads.clear()

    def restart(self) -> None:
        self.stop()
        self.start()

    def disconnect_device(self, device_id: str, reason: str = "disconnected_by_server") -> None:
        with self._lock:
            sess = self._sessions.get(device_id)
            is_active = self._active_target_id == device_id
            is_controller = self._remote_controller_id == device_id

        if is_active and self.on_active_client_lost:
            self.on_active_client_lost(device_id, reason)
        if is_controller and self.on_peer_release_server:
            self.on_peer_release_server(device_id, reason)

        with self._lock:
            if self._sessions.get(device_id) is sess:
                self._sessions.pop(device_id, None)
            if self._active_target_id == device_id:
                self._active_target_id = None
            if self._remote_controller_id == device_id:
                self._remote_controller_id = None

        if sess is not None:
            try:
                sess.send_tcp(MessageType.RELEASE_ALL_KEYS, {})
                sess.send_tcp(MessageType.PANIC_RELEASE, {"reason": reason})
                sess.sock.close()
            except Exception:
                pass
        self._notify_clients_changed()

    # ------------------------------------------------------------------
    # Active KVM control commands
    # ------------------------------------------------------------------
    def send_enter_screen(self, device_id: str, entry_edge: str, norm_pos: float) -> bool:
        with self._lock:
            sess = self._sessions.get(device_id)
            vbridge = self._virtual_targets.get(device_id)
        if sess is not None and not sess.closed:
            ok = sess.send_tcp(
                MessageType.ENTER_SCREEN,
                {"edge": entry_edge, "norm_pos": round(float(norm_pos), 4)},
            )
            if ok:
                self.set_active_target(device_id)
            return ok
        if vbridge is not None and vbridge.is_connected:
            vbridge.on_enter_screen(entry_edge, norm_pos)
            self.set_active_target(device_id)
            return True
        return False

    def send_leave_and_release(self, device_id: str, reason: str = "server_release") -> None:
        with self._lock:
            sess = self._sessions.get(device_id)
            vbridge = self._virtual_targets.get(device_id)
            if self._active_target_id == device_id:
                self._active_target_id = None
        if sess is not None:
            sess.send_tcp(MessageType.RELEASE_ALL_KEYS, {})
            sess.send_tcp(MessageType.PANIC_RELEASE, {"reason": reason})
        elif vbridge is not None and vbridge.is_connected:
            vbridge.release_all_keys()
            vbridge.on_leave_screen()

    def send_mouse_to_active(
        self,
        event_type: MouseEventType,
        button: MouseButton,
        dx: int,
        dy: int,
    ) -> None:
        with self._lock:
            target_id = self._active_target_id
            if not target_id:
                return
            sess = self._sessions.get(target_id)
            vbridge = self._virtual_targets.get(target_id)

        if sess is not None and not sess.closed:
            if event_type in (MouseEventType.BUTTON_DOWN, MouseEventType.BUTTON_UP):
                sess.send_tcp(
                    MessageType.MOUSE_BUTTON,
                    {
                        "button": int(button),
                        "is_down": event_type == MouseEventType.BUTTON_DOWN,
                    },
                )
                return
            if self._udp_mouse_sock is not None:
                sess.mouse_seq = (sess.mouse_seq + 1) & 0xFFFFFFFF
                if sess.udp_mac_key:
                    pkt = pack_authenticated_mouse_packet(
                        event_type, button, dx, dy, sess.mouse_seq, sess.session_tag, sess.udp_mac_key
                    )
                else:
                    pkt = pack_mouse_packet(event_type, button, dx, dy, sess.mouse_seq, sess.session_tag)
                try:
                    self._udp_mouse_sock.sendto(pkt, (sess.ip, sess.udp_port))
                except Exception as exc:
                    logger.debug("UDP mouse send error to %s: %s", sess.ip, exc)
        elif vbridge is not None and vbridge.is_connected:
            vbridge.send_mouse(event_type, button, dx, dy)

    def send_key_to_active(self, vk_code: int, scan_code: int, is_down: bool, is_extended: bool) -> None:
        with self._lock:
            target_id = self._active_target_id
            if not target_id:
                return
            sess = self._sessions.get(target_id)
            vbridge = self._virtual_targets.get(target_id)

        if sess is not None and not sess.closed:
            sess.send_tcp(
                MessageType.KEY_EVENT,
                {
                    "vk_code": int(vk_code),
                    "scan_code": int(scan_code),
                    "is_down": bool(is_down),
                    "is_extended": bool(is_extended),
                },
            )
        elif vbridge is not None and vbridge.is_connected:
            vbridge.send_key(vk_code, scan_code, is_down, is_extended)

    def broadcast_clipboard(self, text: str, exclude_device_id: Optional[str] = None) -> None:
        sanitized = sanitize_clipboard_text(text, self.settings.clipboard_max_bytes)
        if sanitized is None:
            logger.warning("Skipping clipboard broadcast exceeding safe wire/UTF-8 limits (Issue #1-H)")
            return
        self._clipboard_seq += 1
        payload = {
            "text": sanitized,
            "origin_id": exclude_device_id or self.settings.device_id,
            "seq": self._clipboard_seq,
            "timestamp": time.time(),
        }
        with self._lock:
            sessions = list(self._sessions.values())
            vbridges = list(self._virtual_targets.values())

        for sess in sessions:
            if sess.device_id == exclude_device_id or sess.closed:
                continue
            sess.send_tcp(MessageType.CLIPBOARD_TEXT, payload)

        for vbridge in vbridges:
            if vbridge.device_id == exclude_device_id:
                continue
            if vbridge.is_connected:
                try:
                    vbridge.send_clipboard(sanitized)
                except Exception:
                    pass

    def send_peer_edge_info(self, device_id: str, client_edge: Optional[str]) -> bool:
        """Inform a connected Windows client which outer edge touches the Server (bidirectional control)."""
        with self._lock:
            sess = self._sessions.get(device_id)
        if sess is None or sess.closed:
            return False
        return sess.send_tcp(
            MessageType.PEER_EDGE_INFO,
            {
                "edge": client_edge,
                "server_udp_port": self._udp_mouse_port,
                "edge_dwell_ms": int(self.settings.edge_dwell_ms),
                "enable_corner_deadzone": bool(self.settings.enable_corner_deadzone),
                "corner_deadzone_px": int(self.settings.corner_deadzone_px),
                "mouse_sensitivity": float(self.settings.mouse_sensitivity),
                "panic_hotkey": str(self.settings.panic_hotkey),
            },
        )

    def send_leave_screen_to_controller(self, device_id: str, return_edge: str, norm_pos: float) -> bool:
        """Tell a peer client controlling this Server that the cursor returned across the boundary."""
        with self._lock:
            sess = self._sessions.get(device_id)
            if self._remote_controller_id == device_id:
                self._remote_controller_id = None
        if sess is None or sess.closed:
            return False
        return sess.send_tcp(
            MessageType.LEAVE_SCREEN,
            {"edge": return_edge, "norm_pos": round(float(norm_pos), 4)},
        )

    def send_panic_release_to_peer(self, device_id: str, reason: str = "server_reclaimed") -> bool:
        with self._lock:
            sess = self._sessions.get(device_id)
            if self._remote_controller_id == device_id:
                self._remote_controller_id = None
        if sess is None or sess.closed:
            return False
        return sess.send_tcp(MessageType.PANIC_RELEASE, {"reason": reason})

    def _udp_mouse_recv_loop(self) -> None:
        """Receive authenticated 19B UDP mouse packets from a peer client controlling this Server."""
        consecutive_errors = 0
        while self._running:
            sock = self._udp_mouse_sock
            if sock is None:
                time.sleep(0.1)
                continue
            try:
                data, addr = sock.recvfrom(2048)
                consecutive_errors = 0
            except socket.timeout:
                continue
            except OSError as exc:
                if not self._running or sock.fileno() == -1 or exc.errno in _CLOSED_SOCKET_ERRNOS:
                    break
                consecutive_errors += 1
                logger.warning("Server UDP mouse recvfrom transient error: %s", exc)
                if consecutive_errors >= 3:
                    time.sleep(0.05)
                continue

            if len(data) != AUTHENTICATED_MOUSE_PACKET_SIZE:
                continue

            with self._lock:
                controller_id = self._remote_controller_id
                sess = self._sessions.get(controller_id) if controller_id else None
            if sess is None or sess.closed or not sess.c2s_udp_mac_key:
                continue
            if addr[0] != sess.ip:
                continue

            try:
                pkt = unpack_authenticated_mouse_packet(data, sess.c2s_udp_mac_key)
            except Exception:
                continue

            if sess.session_tag and pkt.session_tag != sess.session_tag:
                continue
            if not is_seq_newer(pkt.seq, sess.last_c2s_mouse_seq):
                continue
            sess.last_c2s_mouse_seq = pkt.seq

            cb = self.on_peer_mouse_packet
            if cb and controller_id:
                try:
                    cb(controller_id, pkt)
                except Exception as exc:
                    logger.debug("on_peer_mouse_packet error: %s", exc)

    # ------------------------------------------------------------------
    # Internal server loops
    # ------------------------------------------------------------------
    def _notify_clients_changed(self) -> None:
        cb = self.on_clients_changed
        if cb:
            try:
                cb()
            except Exception:
                pass

    def _discovery_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        set_exclusive_addr(sock)
        disable_udp_connreset(sock)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("0.0.0.0", self.settings.discovery_port or DISCOVERY_PORT))
            sock.settimeout(1.0)
            self._udp_disc_sock = sock
        except OSError as exc:
            logger.error("Failed to bind UDP discovery port %d: %s", self.settings.discovery_port, exc)
            sock.close()
            return

        consecutive_errors = 0
        while self._running:
            try:
                data, addr = sock.recvfrom(4096)
                consecutive_errors = 0
            except socket.timeout:
                continue
            except OSError as exc:
                if not self._running or sock.fileno() == -1 or exc.errno in _CLOSED_SOCKET_ERRNOS:
                    break
                consecutive_errors += 1
                logger.warning("UDP discovery recvfrom transient error: %s", exc)
                if consecutive_errors >= 3:
                    time.sleep(0.05)
                continue

            msg = decode_discovery_packet(data)
            if not msg or msg.get("type") != MessageType.DISCOVER_PING:
                continue

            pong = encode_discovery_packet(
                MessageType.DISCOVER_PONG,
                {
                    "server_id": self.settings.device_id,
                    "server_name": self.settings.device_name,
                    "control_port": self.settings.control_port,
                    "mouse_port": self.settings.mouse_port,
                    "version": APP_VERSION,
                    "pairing_active": self.pairing_manager.get_active_state() is not None,
                },
            )
            try:
                sock.sendto(pong, addr)
            except OSError:
                pass

    def _tcp_accept_loop(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        set_exclusive_addr(srv)
        try:
            srv.bind(("0.0.0.0", self.settings.control_port or CONTROL_PORT))
            srv.listen(16)
            srv.settimeout(1.0)
            self._tcp_sock = srv
        except OSError as exc:
            logger.error("Failed to bind TCP control port %d: %s", self.settings.control_port, exc)
            srv.close()
            return

        while self._running:
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

            t = threading.Thread(
                target=self._handle_client_connection,
                args=(conn, addr[0]),
                name=f"CrossFlow-Client-{addr[0]}",
                daemon=True,
            )
            t.start()

    def _handle_client_connection(self, conn: socket.socket, client_ip: str) -> None:
        session: Optional[ClientSession] = None
        reader = TcpMessageReader(conn)
        try:
            conn.settimeout(10.0)
            server_nonce = generate_nonce()
            server_ephem_priv, server_ephem_pub = generate_ephemeral_keypair()

            # CPace PAKE commitment (Issue #1-E): commit to Y=[y]G(pin, nonce) BEFORE client sends X
            cpace_srv_priv: Any = None
            cpace_y = ""
            cpace_pin_snapshot = ""
            pair_state = self.pairing_manager.get_active_state()
            if pair_state is not None:
                cpace_pin_snapshot = pair_state.pin
                cpace_srv_priv, cpace_y = cpace_generate_message(
                    cpace_pin_snapshot, server_nonce, self.settings.device_id
                )

            send_tcp_message(
                conn,
                MessageType.AUTH_CHALLENGE,
                {
                    "protocol_version": 2,
                    "nonce": server_nonce,
                    "server_id": self.settings.device_id,
                    "server_name": self.settings.device_name,
                    "server_ephem_pub": server_ephem_pub,
                    "cpace_y": cpace_y,
                },
            )

            first = reader.recv_message()
            if first is None:
                return

            mtype = first.get("type")
            payload = first.get("payload", {})

            if mtype == MessageType.PAIR_REQUEST:
                self._process_pair_request(
                    conn,
                    client_ip,
                    server_nonce,
                    cpace_srv_priv,
                    cpace_y,
                    cpace_pin_snapshot,
                    payload,
                )
                return
            elif mtype == MessageType.AUTH_RESPONSE:
                session = self._process_auth_response(
                    conn, client_ip, server_nonce, server_ephem_priv, server_ephem_pub, payload
                )
            else:
                send_tcp_message(
                    conn,
                    MessageType.AUTH_RESULT,
                    {"accepted": False, "reason": "예상치 못한 핸드셰이크 메시지"},
                )
                return

            if session is None:
                return

            # Enable AES-256-GCM decryption for all post-handshake frames (#13)
            if session.cipher is not None:
                reader.set_cipher(session.cipher)

            # If this device_id is already active on an older socket, restore local mode BEFORE
            # swapping sessions so the hook never gets stranded in REMOTE mode (Issue #1-C).
            with self._lock:
                old = self._sessions.get(session.device_id)
                replacing_active = old is not None and self._active_target_id == session.device_id
                replacing_controller = old is not None and self._remote_controller_id == session.device_id
            if replacing_active and self.on_active_client_lost:
                self.on_active_client_lost(session.device_id, "동일 기기 재접속으로 로컬 복귀")
            if replacing_controller and self.on_peer_release_server:
                self.on_peer_release_server(session.device_id, "동일 기기 재접속으로 피어 제어 해제")

            with self._lock:
                old = self._sessions.get(session.device_id)
                self._sessions[session.device_id] = session
                if self._active_target_id == session.device_id and old is not None and old is not session:
                    self._active_target_id = None
            if old is not None and old is not session:
                old.closed = True
                try:
                    old.sock.close()
                except Exception:
                    pass
            self._notify_clients_changed()
            logger.info(
                "Client authenticated (v2 AES-GCM): %s (%s @ %s:%d)",
                session.device_name,
                session.device_id,
                client_ip,
                session.udp_port,
            )

            conn.settimeout(1.5)
            while self._running and not session.closed:
                try:
                    msg = reader.recv_message()
                except socket.timeout:
                    continue
                if msg is None:
                    break
                self._dispatch_client_message(session, msg)
        except Exception as exc:
            logger.info("Client connection closed (%s): %s", client_ip, exc)
        finally:
            if session is not None:
                session.closed = True
                is_active = False
                is_controller = False
                with self._lock:
                    if self._sessions.get(session.device_id) is session:
                        is_active = self._active_target_id == session.device_id
                        is_controller = self._remote_controller_id == session.device_id
                if is_active and self.on_active_client_lost:
                    self.on_active_client_lost(session.device_id, "클라이언트 연결 종료")
                if is_controller and self.on_peer_release_server:
                    self.on_peer_release_server(session.device_id, "제어 클라이언트 연결 종료")
                with self._lock:
                    if self._sessions.get(session.device_id) is session:
                        del self._sessions[session.device_id]
                    if self._active_target_id == session.device_id:
                        self._active_target_id = None
                    if self._remote_controller_id == session.device_id:
                        self._remote_controller_id = None
                self._notify_clients_changed()
            try:
                conn.close()
            except Exception:
                pass

    def _process_pair_request(
        self,
        conn: socket.socket,
        client_ip: str,
        server_nonce: str,
        cpace_srv_priv: Any,
        cpace_y: str,
        cpace_pin_snapshot: str,
        payload: dict[str, Any],
    ) -> None:
        """Process CPace PAKE pairing (zero plaintext PIN/PSK, immune to offline brute-force, Issue #1-E)."""
        device_id = str(payload.get("device_id", "")).strip()
        device_name = str(payload.get("device_name", "Windows-Client")).strip() or "Windows-Client"
        device_type = str(payload.get("device_type", "windows")).strip() or "windows"
        client_nonce = str(payload.get("client_nonce", "")).strip()
        cpace_x = str(payload.get("cpace_x", "")).strip()
        pin_proof = str(payload.get("pin_proof", "")).strip()
        screen_w = int(payload.get("screen_width", 1920))
        screen_h = int(payload.get("screen_height", 1080))
        dpi_scale = float(payload.get("dpi_scale", 1.0))

        if cpace_srv_priv is None or not cpace_y:
            send_tcp_message(
                conn,
                MessageType.PAIR_RESPONSE,
                {"accepted": False, "reason": "서버에서 페어링 모드가 활성화되어 있지 않습니다."},
            )
            return

        if not device_id or not client_nonce or not cpace_x or not pin_proof:
            send_tcp_message(
                conn,
                MessageType.PAIR_RESPONSE,
                {"accepted": False, "reason": "CPace 보안 페어링 파라미터가 누락되었습니다."},
            )
            return

        try:
            pair_key = cpace_derive_pairing_key(
                cpace_srv_priv,
                cpace_x,
                server_nonce,
                client_nonce,
                cpace_y,
                cpace_x,
                self.settings.device_id,
                device_id,
            )
        except Exception:
            send_tcp_message(conn, MessageType.PAIR_RESPONSE, {"accepted": False, "reason": "잘못된 CPace 공개점입니다."})
            return

        expected_proof = compute_pair_client_proof(
            pair_key, server_nonce, client_nonce, cpace_y, cpace_x, device_id
        )

        def _check_pin(active_pin: str) -> bool:
            if active_pin != cpace_pin_snapshot:
                return False
            return verify_hex_digest(expected_proof, pin_proof)

        ok, reason, _matched_pin = self.pairing_manager.verify_with_pin(_check_pin)
        if not ok:
            send_tcp_message(conn, MessageType.PAIR_RESPONSE, {"accepted": False, "reason": reason})
            return

        psk = generate_psk()
        rec = DeviceRecord(
            device_id=device_id,
            name=device_name,
            device_type=device_type,
            psk=psk,
            last_ip=client_ip,
            blocked=False,
            screen_width=screen_w,
            screen_height=screen_h,
            dpi_scale=dpi_scale,
        )
        self.device_store.add_or_update(rec)
        self.topology_store.ensure_device_node(rec)
        self._notify_clients_changed()

        aad = f"{server_nonce}:{client_nonce}:{self.settings.device_id}:{device_id}".encode("utf-8")
        encrypted_psk = encrypt_psk_for_pairing(pair_key, psk, aad)
        server_proof = compute_pair_server_proof(
            pair_key,
            server_nonce,
            client_nonce,
            cpace_y,
            cpace_x,
            self.settings.device_id,
            device_id,
        )
        send_tcp_message(
            conn,
            MessageType.PAIR_RESPONSE,
            {
                "accepted": True,
                "reason": "페어링 완료",
                "encrypted_psk": encrypted_psk,
                "server_proof": server_proof,
                "server_id": self.settings.device_id,
                "server_name": self.settings.device_name,
            },
        )

    def _process_auth_response(
        self,
        conn: socket.socket,
        client_ip: str,
        server_nonce: str,
        server_ephem_priv: Any,
        server_ephem_pub: str,
        payload: dict[str, Any],
    ) -> Optional[ClientSession]:
        """Verify client HMAC, issue server mutual-auth HMAC, and derive AES-GCM + UDP MAC keys (#13, #14, #15)."""
        device_id = str(payload.get("device_id", "")).strip()
        client_nonce = str(payload.get("client_nonce", "")).strip()
        client_ephem_pub = str(payload.get("client_ephem_pub", "")).strip()
        signature = str(payload.get("nonce_hmac", "")).strip()
        udp_port = int(payload.get("udp_port", self.settings.mouse_port))
        screen_w = int(payload.get("screen_width", 0))
        screen_h = int(payload.get("screen_height", 0))
        dpi_scale = float(payload.get("dpi_scale", 0.0))

        rec = self.device_store.get(device_id)
        if rec is None:
            send_tcp_message(
                conn,
                MessageType.AUTH_RESULT,
                {"accepted": False, "reason": "미등록 기기입니다. PIN 페어링이 필요합니다.", "need_pairing": True},
            )
            return None

        if rec.blocked:
            send_tcp_message(
                conn,
                MessageType.AUTH_RESULT,
                {"accepted": False, "reason": "서버에서 차단된 기기입니다.", "need_pairing": False},
            )
            return None

        if not client_nonce or not client_ephem_pub:
            send_tcp_message(
                conn,
                MessageType.AUTH_RESULT,
                {"accepted": False, "reason": "프로토콜 v2 인증 파라미터 누락", "need_pairing": False},
            )
            return None

        expected_client_hmac = compute_mutual_client_hmac(
            rec.psk, server_nonce, client_nonce, server_ephem_pub, client_ephem_pub, device_id
        )
        if not verify_hex_digest(expected_client_hmac, signature):
            send_tcp_message(
                conn,
                MessageType.AUTH_RESULT,
                {"accepted": False, "reason": "인증 토큰(HMAC)이 일치하지 않습니다.", "need_pairing": True},
            )
            return None

        try:
            shared_secret = compute_x25519_shared_secret(server_ephem_priv, client_ephem_pub)
        except Exception:
            send_tcp_message(
                conn,
                MessageType.AUTH_RESULT,
                {"accepted": False, "reason": "잘못된 클라이언트 공개키", "need_pairing": False},
            )
            return None

        updated = self.device_store.update_connection_info(
            device_id=device_id,
            last_ip=client_ip,
            screen_width=screen_w or rec.screen_width,
            screen_height=screen_h or rec.screen_height,
            dpi_scale=dpi_scale or rec.dpi_scale,
        )
        if updated:
            self.topology_store.ensure_device_node(updated)

        keys = derive_session_keys(shared_secret, rec.psk, server_nonce, client_nonce, device_id)
        server_hmac = compute_mutual_server_hmac(
            rec.psk,
            server_nonce,
            client_nonce,
            server_ephem_pub,
            client_ephem_pub,
            self.settings.device_id,
            device_id,
        )
        tag = derive_session_tag(rec.psk, f"{server_nonce}:{client_nonce}")

        send_tcp_message(
            conn,
            MessageType.AUTH_RESULT,
            {
                "accepted": True,
                "reason": "인증 성공",
                "server_hmac": server_hmac,
                "session_tag": tag,
                "udp_port": udp_port,
                "server_udp_port": self._udp_mouse_port,
            },
        )
        cipher = SessionCipher(send_key=keys.s2c_tcp_key, recv_key=keys.c2s_tcp_key, is_server=True)
        return ClientSession(
            device_id=rec.device_id,
            device_name=rec.name,
            device_type=rec.device_type,
            sock=conn,
            ip=client_ip,
            udp_port=udp_port,
            session_tag=tag,
            cipher=cipher,
            udp_mac_key=keys.udp_mac_key,
            c2s_udp_mac_key=keys.c2s_udp_mac_key,
        )

    def _dispatch_client_message(self, session: ClientSession, msg: dict[str, Any]) -> None:
        mtype = msg.get("type")
        payload = msg.get("payload", {})
        session.last_heartbeat = time.monotonic()
        session.timeout_notified = False

        if mtype == MessageType.HEARTBEAT:
            session.send_tcp(MessageType.HEARTBEAT_ACK, {"ts": payload.get("ts", time.time())})
        elif mtype == MessageType.HEARTBEAT_ACK:
            return
        elif mtype == MessageType.LEAVE_SCREEN:
            edge = str(payload.get("edge", "left"))
            norm_pos = float(payload.get("norm_pos", 0.5))
            if self.on_remote_leave:
                self.on_remote_leave(session.device_id, edge, norm_pos)
        elif mtype == MessageType.ENTER_SCREEN:
            edge = str(payload.get("edge", "right"))
            norm_pos = float(payload.get("norm_pos", 0.5))
            if self.on_peer_enter_server:
                self.on_peer_enter_server(session.device_id, edge, norm_pos)
        elif mtype == MessageType.KEY_EVENT:
            if self.on_peer_key_event:
                self.on_peer_key_event(
                    session.device_id,
                    int(payload.get("vk_code", 0)),
                    int(payload.get("scan_code", 0)),
                    bool(payload.get("is_down", False)),
                    bool(payload.get("is_extended", False)),
                )
        elif mtype == MessageType.MOUSE_BUTTON:
            if self.on_peer_mouse_button:
                try:
                    btn = MouseButton(int(payload.get("button", 0)))
                except ValueError:
                    return
                self.on_peer_mouse_button(session.device_id, btn, bool(payload.get("is_down", False)))
        elif mtype == MessageType.RELEASE_ALL_KEYS:
            if self.on_peer_release_inputs:
                self.on_peer_release_inputs(session.device_id)
        elif mtype == MessageType.PANIC_RELEASE:
            reason = str(payload.get("reason", "피어 제어 해제"))
            if self.on_peer_release_server:
                self.on_peer_release_server(session.device_id, reason)
        elif mtype == MessageType.CLIPBOARD_TEXT:
            text = payload.get("text")
            if isinstance(text, str) and self.on_remote_clipboard:
                self.on_remote_clipboard(session.device_id, text)
        elif mtype == MessageType.SCREEN_INFO:
            sw = int(payload.get("screen_width", 0))
            sh = int(payload.get("screen_height", 0))
            dpi = float(payload.get("dpi_scale", 0.0))
            updated = self.device_store.update_connection_info(
                session.device_id,
                screen_width=sw or None,
                screen_height=sh or None,
                dpi_scale=dpi or None,
            )
            if updated:
                self.topology_store.ensure_device_node(updated)
                self._notify_clients_changed()

    def check_watchdog_once(self) -> None:
        timeout = max(0.5, float(self.settings.heartbeat_timeout_sec or HEARTBEAT_TIMEOUT_SEC))
        now = time.monotonic()
        timed_out_active: Optional[str] = None
        timed_out_controller: Optional[str] = None
        lost_virtual_active: Optional[str] = None
        stale_ids: list[str] = []

        with self._lock:
            for did, sess in self._sessions.items():
                elapsed = now - sess.last_heartbeat
                if elapsed > timeout:
                    if did == self._active_target_id and not sess.timeout_notified:
                        sess.timeout_notified = True
                        timed_out_active = did
                    if did == self._remote_controller_id:
                        timed_out_controller = did
                    if elapsed > timeout * 2.5:
                        stale_ids.append(did)

            active_id = self._active_target_id
            active_vbridge = self._virtual_targets.get(active_id) if active_id else None

        if active_id and active_vbridge is not None:
            if not active_vbridge.is_connected:
                lost_virtual_active = active_id

        if timed_out_controller:
            if self.on_peer_release_server:
                self.on_peer_release_server(timed_out_controller, f"피어 하트비트 응답 초과 ({timeout:.1f}초)")
            else:
                self.clear_remote_controller_if(timed_out_controller)

        if timed_out_active:
            logger.warning("Active client %s heartbeat timeout (>%.1fs) -> Panic Switch!", timed_out_active, timeout)
            if self.on_active_client_lost:
                self.on_active_client_lost(timed_out_active, f"하트비트 응답 초과 ({timeout:.1f}초)")
            else:
                self.send_leave_and_release(timed_out_active, "heartbeat_timeout")

        if lost_virtual_active:
            logger.warning("Active virtual target %s disconnected -> Panic Switch!", lost_virtual_active)
            if self.on_active_client_lost:
                self.on_active_client_lost(lost_virtual_active, "Android ADB 연결 끊김")
            else:
                self.clear_active_target_if(lost_virtual_active)

        for did in stale_ids:
            self.disconnect_device(did, "heartbeat_timeout")

    def _watchdog_loop(self) -> None:
        while self._running:
            time.sleep(0.25)
            self.check_watchdog_once()
