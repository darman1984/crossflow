"""Windows client networking: LAN auto-discovery, encrypted PIN pairing, mutual auth, AES-GCM TCP, and HMAC UDP."""

from __future__ import annotations

import errno
import json
import logging
import os
import queue
import socket
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from client_windows.input_injector import WindowsInputInjector
from server_windows.clipboard_sync import ClipboardSyncManager, sanitize_clipboard_text
from server_windows.edge_detector import EdgeDetector
from server_windows.input_hook import LowLevelInputHook
from server_windows.monitor_info import compute_virtual_bounds, get_monitors, get_primary_monitor
from shared.config import (
    CONTROL_PORT,
    DISCOVERY_PORT,
    HEARTBEAT_INTERVAL_SEC,
    MOUSE_UDP_PORT,
    RECONNECT_BASE_DELAY_SEC,
    RECONNECT_MAX_DELAY_SEC,
    SOCKET_CONNECT_TIMEOUT_SEC,
    AppSettings,
    get_default_data_dir,
)
from shared.crypto_auth import (
    SessionCipher,
    compute_mutual_client_hmac,
    compute_mutual_server_hmac,
    compute_pair_client_proof,
    compute_pair_server_proof,
    compute_x25519_shared_secret,
    cpace_derive_pairing_key,
    cpace_generate_message,
    decrypt_psk_from_pairing,
    derive_session_keys,
    generate_ephemeral_keypair,
    generate_nonce,
    verify_hex_digest,
)
from shared.device_store import SERVER_NODE_ID, TopologyNode
from shared.protocol import (
    AUTHENTICATED_MOUSE_PACKET_SIZE,
    MessageType,
    MouseButton,
    MouseEventType,
    ProtocolError,
    TcpMessageReader,
    decode_discovery_packet,
    disable_udp_connreset,
    encode_discovery_packet,
    encode_tcp_message,
    is_seq_newer,
    pack_authenticated_mouse_packet,
    send_tcp_message,
    set_exclusive_addr,
    unpack_authenticated_mouse_packet,
)

logger = logging.getLogger(__name__)

_CLOSED_SOCKET_ERRNOS = {errno.EBADF, 10038}  # EBADF / WSAENOTSOCK


@dataclass
class DiscoveredServer:
    ip: str
    server_id: str
    server_name: str
    control_port: int
    mouse_port: int
    version: str = "1.0.0"
    pairing_active: bool = False


@dataclass
class ClientCredential:
    server_id: str = ""
    server_name: str = ""
    server_ip: str = ""
    control_port: int = CONTROL_PORT
    psk: str = ""


class ClientCredentialStore:
    """Persists paired server PSK credentials in client_auth.json."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = path or (get_default_data_dir() / "client_auth.json")
        self._lock = threading.Lock()
        self._cred = ClientCredential()
        self.load()

    def load(self) -> ClientCredential:
        with self._lock:
            if self._path.exists():
                try:
                    raw = json.loads(self._path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        valid = {f.name for f in ClientCredential.__dataclass_fields__.values()}
                        self._cred = ClientCredential(**{k: v for k, v in raw.items() if k in valid})
                except Exception:
                    self._cred = ClientCredential()
            return ClientCredential(**asdict(self._cred))

    def save(self, cred: ClientCredential) -> None:
        with self._lock:
            self._cred = cred
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(asdict(cred), indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self._path)

    def get(self) -> ClientCredential:
        with self._lock:
            return ClientCredential(**asdict(self._cred))

    def clear(self) -> None:
        self.save(ClientCredential())


def discover_servers(discovery_port: int = DISCOVERY_PORT, timeout: float = 2.0) -> list[DiscoveredServer]:
    """Broadcast UDP DISCOVER_PING on the LAN and collect responding CrossFlow servers."""
    found: dict[str, DiscoveredServer] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    disable_udp_connreset(sock)
    sock.settimeout(0.3)

    ping = encode_discovery_packet(MessageType.DISCOVER_PING, {"client": "windows"})
    deadline = time.monotonic() + timeout
    try:
        for _ in range(2):
            try:
                sock.sendto(ping, ("255.255.255.255", discovery_port))
            except OSError:
                pass
            try:
                sock.sendto(ping, ("127.0.0.1", discovery_port))
            except OSError:
                pass

            end_burst = min(deadline, time.monotonic() + timeout / 2.0)
            while time.monotonic() < end_burst:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    continue
                msg = decode_discovery_packet(data)
                if not msg or msg.get("type") != MessageType.DISCOVER_PONG:
                    continue
                p = msg.get("payload", {})
                # Guard against malformed discovery responses crashing client thread (Issue #1-I)
                try:
                    ctrl_port = int(p.get("control_port", CONTROL_PORT))
                    mouse_port = int(p.get("mouse_port", MOUSE_UDP_PORT))
                    if not (1 <= ctrl_port <= 65535 and 1 <= mouse_port <= 65535):
                        continue
                    sid = str(p.get("server_id") or addr[0])
                    sname = str(p.get("server_name", addr[0]))
                    ver = str(p.get("version", "1.0.0"))
                except (ValueError, TypeError):
                    continue
                found[sid] = DiscoveredServer(
                    ip=addr[0],
                    server_id=sid,
                    server_name=sname,
                    control_port=ctrl_port,
                    mouse_port=mouse_port,
                    version=ver,
                    pairing_active=bool(p.get("pairing_active", False)),
                )
    finally:
        sock.close()

    return list(found.values())


class CrossFlowNetClient:
    """Manages persistent encrypted connection to a CrossFlow server, authenticated UDP mouse, and clipboard sync."""

    def __init__(
        self,
        settings: AppSettings,
        cred_store: Optional[ClientCredentialStore] = None,
        on_status_changed: Optional[Callable[[str, str], None]] = None,
        on_pairing_needed: Optional[Callable[[str, str, int, str], None]] = None,
        discover_fn: Optional[Callable[[int, float], list[DiscoveredServer]]] = None,
        enable_local_hook: bool = True,
    ) -> None:
        self.settings = settings
        self.cred_store = cred_store or ClientCredentialStore()
        self.injector = WindowsInputInjector()
        self.clipboard = ClipboardSyncManager(
            on_local_change=self._on_local_clipboard_change,
            enabled=settings.clipboard_sync_enabled,
            max_bytes=settings.clipboard_max_bytes,
        )

        self.on_status_changed = on_status_changed
        self.on_pairing_needed = on_pairing_needed
        self._discover_fn = discover_fn or discover_servers
        self._enable_local_hook = bool(enable_local_hook)

        self._lock = threading.RLock()
        self._running = False
        self._connected = False
        self._status = "disconnected"
        self._status_detail = "대기 중"

        self._tcp_sock: Optional[socket.socket] = None
        self._tcp_cipher: Optional[SessionCipher] = None
        self._tcp_send_lock = threading.Lock()
        self._udp_sock: Optional[socket.socket] = None
        self._udp_port: int = MOUSE_UDP_PORT
        self._server_udp_port: int = MOUSE_UDP_PORT
        self._session_tag: int = 0
        self._udp_mac_key: bytes = b""
        self._c2s_udp_mac_key: bytes = b""
        self._connected_server_ip: str = ""
        self._last_mouse_seq: int = -1
        self._c2s_mouse_seq: int = 0
        self._last_pong_ts: float = 0.0

        # Bidirectional Client -> Server control state
        self._server_edge: Optional[str] = None
        self._controlling_server: bool = False
        self._control_gen: int = 0
        self._return_cooldown_until: float = 0.0
        self._server_physical_anchor: Optional[tuple[int, int]] = None
        self._server_control_started_at: float = 0.0
        self._peer_edge_detector = EdgeDetector(
            monitors=[],
            nodes=[],
            edge_margin_px=settings.edge_trigger_margin_px,
            enable_corner_deadzone=settings.enable_corner_deadzone,
            corner_deadzone_px=settings.corner_deadzone_px,
            edge_dwell_ms=settings.edge_dwell_ms,
        )
        self.input_hook = LowLevelInputHook(
            on_local_mouse_move=self._on_local_mouse_move,
            on_remote_mouse=self._on_client_remote_mouse,
            on_remote_key=self._on_client_remote_key,
            on_panic=self._on_client_panic,
            mouse_sensitivity=settings.mouse_sensitivity,
            panic_hotkey=settings.panic_hotkey,
        )
        self._dispatch_queue: queue.SimpleQueue[Optional[tuple[str, int, Any]]] = queue.SimpleQueue()
        self._dispatch_thread: Optional[threading.Thread] = None

        self._target_ip: str = ""
        self._target_port: int = settings.control_port
        self._wake_event = threading.Event()
        self._main_thread: Optional[threading.Thread] = None
        self._udp_thread: Optional[threading.Thread] = None

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def status(self) -> tuple[str, str]:
        return self._status, self._status_detail

    def _set_status(self, state: str, detail: str) -> None:
        self._status = state
        self._status_detail = detail
        cb = self.on_status_changed
        if cb:
            try:
                cb(state, detail)
            except Exception:
                pass

    def _bind_udp_socket(self) -> int:
        if self._udp_sock is not None:
            return self._udp_port
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        set_exclusive_addr(sock)
        disable_udp_connreset(sock)
        try:
            sock.bind(("0.0.0.0", self.settings.mouse_port or MOUSE_UDP_PORT))
        except OSError:
            sock.bind(("0.0.0.0", 0))
        sock.settimeout(0.5)
        self._udp_sock = sock
        self._udp_port = int(sock.getsockname()[1])
        return self._udp_port

    def start(self, server_ip: Optional[str] = None, control_port: Optional[int] = None) -> None:
        if self._running:
            if server_ip:
                self.set_target_server(server_ip, control_port or self.settings.control_port)
            return

        cred = self.cred_store.get()
        self._target_ip = server_ip or cred.server_ip or self.settings.last_server_ip
        self._target_port = control_port or cred.control_port or self.settings.control_port

        self._bind_udp_socket()
        self._running = True
        self.clipboard.start()

        self._dispatch_thread = threading.Thread(
            target=self._dispatch_loop, name="CrossFlow-ClientDispatch", daemon=True
        )
        self._dispatch_thread.start()

        if self._enable_local_hook:
            monitors = get_monitors()
            primary = get_primary_monitor(monitors)
            self.input_hook.set_anchor(primary.x + primary.width // 2, primary.y + primary.height // 2)
            self.input_hook.start()

        self._udp_thread = threading.Thread(target=self._udp_mouse_loop, name="CrossFlow-ClientUDP", daemon=True)
        self._udp_thread.start()

        self._main_thread = threading.Thread(target=self._connection_supervisor, name="CrossFlow-ClientNet", daemon=True)
        self._main_thread.start()

    def stop(self) -> None:
        self._running = False
        self._release_controlling_server("클라이언트 종료", notify_server=True)
        self.input_hook.stop()
        self._dispatch_queue.put(None)
        if self._dispatch_thread and self._dispatch_thread.is_alive():
            self._dispatch_thread.join(timeout=1.5)
        self._wake_event.set()
        self.injector.leave_screen()
        self.clipboard.stop()
        self._close_tcp()
        if self._udp_sock is not None:
            try:
                self._udp_sock.close()
            except Exception:
                pass
            self._udp_sock = None
        self._set_status("disconnected", "중지됨")

    def set_target_server(self, ip: str, port: int = CONTROL_PORT) -> None:
        with self._lock:
            self._target_ip = ip.strip()
            self._target_port = int(port)
        self._close_tcp()
        self._wake_event.set()

    def reconnect_now(self) -> None:
        self._close_tcp()
        self._wake_event.set()

    def reset_pairing(self) -> None:
        self.cred_store.clear()
        self._close_tcp()
        self._set_status("disconnected", "저장된 페어링 초기화됨")

    def pair_with_server(self, server_ip: str, control_port: int, pin: str) -> tuple[bool, str]:
        """Perform CPace PAKE pairing (zero plaintext PIN/PSK, immune to offline brute-force, Issue #1-E)."""
        udp_port = self._bind_udp_socket()
        sw, sh, dpi = self.injector.get_primary_screen_meta()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(SOCKET_CONNECT_TIMEOUT_SEC)
        try:
            sock.connect((server_ip.strip(), int(control_port)))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            reader = TcpMessageReader(sock)
            challenge = reader.recv_message()
            if not challenge or challenge.get("type") != MessageType.AUTH_CHALLENGE:
                return False, "서버 핸드셰이크 응답이 올바르지 않습니다."

            cp = challenge.get("payload", {})
            server_nonce = str(cp.get("nonce", "")).strip()
            cpace_y = str(cp.get("cpace_y", "")).strip()
            server_id = str(cp.get("server_id", "")).strip()
            if not server_nonce:
                return False, "서버가 보안 페어링(프로토콜 v2)을 지원하지 않습니다."
            if not cpace_y:
                return False, "서버에서 페어링 모드가 활성화되어 있지 않습니다."

            client_nonce = generate_nonce()
            try:
                cpace_cli_priv, cpace_x = cpace_generate_message(pin, server_nonce, server_id)
                pair_key = cpace_derive_pairing_key(
                    cpace_cli_priv,
                    cpace_y,
                    server_nonce,
                    client_nonce,
                    cpace_y,
                    cpace_x,
                    server_id,
                    self.settings.device_id,
                )
            except Exception:
                return False, "서버의 CPace 공개점이 올바르지 않습니다."

            pin_proof = compute_pair_client_proof(
                pair_key,
                server_nonce,
                client_nonce,
                cpace_y,
                cpace_x,
                self.settings.device_id,
            )

            # Plaintext PIN is NEVER sent; CPace blocks offline brute-force even by a rogue server (Issue #1-E)
            send_tcp_message(
                sock,
                MessageType.PAIR_REQUEST,
                {
                    "client_nonce": client_nonce,
                    "cpace_x": cpace_x,
                    "pin_proof": pin_proof,
                    "device_id": self.settings.device_id,
                    "device_name": self.settings.device_name,
                    "device_type": "windows",
                    "udp_port": udp_port,
                    "screen_width": sw,
                    "screen_height": sh,
                    "dpi_scale": dpi,
                },
            )
            resp = reader.recv_message()
            if not resp or resp.get("type") != MessageType.PAIR_RESPONSE:
                return False, "서버로부터 페어링 응답을 받지 못했습니다."

            p = resp.get("payload", {})
            if not p.get("accepted"):
                return False, str(p.get("reason", "페어링이 거절되었습니다."))

            resp_server_id = str(p.get("server_id", server_id))
            expected_server_proof = compute_pair_server_proof(
                pair_key,
                server_nonce,
                client_nonce,
                cpace_y,
                cpace_x,
                resp_server_id,
                self.settings.device_id,
            )
            if not verify_hex_digest(expected_server_proof, str(p.get("server_proof", ""))):
                return False, "서버 페어링 증명 검증 실패 (위조된 서버 의심)"

            encrypted_psk = str(p.get("encrypted_psk", ""))
            aad = f"{server_nonce}:{client_nonce}:{resp_server_id}:{self.settings.device_id}".encode("utf-8")
            try:
                psk = decrypt_psk_from_pairing(pair_key, encrypted_psk, aad)
            except Exception:
                return False, "암호화된 PSK 복호화 실패"

            cred = ClientCredential(
                server_id=resp_server_id,
                server_name=str(p.get("server_name", server_ip)),
                server_ip=server_ip.strip(),
                control_port=int(control_port),
                psk=psk,
            )
            self.cred_store.save(cred)
            self.set_target_server(cred.server_ip, cred.control_port)
            return True, f"{cred.server_name} ({cred.server_ip}) 보안 페어링 완료"
        except Exception as exc:
            return False, f"서버 연결 실패: {exc}"
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _send_tcp(self, msg_type: MessageType | str, payload: Optional[dict[str, Any]] = None) -> bool:
        with self._tcp_send_lock:
            sock = self._tcp_sock
            cipher = self._tcp_cipher
            if sock is None:
                return False
            # Separate encoding/validation errors from socket I/O errors (Issue #1-H)
            try:
                frame = encode_tcp_message(msg_type, payload, cipher=cipher)
            except (ProtocolError, ValueError, UnicodeError) as exc:
                logger.warning("Dropping unencodable TCP message (%s): %s", msg_type, exc)
                return False
            try:
                sock.sendall(frame)
                return True
            except OSError:
                self._connected = False
                try:
                    sock.close()
                except Exception:
                    pass
                return False

    def _close_tcp(self) -> None:
        self._release_controlling_server("서버 연결 종료", notify_server=False)
        with self._lock:
            sock = self._tcp_sock
            self._tcp_sock = None
            self._tcp_cipher = None
            self._udp_mac_key = b""
            self._c2s_udp_mac_key = b""
            self._connected_server_ip = ""
            self._connected = False
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Bidirectional Client -> Server Control (Local Hook + Edge Crossing)
    # ------------------------------------------------------------------
    def _rebuild_peer_edge_detector(self, server_edge: Optional[str]) -> None:
        monitors = get_monitors()
        vx, vy, vw, vh = compute_virtual_bounds(monitors)
        primary = get_primary_monitor(monitors)
        self.input_hook.set_anchor(primary.x + primary.width // 2, primary.y + primary.height // 2)

        nodes = [
            TopologyNode(
                node_id=SERVER_NODE_ID,
                label=self.settings.device_name,
                node_type="server",
                x=float(vx),
                y=float(vy),
                width=float(vw),
                height=float(vh),
                physical_width=int(vw),
                physical_height=int(vh),
                dpi_scale=primary.dpi_scale,
                enabled=True,
            )
        ]
        if server_edge in ("left", "right", "top", "bottom"):
            if server_edge == "left":
                px, py = float(vx - vw), float(vy)
            elif server_edge == "right":
                px, py = float(vx + vw), float(vy)
            elif server_edge == "top":
                px, py = float(vx), float(vy - vh)
            else:  # bottom
                px, py = float(vx), float(vy + vh)
            nodes.append(
                TopologyNode(
                    node_id="server_peer",
                    label="MainPC",
                    node_type="windows",
                    x=px,
                    y=py,
                    width=float(vw),
                    height=float(vh),
                    physical_width=int(vw),
                    physical_height=int(vh),
                    dpi_scale=1.0,
                    enabled=True,
                )
            )
        with self._lock:
            self._server_edge = server_edge
            self._peer_edge_detector.update_layout(monitors=monitors, nodes=nodes)

    def _on_local_mouse_move(self, x: int, y: int) -> None:
        now = time.monotonic()

        # If Server is currently controlling this Client and the user deliberately moves
        # this Client's own physical mouse/touchpad (>= 30px after 0.35s entry grace), reclaim local control!
        if self.injector.is_active:
            if (now - self._server_control_started_at) < 0.35:
                return
            anchor = self._server_physical_anchor
            if anchor is None:
                self._server_physical_anchor = (x, y)
                return
            if abs(x - anchor[0]) >= 30 or abs(y - anchor[1]) >= 30:
                self._server_physical_anchor = None
                self.injector.leave_screen()
                self._return_cooldown_until = now + 0.25
                self._dispatch_queue.put(("reclaim_local", self._control_gen, (self._server_edge or "left", 0.5)))
                self._set_status("connected", "보안 연결됨 (서브 PC 로컬 조작)")
            return

        if not self._connected or self._controlling_server or not self._server_edge:
            return
        if now < self._return_cooldown_until:
            return

        tr = self._peer_edge_detector.check_cursor(x, y, connected_ids={"server_peer"}, now=now)
        if tr is None:
            return

        with self._lock:
            self._control_gen += 1
            gen = self._control_gen
            self._controlling_server = True
        self.input_hook.enter_remote_mode()
        self._dispatch_queue.put(("enter", gen, (tr.target_entry_edge, tr.norm_pos)))
        self._set_status("controlling", "서브 PC에서 메인 PC 제어 중")

    def _on_client_remote_mouse(self, ev_type: MouseEventType, btn: MouseButton, dx: int, dy: int) -> None:
        self._dispatch_queue.put(("mouse", self._control_gen, (ev_type, btn, dx, dy)))

    def _on_client_remote_key(self, vk: int, scan: int, is_down: bool, is_ext: bool) -> None:
        self._dispatch_queue.put(("key", self._control_gen, (vk, scan, is_down, is_ext)))

    def _on_client_panic(self, reason: str) -> None:
        logger.warning("Client PANIC SWITCH activated: %s", reason)
        self._release_controlling_server(reason, notify_server=True)

    def _release_controlling_server(
        self,
        reason: str = "로컬 복귀",
        notify_server: bool = True,
        restore_pos: Optional[tuple[int, int]] = None,
    ) -> None:
        with self._lock:
            was_controlling = self._controlling_server
            self._controlling_server = False
            self._control_gen += 1
        self._return_cooldown_until = time.monotonic() + 0.2
        self.input_hook.exit_remote_mode(restore_pos=restore_pos)
        if was_controlling:
            if notify_server and self._connected:
                self._send_tcp(MessageType.RELEASE_ALL_KEYS, {})
                self._send_tcp(MessageType.PANIC_RELEASE, {"reason": reason})
            if self._connected:
                self._set_status("connected", f"보안 연결됨 ({reason})")

    def _dispatch_loop(self) -> None:
        """FIFO off-hook dispatch thread for Client -> Server bidirectional control."""
        while self._running:
            item = self._dispatch_queue.get()
            if item is None:
                break
            kind, gen, args = item
            if kind == "reclaim_local":
                edge, norm_pos = args
                self._send_tcp(MessageType.LEAVE_SCREEN, {"edge": edge, "norm_pos": round(float(norm_pos), 4)})
                continue
            if gen != self._control_gen:
                continue
            try:
                if kind == "enter":
                    entry_edge, norm_pos = args
                    ok = self._send_tcp(
                        MessageType.ENTER_SCREEN,
                        {"edge": entry_edge, "norm_pos": round(float(norm_pos), 4)},
                    )
                    if gen != self._control_gen:
                        self._send_tcp(MessageType.RELEASE_ALL_KEYS, {})
                        self._send_tcp(MessageType.PANIC_RELEASE, {"reason": "cancelled_enter"})
                    elif not ok:
                        self._release_controlling_server("메인 PC 전환 실패", notify_server=False)
                elif kind == "mouse":
                    ev_type, btn, dx, dy = args
                    if ev_type in (MouseEventType.BUTTON_DOWN, MouseEventType.BUTTON_UP):
                        self._send_tcp(
                            MessageType.MOUSE_BUTTON,
                            {"button": int(btn), "is_down": ev_type == MouseEventType.BUTTON_DOWN},
                        )
                    else:
                        sock = self._udp_sock
                        mac_key = self._c2s_udp_mac_key
                        srv_ip = self._connected_server_ip
                        srv_port = self._server_udp_port
                        if sock is not None and mac_key and srv_ip and srv_port:
                            self._c2s_mouse_seq = (self._c2s_mouse_seq + 1) & 0xFFFFFFFF
                            pkt = pack_authenticated_mouse_packet(
                                ev_type, btn, dx, dy, self._c2s_mouse_seq, self._session_tag, mac_key
                            )
                            try:
                                sock.sendto(pkt, (srv_ip, srv_port))
                            except OSError:
                                pass
                elif kind == "key":
                    vk, scan, is_down, is_ext = args
                    self._send_tcp(
                        MessageType.KEY_EVENT,
                        {
                            "vk_code": int(vk),
                            "scan_code": int(scan),
                            "is_down": bool(is_down),
                            "is_extended": bool(is_ext),
                        },
                    )
            except Exception as exc:
                logger.debug("Client dispatch error (%s): %s", kind, exc)

    def _on_local_clipboard_change(self, text: str) -> None:
        if self._connected and self.settings.clipboard_sync_enabled:
            sanitized = sanitize_clipboard_text(text, self.settings.clipboard_max_bytes)
            if sanitized is None:
                return
            self._send_tcp(
                MessageType.CLIPBOARD_TEXT,
                {"text": sanitized, "origin_id": self.settings.device_id, "timestamp": time.time()},
            )

    def rediscover_paired_server(self, timeout: float = 1.8) -> Optional[DiscoveredServer]:
        """Re-scan LAN and update server IP ONLY if discovered server matches saved server_id (#8)."""
        cred = self.cred_store.get()
        if not cred.server_id:
            return None
        servers = self._discover_fn(self.settings.discovery_port, timeout)
        matched = next((s for s in servers if s.server_id == cred.server_id), None)
        if matched is None:
            return None
        with self._lock:
            self._target_ip = matched.ip
            self._target_port = matched.control_port
        if cred.server_ip != matched.ip or cred.control_port != matched.control_port:
            cred.server_ip = matched.ip
            cred.control_port = matched.control_port
            cred.server_name = matched.server_name or cred.server_name
            self.cred_store.save(cred)
            logger.info("Updated paired server IP via LAN discovery: %s:%d", matched.ip, matched.control_port)
        return matched

    def _connection_supervisor(self) -> None:
        backoff = RECONNECT_BASE_DELAY_SEC
        consecutive_failures = 0

        while self._running:
            cred = self.cred_store.get()
            target_ip = self._target_ip or cred.server_ip
            target_port = self._target_port or cred.control_port or CONTROL_PORT

            if not target_ip:
                self._set_status("searching", "LAN에서 CrossFlow 서버 자동 탐색 중...")
                servers = self._discover_fn(self.settings.discovery_port, 1.8)
                if servers:
                    if cred.server_id:
                        chosen = next((s for s in servers if s.server_id == cred.server_id), None)
                    else:
                        chosen = servers[0]
                    if chosen is not None:
                        target_ip = chosen.ip
                        target_port = chosen.control_port
                        self._target_ip = target_ip
                        self._target_port = target_port
                    else:
                        self._set_status("disconnected", "페어링된 서버를 찾지 못했습니다. (재탐색 중)")
                        self._wake_event.wait(timeout=backoff)
                        self._wake_event.clear()
                        backoff = min(backoff * 1.5, RECONNECT_MAX_DELAY_SEC)
                        continue
                else:
                    self._set_status("disconnected", "서버를 찾지 못했습니다. (자동 재탐색 중)")
                    self._wake_event.wait(timeout=backoff)
                    self._wake_event.clear()
                    backoff = min(backoff * 1.5, RECONNECT_MAX_DELAY_SEC)
                    continue

            if not cred.psk:
                self._set_status("pairing_required", f"서버 발견 ({target_ip}) - 6자리 PIN 페어링 필요")
                if self.on_pairing_needed:
                    try:
                        self.on_pairing_needed(
                            target_ip,
                            cred.server_name or target_ip,
                            target_port,
                            "최초 기기 등록이 필요합니다.",
                        )
                    except Exception:
                        pass
                self._wake_event.wait(timeout=5.0)
                self._wake_event.clear()
                continue

            ok, need_pair, reason = self._run_single_session(target_ip, target_port, cred)
            self.injector.leave_screen()
            self._close_tcp()

            if not self._running:
                break

            if ok:
                backoff = RECONNECT_BASE_DELAY_SEC
                consecutive_failures = 0
            elif need_pair:
                consecutive_failures = 0
                self._set_status("pairing_required", reason)
                if self.on_pairing_needed:
                    try:
                        self.on_pairing_needed(target_ip, cred.server_name or target_ip, target_port, reason)
                    except Exception:
                        pass
                self._wake_event.wait(timeout=6.0)
                self._wake_event.clear()
                continue
            else:
                consecutive_failures += 1
                if consecutive_failures >= 2 and cred.server_id:
                    self._set_status("searching", "서버 IP 변경 확인을 위해 LAN 재탐색 중...")
                    matched = self.rediscover_paired_server(timeout=1.5)
                    if matched is not None:
                        consecutive_failures = 0
                        backoff = RECONNECT_BASE_DELAY_SEC
                        continue

                self._set_status("reconnecting", f"{reason} ({backoff:.0f}초 후 재연결)")
                self._wake_event.wait(timeout=backoff)
                self._wake_event.clear()
                backoff = min(backoff * 1.6, RECONNECT_MAX_DELAY_SEC)

    def _run_single_session(
        self,
        server_ip: str,
        control_port: int,
        cred: ClientCredential,
    ) -> tuple[bool, bool, str]:
        self._set_status("connecting", f"{server_ip}:{control_port} 연결 중...")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(SOCKET_CONNECT_TIMEOUT_SEC)
        try:
            sock.connect((server_ip, int(control_port)))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            peer_ip = sock.getpeername()[0]
            reader = TcpMessageReader(sock)

            challenge = reader.recv_message()
            if not challenge or challenge.get("type") != MessageType.AUTH_CHALLENGE:
                return False, False, "서버 핸드셰이크 실패"

            cp = challenge.get("payload", {})
            server_nonce = str(cp.get("nonce", "")).strip()
            server_ephem_pub = str(cp.get("server_ephem_pub", "")).strip()
            server_id = str(cp.get("server_id", "")).strip()
            server_name = str(cp.get("server_name", server_ip))

            if not server_nonce or not server_ephem_pub:
                return False, False, "서버가 보안 프로토콜(v2)을 지원하지 않습니다."
            if cred.server_id and server_id != cred.server_id:
                return False, False, "페어링된 서버 ID와 일치하지 않습니다."

            client_ephem_priv, client_ephem_pub = generate_ephemeral_keypair()
            client_nonce = generate_nonce()
            sw, sh, dpi = self.injector.get_primary_screen_meta()
            sig = compute_mutual_client_hmac(
                cred.psk,
                server_nonce,
                client_nonce,
                server_ephem_pub,
                client_ephem_pub,
                self.settings.device_id,
            )

            send_tcp_message(
                sock,
                MessageType.AUTH_RESPONSE,
                {
                    "device_id": self.settings.device_id,
                    "device_name": self.settings.device_name,
                    "device_type": "windows",
                    "client_nonce": client_nonce,
                    "client_ephem_pub": client_ephem_pub,
                    "nonce_hmac": sig,
                    "udp_port": self._udp_port,
                    "screen_width": sw,
                    "screen_height": sh,
                    "dpi_scale": dpi,
                },
            )

            auth_res = reader.recv_message()
            if not auth_res or auth_res.get("type") != MessageType.AUTH_RESULT:
                return False, False, "인증 응답 수신 실패"

            ap = auth_res.get("payload", {})
            if not ap.get("accepted"):
                return False, bool(ap.get("need_pairing", False)), str(ap.get("reason", "인증 거부"))

            # CRITICAL (#14): Verify server proves knowledge of PSK via mutual server_hmac!
            expected_server_hmac = compute_mutual_server_hmac(
                cred.psk,
                server_nonce,
                client_nonce,
                server_ephem_pub,
                client_ephem_pub,
                server_id,
                self.settings.device_id,
            )
            if not verify_hex_digest(expected_server_hmac, str(ap.get("server_hmac", ""))):
                logger.warning("Server mutual authentication failed for %s! Rejecting fake server.", peer_ip)
                return False, False, "서버 상호 인증 실패 (위조된 서버 의심)"

            shared_secret = compute_x25519_shared_secret(client_ephem_priv, server_ephem_pub)
            keys = derive_session_keys(shared_secret, cred.psk, server_nonce, client_nonce, self.settings.device_id)
            cipher = SessionCipher(send_key=keys.c2s_tcp_key, recv_key=keys.s2c_tcp_key, is_server=False)
            reader.set_cipher(cipher)

            with self._lock:
                self._tcp_sock = sock
                self._tcp_cipher = cipher
                self._udp_mac_key = keys.udp_mac_key
                self._c2s_udp_mac_key = keys.c2s_udp_mac_key
                self._server_udp_port = int(ap.get("server_udp_port", self.settings.mouse_port))
                self._connected_server_ip = peer_ip
                self._connected = True
                self._session_tag = int(ap.get("session_tag", 0))
                self._last_mouse_seq = -1
                self._c2s_mouse_seq = 0
                self._last_pong_ts = time.monotonic()

            self._set_status("connected", f"보안 연결됨: {server_name} ({server_ip})")
            logger.info("Connected to CrossFlow server %s (%s) with AES-256-GCM + UDP MAC", server_name, server_ip)

            hb_stop = threading.Event()
            hb_thread = threading.Thread(target=self._heartbeat_loop, args=(hb_stop,), daemon=True)
            hb_thread.start()

            sock.settimeout(1.0)
            try:
                while self._running and self._connected:
                    try:
                        msg = reader.recv_message()
                    except socket.timeout:
                        if time.monotonic() - self._last_pong_ts > max(2.5, self.settings.heartbeat_timeout_sec * 1.5):
                            return True, False, "서버 하트비트 응답 없음"
                        continue
                    if msg is None:
                        return True, False, "서버 연결 종료"
                    self._handle_server_message(msg)
            finally:
                hb_stop.set()
                hb_thread.join(timeout=1.0)

            return True, False, "연결 종료"
        except Exception as exc:
            return False, False, f"연결 오류: {exc}"
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _heartbeat_loop(self, stop_event: threading.Event) -> None:
        while not stop_event.wait(HEARTBEAT_INTERVAL_SEC):
            if not self._connected:
                break
            if not self._send_tcp(MessageType.HEARTBEAT, {"ts": time.time()}):
                break

    def _handle_server_message(self, msg: dict[str, Any]) -> None:
        mtype = msg.get("type")
        payload = msg.get("payload", {})
        self._last_pong_ts = time.monotonic()

        if mtype == MessageType.HEARTBEAT_ACK:
            return
        elif mtype == MessageType.PEER_EDGE_INFO:
            edge = payload.get("edge")
            if payload.get("server_udp_port"):
                self._server_udp_port = int(payload["server_udp_port"])
            self._peer_edge_detector.update_options(
                enable_corner_deadzone=bool(payload.get("enable_corner_deadzone", self.settings.enable_corner_deadzone)),
                corner_deadzone_px=int(payload.get("corner_deadzone_px", self.settings.corner_deadzone_px)),
                edge_dwell_ms=int(payload.get("edge_dwell_ms", self.settings.edge_dwell_ms)),
            )
            if "mouse_sensitivity" in payload:
                self.input_hook.set_mouse_sensitivity(float(payload["mouse_sensitivity"]))
            if "panic_hotkey" in payload:
                self.input_hook.set_panic_hotkey(str(payload["panic_hotkey"]))
            self._rebuild_peer_edge_detector(str(edge) if edge else None)
            logger.info("Bidirectional peer edge synced from server: edge=%s, udp_port=%d", edge, self._server_udp_port)
        elif mtype == MessageType.ENTER_SCREEN:
            if self._controlling_server:
                self._release_controlling_server("메인 PC 우선 전환", notify_server=False)
            edge = str(payload.get("edge", "left"))
            norm_pos = float(payload.get("norm_pos", 0.5))
            self._server_physical_anchor = None
            self._server_control_started_at = time.monotonic()
            self.injector.enter_screen(edge, norm_pos)
            self._set_status("controlling", "메인 PC에서 제어 중")
        elif mtype == MessageType.LEAVE_SCREEN:
            if self._controlling_server:
                return_edge = str(payload.get("edge", "right"))
                norm_pos = float(payload.get("norm_pos", 0.5))
                rx, ry = self._peer_edge_detector.map_return_point("server_peer", return_edge, norm_pos, inset_px=10)
                self._release_controlling_server("메인 PC에서 복귀", notify_server=False, restore_pos=(rx, ry))
        elif mtype == MessageType.PANIC_RELEASE:
            if self._controlling_server:
                self._release_controlling_server(str(payload.get("reason", "서버 제어 해제")), notify_server=False)
            self._server_physical_anchor = None
            self.injector.leave_screen()
            self._set_status("connected", "보안 연결됨 (대기)")
        elif mtype == MessageType.RELEASE_ALL_KEYS:
            self.injector.release_all_inputs()
        elif mtype == MessageType.MOUSE_BUTTON:
            try:
                btn = MouseButton(int(payload.get("button", 0)))
            except ValueError:
                return
            self.injector.inject_mouse_button(btn, bool(payload.get("is_down", False)))
        elif mtype == MessageType.KEY_EVENT:
            self.injector.inject_key(
                vk_code=int(payload.get("vk_code", 0)),
                scan_code=int(payload.get("scan_code", 0)),
                is_down=bool(payload.get("is_down", False)),
                is_extended=bool(payload.get("is_extended", False)),
            )
        elif mtype == MessageType.CLIPBOARD_TEXT:
            text = payload.get("text")
            if isinstance(text, str) and self.settings.clipboard_sync_enabled:
                self.clipboard.apply_remote_text(text)

    def _udp_mouse_loop(self) -> None:
        consecutive_errors = 0
        while self._running:
            sock = self._udp_sock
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
                logger.warning("Client UDP mouse recvfrom transient error: %s", exc)
                if consecutive_errors >= 3:
                    time.sleep(0.05)
                continue

            if not self._connected:
                continue

            # 1) Verify sender IP matches authenticated TCP server IP (#15)
            expected_ip = self._connected_server_ip
            if not expected_ip or addr[0] != expected_ip:
                continue

            # 2) Verify 8-byte session-keyed HMAC-SHA256 MAC BEFORE touching _last_mouse_seq (#15)
            mac_key = self._udp_mac_key
            if not mac_key or len(data) != AUTHENTICATED_MOUSE_PACKET_SIZE:
                continue
            try:
                pkt = unpack_authenticated_mouse_packet(data, mac_key)
            except Exception:
                continue

            if self._session_tag and pkt.session_tag != self._session_tag:
                continue
            if not is_seq_newer(pkt.seq, self._last_mouse_seq):
                continue
            # 3) Update sequence number ONLY after IP + cryptographic MAC verification succeeded
            self._last_mouse_seq = pkt.seq

            returned = self.injector.inject_mouse(pkt)
            if returned is not None:
                return_edge, norm_pos = returned
                self._send_tcp(
                    MessageType.LEAVE_SCREEN,
                    {"edge": return_edge, "norm_pos": round(norm_pos, 4)},
                )
                self._set_status("connected", "보안 연결됨 (메인 PC로 복귀)")
