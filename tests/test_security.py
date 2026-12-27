"""Security tests for Issue #1 Priority 3 (#13 encryption, #14 mutual auth, #15 UDP MAC & IP check)."""

from __future__ import annotations

import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from client_windows.net_client import (
    ClientCredential,
    ClientCredentialStore,
    CrossFlowNetClient,
)
from server_windows.net_server import CrossFlowNetServer
from shared.config import AppSettings
from shared.crypto_auth import (
    PairingManager,
    SessionCipher,
    generate_ephemeral_keypair,
    generate_nonce,
)
from shared.device_store import DeviceStore, TopologyStore
from shared.protocol import (
    AUTHENTICATED_MOUSE_PACKET_SIZE,
    MessageType,
    MouseButton,
    MouseEventType,
    ProtocolError,
    TcpMessageReader,
    encode_tcp_message,
    pack_authenticated_mouse_packet,
    send_tcp_message,
    unpack_authenticated_mouse_packet,
)


def _free_tcp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestSecurityV2(unittest.TestCase):
    # ------------------------------------------------------------------
    # #13: Plaintext PIN, PSK, keystrokes, and clipboard NEVER appear on wire
    # ------------------------------------------------------------------
    def test_13_no_plaintext_pin_or_psk_during_pairing_and_encrypted_tcp(self) -> None:
        # 1) Verify AES-256-GCM TCP framing hides plaintext & detects tampering/reordering
        s2c = b"A" * 32
        c2s = b"B" * 32
        srv_cipher = SessionCipher(send_key=s2c, recv_key=c2s, is_server=True)
        cli_cipher = SessionCipher(send_key=c2s, recv_key=s2c, is_server=False)

        secret_clipboard = "SUPER_SECRET_PASSWORD_991122"
        wire = encode_tcp_message(MessageType.CLIPBOARD_TEXT, {"text": secret_clipboard}, cipher=srv_cipher)
        self.assertNotIn(secret_clipboard.encode("utf-8"), wire)
        self.assertNotIn(b"clipboard_text", wire)

        s1, s2 = socket.socketpair()
        try:
            s1.sendall(wire)
            reader = TcpMessageReader(s2, cipher=cli_cipher)
            decoded = reader.recv_message()
            self.assertIsNotNone(decoded)
            assert decoded is not None
            self.assertEqual(decoded["payload"]["text"], secret_clipboard)

            # Tampered ciphertext must fail authentication
            tampered = bytearray(encode_tcp_message(MessageType.KEY_EVENT, {"vk_code": 65}, cipher=srv_cipher))
            tampered[-1] ^= 0xFF
            s1.sendall(bytes(tampered))
            with self.assertRaises(ProtocolError):
                reader.recv_message()
        finally:
            s1.close()
            s2.close()

        # 2) MitM passive tap on real pairing handshake: verify neither PIN nor PSK appears on wire
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ctrl_port = _free_tcp_port()
            disc_port = _free_udp_port()
            mouse_port = _free_udp_port()

            srv_settings = AppSettings(
                device_id="srv-sec-1",
                device_name="SecServer",
                discovery_port=disc_port,
                control_port=ctrl_port,
                mouse_port=mouse_port,
            )
            dev_store = DeviceStore(tmp_dir / "devices.json")
            topo_store = TopologyStore(tmp_dir / "topology.json")
            pm = PairingManager(ttl_seconds=30.0)
            server = CrossFlowNetServer(srv_settings, dev_store, topo_store, pm)
            server.start()

            # Start transparent TCP proxy capturing all wire bytes
            proxy_port = _free_tcp_port()
            wire_transcript = bytearray()
            proxy_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            proxy_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            proxy_srv.bind(("127.0.0.1", proxy_port))
            proxy_srv.listen(2)

            def _proxy_once() -> None:
                c_sock, _ = proxy_srv.accept()
                s_sock = socket.create_connection(("127.0.0.1", ctrl_port))

                def pipe(src: socket.socket, dst: socket.socket) -> None:
                    try:
                        while True:
                            chunk = src.recv(4096)
                            if not chunk:
                                break
                            wire_transcript.extend(chunk)
                            dst.sendall(chunk)
                    except Exception:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except Exception:
                            pass

                t1 = threading.Thread(target=pipe, args=(c_sock, s_sock), daemon=True)
                t2 = threading.Thread(target=pipe, args=(s_sock, c_sock), daemon=True)
                t1.start()
                t2.start()
                t1.join(timeout=3.0)
                t2.join(timeout=3.0)
                c_sock.close()
                s_sock.close()

            pt = threading.Thread(target=_proxy_once, daemon=True)
            pt.start()

            try:
                cli_settings = AppSettings(
                    device_id="cli-sec-1",
                    device_name="SecClient",
                    discovery_port=disc_port,
                    control_port=proxy_port,
                    mouse_port=_free_udp_port(),
                )
                cred_store = ClientCredentialStore(tmp_dir / "client_auth.json")
                client = CrossFlowNetClient(cli_settings, cred_store=cred_store)

                state = pm.start_pairing()
                ok, msg = client.pair_with_server("127.0.0.1", proxy_port, state.pin)
                self.assertTrue(ok, msg)
                pt.join(timeout=2.0)

                psk = cred_store.get().psk
                self.assertTrue(len(psk) >= 32)
                # Neither the 6-digit PIN nor the issued PSK may appear in plaintext on the wire!
                self.assertNotIn(state.pin.encode("utf-8"), bytes(wire_transcript))
                self.assertNotIn(psk.encode("utf-8"), bytes(wire_transcript))
                self.assertNotIn(b'"pin":', bytes(wire_transcript))
                self.assertNotIn(b'"psk":', bytes(wire_transcript))
            finally:
                proxy_srv.close()
                server.stop()

    # ------------------------------------------------------------------
    # #14: Fake server without PSK is rejected by client mutual authentication
    # ------------------------------------------------------------------
    def test_14_client_rejects_fake_server_without_psk(self) -> None:
        fake_port = _free_tcp_port()
        fake_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        fake_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        fake_srv.bind(("127.0.0.1", fake_port))
        fake_srv.listen(1)

        def _run_fake_server() -> None:
            conn, _ = fake_srv.accept()
            try:
                _priv, pub_hex = generate_ephemeral_keypair()
                send_tcp_message(
                    conn,
                    MessageType.AUTH_CHALLENGE,
                    {
                        "protocol_version": 2,
                        "nonce": generate_nonce(),
                        "server_id": "real-srv-1",
                        "server_name": "ImpostorServer",
                        "server_ephem_pub": pub_hex,
                    },
                )
                reader = TcpMessageReader(conn)
                _resp = reader.recv_message()
                # Attacker does NOT know PSK, sends accepted=True with bogus server_hmac
                send_tcp_message(
                    conn,
                    MessageType.AUTH_RESULT,
                    {
                        "accepted": True,
                        "reason": "인증 성공",
                        "server_hmac": "0" * 64,
                        "session_tag": 1,
                        "udp_port": 45102,
                    },
                )
            finally:
                conn.close()

        ft = threading.Thread(target=_run_fake_server, daemon=True)
        ft.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                cred_store = ClientCredentialStore(Path(tmp) / "auth.json")
                cred = ClientCredential(
                    server_id="real-srv-1",
                    server_name="RealServer",
                    server_ip="127.0.0.1",
                    control_port=fake_port,
                    psk="real-secret-psk-1234567890abcdef",
                )
                cred_store.save(cred)
                client = CrossFlowNetClient(
                    settings=AppSettings(device_id="cli-1", mouse_port=_free_udp_port()),
                    cred_store=cred_store,
                )
                client._bind_udp_socket()
                ok, need_pair, reason = client._run_single_session("127.0.0.1", fake_port, cred)
                self.assertFalse(ok)
                self.assertFalse(need_pair)
                self.assertIn("상호 인증", reason)
                self.assertFalse(client.is_connected)
        finally:
            fake_srv.close()
            ft.join(timeout=2.0)

    # ------------------------------------------------------------------
    # #15: Spoofed IP and tampered UDP packets are dropped WITHOUT poisoning seq
    # ------------------------------------------------------------------
    def test_15_udp_rejects_spoofed_ip_and_bad_mac_without_poisoning_seq(self) -> None:
        real_key = b"R" * 32
        fake_key = b"F" * 32

        # Direct packet MAC verification test
        good = pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 5, 5, 1, 9, real_key)
        self.assertEqual(len(good), AUTHENTICATED_MOUSE_PACKET_SIZE)
        self.assertEqual(unpack_authenticated_mouse_packet(good, real_key).seq, 1)
        with self.assertRaises(ProtocolError):
            unpack_authenticated_mouse_packet(good, fake_key)

        injected_moves: list[tuple[int, int, int]] = []
        done = threading.Event()

        class _AttackedUdpSocket:
            def __init__(self) -> None:
                self._pkts = [
                    # 1) Valid MAC but wrong sender IP -> MUST drop, must NOT poison seq=9999!
                    (
                        pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 99, 99, 9999, 9, real_key),
                        ("192.168.0.250", 45102),
                    ),
                    # 2) Right IP but wrong MAC (forged seq=50000) -> MUST drop, must NOT poison seq!
                    (
                        pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 88, 88, 50000, 9, fake_key),
                        ("127.0.0.1", 45102),
                    ),
                    # 3) Legitimate packets seq=1..20 from real server IP -> ALL 20 MUST pass!
                    *[
                        (
                            pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, i, 0, i, 9, real_key),
                            ("127.0.0.1", 45102),
                        )
                        for i in range(1, 21)
                    ],
                ]
                self._idx = 0
                self._closed = False

            def fileno(self) -> int:
                return -1 if self._closed else 55

            def recvfrom(self, _bufsize: int):
                if self._idx < len(self._pkts):
                    item = self._pkts[self._idx]
                    self._idx += 1
                    return item
                done.set()
                raise socket.timeout()

            def close(self) -> None:
                self._closed = True

        with tempfile.TemporaryDirectory() as tmp:
            cli = CrossFlowNetClient(
                settings=AppSettings(device_id="cli-1"),
                cred_store=ClientCredentialStore(Path(tmp) / "auth.json"),
            )
            cli._running = True
            cli._connected = True
            cli._session_tag = 9
            cli._udp_mac_key = real_key
            cli._connected_server_ip = "127.0.0.1"
            cli._udp_sock = _AttackedUdpSocket()  # type: ignore[assignment]
            cli.injector.inject_mouse = lambda pkt: (injected_moves.append((pkt.seq, pkt.dx, pkt.dy)), None)[1]  # type: ignore[method-assign]

            t = threading.Thread(target=cli._udp_mouse_loop, daemon=True)
            t.start()
            self.assertTrue(done.wait(timeout=2.0))
            cli._running = False
            t.join(timeout=1.5)

        # Spoofed packets were blocked AND all 20 legitimate packets passed cleanly!
        self.assertEqual(len(injected_moves), 20)
        self.assertEqual([m[0] for m in injected_moves], list(range(1, 21)))

    def test_16_end_to_end_v2_encrypted_session_and_udp_mouse(self) -> None:
        """Full live loopback: PIN pairing -> mutual auth -> AES-GCM TCP -> 19B HMAC UDP mouse."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ctrl_port = _free_tcp_port()
            disc_port = _free_udp_port()
            srv_mouse_port = _free_udp_port()
            cli_mouse_port = _free_udp_port()

            srv_settings = AppSettings(
                device_id="srv-e2e-1",
                device_name="E2EServer",
                discovery_port=disc_port,
                control_port=ctrl_port,
                mouse_port=srv_mouse_port,
            )
            dev_store = DeviceStore(tmp_dir / "devices.json")
            topo_store = TopologyStore(tmp_dir / "topology.json")
            pm = PairingManager(ttl_seconds=30.0)
            server = CrossFlowNetServer(srv_settings, dev_store, topo_store, pm)
            server.start()

            cli_settings = AppSettings(
                device_id="cli-e2e-1",
                device_name="E2EClient",
                discovery_port=disc_port,
                control_port=ctrl_port,
                mouse_port=cli_mouse_port,
            )
            cred_store = ClientCredentialStore(tmp_dir / "client_auth.json")
            client = CrossFlowNetClient(cli_settings, cred_store=cred_store)

            got_key = threading.Event()
            got_move = threading.Event()
            got_clip = threading.Event()
            seen_keys: list[int] = []
            seen_moves: list[tuple[int, int]] = []
            seen_clips: list[str] = []

            client.injector.inject_key = lambda vk_code, scan_code, is_down, is_extended: (seen_keys.append(vk_code), got_key.set())[1]  # type: ignore[method-assign]
            client.injector.inject_mouse = lambda pkt: (seen_moves.append((pkt.dx, pkt.dy)), got_move.set(), None)[2]  # type: ignore[method-assign]
            client.clipboard.apply_remote_text = lambda txt: (seen_clips.append(txt), got_clip.set(), True)[2]  # type: ignore[method-assign]

            try:
                # 1) Encrypted PIN pairing
                state = pm.start_pairing()
                ok, msg = client.pair_with_server("127.0.0.1", ctrl_port, state.pin)
                self.assertTrue(ok, msg)

                # 2) Start client -> connects via mutual auth + AES-256-GCM + UDP MAC
                client.start(server_ip="127.0.0.1", control_port=ctrl_port)
                deadline = time.monotonic() + 3.0
                while not (client.is_connected and server.is_device_connected("cli-e2e-1")) and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(client.is_connected)
                self.assertTrue(server.is_device_connected("cli-e2e-1"))

                # 3) Server sends encrypted ENTER_SCREEN, KEY_EVENT, CLIPBOARD_TEXT, and 19B HMAC UDP mouse
                self.assertTrue(server.send_enter_screen("cli-e2e-1", "left", 0.5))
                server.send_key_to_active(0x41, 0x1E, True, False)
                server.broadcast_clipboard("encrypted-hello-world")
                server.send_mouse_to_active(MouseEventType.MOVE, MouseButton.NONE, 17, -9)

                self.assertTrue(got_key.wait(timeout=2.0))
                self.assertTrue(got_clip.wait(timeout=2.0))
                self.assertTrue(got_move.wait(timeout=2.0))
                self.assertEqual(seen_keys, [0x41])
                self.assertEqual(seen_clips, ["encrypted-hello-world"])
                self.assertEqual(seen_moves, [(17, -9)])
            finally:
                client.stop()
                server.stop()


if __name__ == "__main__":
    unittest.main()
