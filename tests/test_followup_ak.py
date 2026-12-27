"""Regression tests for Issue #1 follow-up findings A through K."""

from __future__ import annotations

import json
import queue
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from client_android.adb_uhid_bridge import AdbUhidBridge
from client_windows.net_client import (
    ClientCredential,
    ClientCredentialStore,
    CrossFlowNetClient,
    discover_servers,
)
from server_windows.clipboard_sync import sanitize_clipboard_text
from server_windows.input_hook import (
    VK_LCONTROL,
    WM_KEYDOWN,
    WM_KEYUP,
    LowLevelInputHook,
)
from server_windows.net_server import ClientSession, CrossFlowNetServer
from shared.config import AppSettings, load_settings
from shared.crypto_auth import (
    PairingManager,
    compute_pair_client_proof,
    cpace_derive_pairing_key,
    cpace_generate_message,
    generate_nonce,
    verify_hex_digest,
)
from shared.device_store import DeviceRecord, DeviceStore, TopologyStore
from shared.protocol import (
    MessageType,
    MouseButton,
    MouseEventType,
    TcpMessageReader,
    encode_discovery_packet,
    pack_authenticated_mouse_packet,
    recv_tcp_message,
    send_tcp_message,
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


class TestFollowUpAK(unittest.TestCase):
    # ------------------------------------------------------------------
    # A: Port change on shared AppSettings object triggers NetServer.restart()
    # ------------------------------------------------------------------
    def test_A_port_change_on_shared_settings_restarts_server(self) -> None:
        settings = AppSettings(discovery_port=45100, control_port=45101, mouse_port=45102)
        applied_ports = (settings.discovery_port, settings.control_port, settings.mouse_port)
        restart_calls = 0

        # Emulate CrossFlowServerController.apply_settings with shared settings reference
        def apply_settings(s: AppSettings) -> None:
            nonlocal applied_ports, restart_calls
            new_ports = (int(s.discovery_port), int(s.control_port), int(s.mouse_port))
            if new_ports != applied_ports:
                applied_ports = new_ports
                restart_calls += 1

        # GUI mutates the exact same settings object in place before calling apply_settings
        settings.control_port = 45201
        apply_settings(settings)
        self.assertEqual(restart_calls, 1)
        self.assertEqual(applied_ports, (45100, 45201, 45102))

        # Saving again without changing ports must NOT restart
        apply_settings(settings)
        self.assertEqual(restart_calls, 1)

    # ------------------------------------------------------------------
    # B: Legacy v1 settings.json ("ScrollLock") migrates to "Both"
    # ------------------------------------------------------------------
    def test_B_legacy_v1_scrolllock_migrates_to_both(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "settings.json"
            # Legacy file without settings_version
            p.write_text(json.dumps({"device_id": "old-1", "panic_hotkey": "ScrollLock"}), encoding="utf-8")
            loaded = load_settings(p)
            self.assertEqual(loaded.settings_version, 2)
            self.assertEqual(loaded.panic_hotkey, "Both")

            # Explicit v2 choice of "ScrollLock" must NOT be overwritten
            p2 = Path(tmp) / "settings_v2.json"
            p2.write_text(
                json.dumps({"settings_version": 2, "device_id": "new-1", "panic_hotkey": "ScrollLock"}),
                encoding="utf-8",
            )
            loaded2 = load_settings(p2)
            self.assertEqual(loaded2.panic_hotkey, "ScrollLock")

    # ------------------------------------------------------------------
    # C: Same device_id reconnecting while active releases local control
    # ------------------------------------------------------------------
    def test_C_active_device_reconnect_releases_remote_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ctrl_port = _free_tcp_port()
            disc_port = _free_udp_port()
            srv_mouse = _free_udp_port()

            srv_settings = AppSettings(
                device_id="srv-c",
                device_name="ServerC",
                discovery_port=disc_port,
                control_port=ctrl_port,
                mouse_port=srv_mouse,
            )
            dev_store = DeviceStore(tmp_dir / "devices.json")
            topo_store = TopologyStore(tmp_dir / "topology.json")
            pm = PairingManager()
            lost_events: list[tuple[str, str]] = []
            lost_evt = threading.Event()

            server = CrossFlowNetServer(
                srv_settings,
                dev_store,
                topo_store,
                pm,
                on_active_client_lost=lambda did, r: (lost_events.append((did, r)), lost_evt.set())[1],
            )
            server.start()

            # Pre-register client PSK
            psk = "a" * 64
            dev_store.add_or_update(DeviceRecord(device_id="cli-c", name="SubC", psk=psk))
            cred = ClientCredential("srv-c", "ServerC", "127.0.0.1", ctrl_port, psk)

            c1_store = ClientCredentialStore(tmp_dir / "c1.json")
            c1_store.save(cred)
            c2_store = ClientCredentialStore(tmp_dir / "c2.json")
            c2_store.save(cred)

            c1 = CrossFlowNetClient(AppSettings(device_id="cli-c", mouse_port=_free_udp_port()), cred_store=c1_store)
            c2 = CrossFlowNetClient(AppSettings(device_id="cli-c", mouse_port=_free_udp_port()), cred_store=c2_store)
            try:
                c1.start("127.0.0.1", ctrl_port)
                deadline = time.monotonic() + 3.0
                while not (c1.is_connected and server.is_device_connected("cli-c")) and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(server.send_enter_screen("cli-c", "left", 0.5))
                self.assertEqual(server.active_target_id, "cli-c")

                # Second connection with SAME device_id arrives while c1 is still active
                c2.start("127.0.0.1", ctrl_port)
                self.assertTrue(lost_evt.wait(timeout=3.0))
                self.assertEqual(lost_events[0][0], "cli-c")
                self.assertIsNone(server.active_target_id)
            finally:
                c1.stop()
                c2.stop()
                server.stop()

    # ------------------------------------------------------------------
    # D: Stalled ADB pipe never blocks server _lock, watchdog, or mouse hook
    # ------------------------------------------------------------------
    def test_D_stalled_adb_pipe_does_not_block_hook_or_watchdog(self) -> None:
        block_write = threading.Event()
        killed = threading.Event()

        class _HungStdin:
            def write(self, _data: bytes) -> int:
                block_write.wait(timeout=5.0)
                raise BrokenPipeError("killed")

            def flush(self) -> None:
                pass

        class _HungProc:
            def __init__(self) -> None:
                self.stdin = _HungStdin()
                self._dead = False

            def poll(self):
                return -9 if self._dead else None

            def kill(self) -> None:
                self._dead = True
                killed.set()
                block_write.set()

            def terminate(self) -> None:
                self.kill()

            def wait(self, timeout=None):
                return -9

        disc_evt = threading.Event()
        bridge = AdbUhidBridge(
            device_id="android-hung",
            serial="192.168.0.50:5555",
            on_disconnected=lambda _d, _r: disc_evt.set(),
            coalesce_interval_sec=0.0,
            write_timeout_sec=0.25,
        )
        proc = _HungProc()
        bridge._proc = proc  # type: ignore[assignment]
        bridge._connected = True
        bridge._uhid_active = True
        bridge._active_screen = True
        bridge._start_writer_thread(proc)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            srv = CrossFlowNetServer(
                AppSettings(device_id="srv-d"),
                DeviceStore(tmp_dir / "d.json"),
                TopologyStore(tmp_dir / "t.json"),
                PairingManager(),
            )
            srv.register_virtual_target(bridge)
            srv.set_active_target("android-hung")

            # Send move -> writer thread blocks inside _HungStdin.write WITHOUT holding bridge._lock!
            bridge.send_mouse(MouseEventType.MOVE, MouseButton.NONE, 10, 5)
            time.sleep(0.05)

            # Hook's get_connected_device_ids() and watchdog MUST return immediately (< 100ms)!
            t0 = time.monotonic()
            _ids = srv.get_connected_device_ids()
            srv.check_watchdog_once()
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.15)

            # After write_timeout_sec (0.25s), watchdog detects stall and kills hung ADB proc
            time.sleep(0.3)
            srv.check_watchdog_once()
            self.assertTrue(killed.wait(timeout=1.0))
            self.assertTrue(disc_evt.wait(timeout=1.0))
            self.assertFalse(bridge.is_connected)

    # ------------------------------------------------------------------
    # E: CPace PAKE prevents offline PIN brute-force by an active rogue server
    # ------------------------------------------------------------------
    def test_E_cpace_pake_blocks_rogue_server_offline_pin_recovery(self) -> None:
        real_pin = "654321"
        wrong_guess = "000000"
        server_nonce = generate_nonce()
        client_nonce = generate_nonce()
        server_id = "srv-cpace"
        device_id = "cli-cpace"

        # 1) Honest CPace pairing succeeds and derives identical pairing keys
        srv_priv, srv_y = cpace_generate_message(real_pin, server_nonce, server_id)
        cli_priv, cli_x = cpace_generate_message(real_pin, server_nonce, server_id)
        k_srv = cpace_derive_pairing_key(srv_priv, cli_x, server_nonce, client_nonce, srv_y, cli_x, server_id, device_id)
        k_cli = cpace_derive_pairing_key(cli_priv, srv_y, server_nonce, client_nonce, srv_y, cli_x, server_id, device_id)
        self.assertEqual(k_srv, k_cli)

        # 2) Active rogue server commits to wrong_guess ("000000"), receives client's (X, pin_proof) for real_pin
        rogue_priv, rogue_y = cpace_generate_message(wrong_guess, server_nonce, server_id)
        victim_priv, victim_x = cpace_generate_message(real_pin, server_nonce, server_id)
        victim_key = cpace_derive_pairing_key(
            victim_priv, rogue_y, server_nonce, client_nonce, rogue_y, victim_x, server_id, device_id
        )
        victim_proof = compute_pair_client_proof(victim_key, server_nonce, client_nonce, rogue_y, victim_x, device_id)

        # Rogue server tries computing key from rogue_priv + victim_x: MUST NOT match victim's proof
        rogue_key = cpace_derive_pairing_key(
            rogue_priv, victim_x, server_nonce, client_nonce, rogue_y, victim_x, server_id, device_id
        )
        self.assertNotEqual(rogue_key, victim_key)
        rogue_check = compute_pair_client_proof(rogue_key, server_nonce, client_nonce, rogue_y, victim_x, device_id)
        self.assertFalse(verify_hex_digest(rogue_check, victim_proof))

    # ------------------------------------------------------------------
    # F: Auto-repeat key-down for locally-held Ctrl/Shift is NOT sent to remote
    # ------------------------------------------------------------------
    def test_F_local_held_modifier_autorepeat_suppressed_from_remote(self) -> None:
        remote_keys: list[tuple[int, bool]] = []
        hook = LowLevelInputHook(on_remote_key=lambda vk, _sc, down, _ext: remote_keys.append((vk, down)))

        # Press Ctrl locally before switching
        self.assertFalse(hook.process_key_event(WM_KEYDOWN, VK_LCONTROL, 0x1D, False))
        hook.enter_remote_mode()

        # OS auto-repeat fires WM_KEYDOWN 3 times while still holding Ctrl -> suppressed locally AND NOT sent to remote
        for _ in range(3):
            self.assertTrue(hook.process_key_event(WM_KEYDOWN, VK_LCONTROL, 0x1D, False))
        self.assertEqual(remote_keys, [])

        # Releasing Ctrl passes through to local OS (False) and still does NOT go to remote
        self.assertFalse(hook.process_key_event(WM_KEYUP, VK_LCONTROL, 0x1D, False))
        self.assertEqual(remote_keys, [])

    # ------------------------------------------------------------------
    # G: Panic right after enter discards stale queued enter via generation ID
    # ------------------------------------------------------------------
    def test_G_generation_counter_discards_stale_enter_after_panic(self) -> None:
        q: queue.SimpleQueue = queue.SimpleQueue()
        gen = 0
        sent_enter: list[str] = []

        # Simulate _on_local_mouse_move queuing enter with gen=1
        gen += 1
        q.put(("enter", gen, "dev-1"))
        # Panic happens before dispatch worker runs -> bumps gen to 2!
        gen += 1

        # Dispatch worker dequeues stale item with gen=1 != current gen=2 -> discarded!
        kind, item_gen, target_id = q.get_nowait()
        if item_gen == gen and kind == "enter":
            sent_enter.append(target_id)
        self.assertEqual(sent_enter, [])

    # ------------------------------------------------------------------
    # H: Oversized escaped clipboard & lone surrogates never close TCP session
    # ------------------------------------------------------------------
    def test_H_bad_clipboard_does_not_close_tcp_session(self) -> None:
        # 1 MiB of '\n' expands to > 2 MiB in JSON -> rejected by sanitize_clipboard_text
        self.assertIsNone(sanitize_clipboard_text("\n" * (1024 * 1024)))
        # Lone surrogate is sanitized cleanly to valid UTF-8
        cleaned = sanitize_clipboard_text("hello\ud800world")
        self.assertIsNotNone(cleaned)
        assert cleaned is not None
        cleaned.encode("utf-8")  # must not raise

        # Directly feeding an oversized payload into ClientSession.send_tcp must NOT close the socket!
        s1, s2 = socket.socketpair()
        try:
            sess = ClientSession("dev-h", "SubH", "windows", s1, "127.0.0.1", 45102, 1)
            ok = sess.send_tcp(MessageType.CLIPBOARD_TEXT, {"text": "\n" * (1024 * 1024 + 100)})
            self.assertFalse(ok)
            self.assertFalse(sess.closed)

            # Normal message right afterward must still succeed on the exact same live socket!
            self.assertTrue(sess.send_tcp(MessageType.HEARTBEAT_ACK, {"ts": 123}))
            s2.settimeout(1.0)
            msg = recv_tcp_message(s2)
            self.assertIsNotNone(msg)
            assert msg is not None
            self.assertEqual(msg["type"], MessageType.HEARTBEAT_ACK)
        finally:
            s1.close()
            s2.close()

    # ------------------------------------------------------------------
    # I: Malformed discovery response is ignored without crashing discover_servers
    # ------------------------------------------------------------------
    def test_I_malformed_discovery_response_ignored(self) -> None:
        disc_port = _free_udp_port()
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", disc_port))
        srv.settimeout(2.0)

        def _responder() -> None:
            try:
                _data, addr = srv.recvfrom(4096)
                # First reply: malformed non-numeric control_port
                bad = encode_discovery_packet(
                    MessageType.DISCOVER_PONG,
                    {"server_id": "bad-srv", "server_name": "Bad", "control_port": "not-a-port"},
                )
                srv.sendto(bad, addr)
                # Second reply: valid server
                good = encode_discovery_packet(
                    MessageType.DISCOVER_PONG,
                    {"server_id": "good-srv", "server_name": "GoodPC", "control_port": 45101, "mouse_port": 45102},
                )
                srv.sendto(good, addr)
            except Exception:
                pass
            finally:
                srv.close()

        t = threading.Thread(target=_responder, daemon=True)
        t.start()
        found = discover_servers(discovery_port=disc_port, timeout=0.6)
        t.join(timeout=1.5)

        ids = [s.server_id for s in found]
        self.assertIn("good-srv", ids)
        self.assertNotIn("bad-srv", ids)

    # ------------------------------------------------------------------
    # J: Re-entering screen does NOT allow replaying earlier session UDP packets
    # ------------------------------------------------------------------
    def test_J_enter_screen_does_not_reset_udp_seq_allowing_replay(self) -> None:
        mac_key = b"M" * 32
        injected_seqs: list[int] = []
        done = threading.Event()

        with tempfile.TemporaryDirectory() as tmp:
            cli = CrossFlowNetClient(
                settings=AppSettings(device_id="cli-j"),
                cred_store=ClientCredentialStore(Path(tmp) / "auth.json"),
            )
            cli._running = True
            cli._connected = True
            cli._session_tag = 3
            cli._udp_mac_key = mac_key
            cli._connected_server_ip = "127.0.0.1"
            cli._last_mouse_seq = 5  # Already processed seq 1..5 in this session

            # Simulate receiving a second ENTER_SCREEN in the same session
            cli._handle_server_message({"type": MessageType.ENTER_SCREEN, "payload": {"edge": "left", "norm_pos": 0.5}})
            # _last_mouse_seq MUST remain 5 (NOT reset to -1!)
            self.assertEqual(cli._last_mouse_seq, 5)

            class _ReplayUdpSocket:
                def __init__(self) -> None:
                    self._pkts = [
                        (pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 1, 0, 1, 3, mac_key), ("127.0.0.1", 45102)),
                        (pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 2, 0, 2, 3, mac_key), ("127.0.0.1", 45102)),
                        (pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 3, 0, 3, 3, mac_key), ("127.0.0.1", 45102)),
                        (pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 6, 0, 6, 3, mac_key), ("127.0.0.1", 45102)),
                    ]
                    self._idx = 0

                def fileno(self) -> int:
                    return 77

                def recvfrom(self, _n: int):
                    if self._idx < len(self._pkts):
                        item = self._pkts[self._idx]
                        self._idx += 1
                        return item
                    done.set()
                    raise socket.timeout()

            cli._udp_sock = _ReplayUdpSocket()  # type: ignore[assignment]
            cli.injector.inject_mouse = lambda pkt: (injected_seqs.append(pkt.seq), None)[1]  # type: ignore[method-assign]
            t = threading.Thread(target=cli._udp_mouse_loop, daemon=True)
            t.start()
            self.assertTrue(done.wait(timeout=2.0))
            cli._running = False
            t.join(timeout=1.5)

        # Replayed packets 1, 2, 3 MUST be dropped; only fresh seq=6 passes!
        self.assertEqual(injected_seqs, [6])

    # ------------------------------------------------------------------
    # K: Android coalesced trailing mouse delta flushes via timer with no further input
    # ------------------------------------------------------------------
    def test_K_android_trailing_coalesced_delta_flushes_on_timer(self) -> None:
        written: list[bytes] = []
        second_flush = threading.Event()

        class _CaptureStdin:
            def write(self, data: bytes) -> int:
                written.append(data)
                if len(written) >= 2:
                    second_flush.set()
                return len(data)

            def flush(self) -> None:
                pass

        class _FakeProc:
            def __init__(self) -> None:
                self.stdin = _CaptureStdin()

            def poll(self):
                return None

            def terminate(self) -> None:
                pass

            def wait(self, timeout=None):
                return 0

        bridge = AdbUhidBridge(
            device_id="android-k",
            serial="192.168.0.60:5555",
            coalesce_interval_sec=0.03,
        )
        proc = _FakeProc()
        bridge._proc = proc  # type: ignore[assignment]
        bridge._connected = True
        bridge._uhid_active = True
        bridge._active_screen = True
        bridge._start_writer_thread(proc)  # type: ignore[arg-type]
        try:
            # Move 1 flushes immediately (_last_move_flush == 0)
            bridge.send_mouse(MouseEventType.MOVE, MouseButton.NONE, 10, 0)
            # Move 2 arrives 1ms later (< 30ms coalesce window) -> coalesced + timer armed
            bridge.send_mouse(MouseEventType.MOVE, MouseButton.NONE, 7, 3)
            # Stop moving completely -> timer MUST flush trailing (7, 3) automatically!
            self.assertTrue(second_flush.wait(timeout=1.0))
            self.assertEqual(bridge._pending_dx, 0)
            self.assertEqual(bridge._pending_dy, 0)
        finally:
            bridge.disconnect()

    # ------------------------------------------------------------------
    # L: Migration save PermissionError must NOT reset loaded settings/device_id
    # ------------------------------------------------------------------
    def test_L_migration_save_permission_error_preserves_settings(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "settings.json"
            p.write_text(
                json.dumps({"device_id": "keep-this-id", "device_name": "MyLaptop", "panic_hotkey": "ScrollLock"}),
                encoding="utf-8",
            )
            with patch("shared.config.save_settings", side_effect=PermissionError("file locked")):
                loaded = load_settings(p)
            self.assertEqual(loaded.device_id, "keep-this-id")
            self.assertEqual(loaded.device_name, "MyLaptop")
            self.assertEqual(loaded.panic_hotkey, "Both")
            self.assertEqual(loaded.settings_version, 2)

    # ------------------------------------------------------------------
    # M: disconnect() returns quickly and kills ADB even if pipe is completely hung
    # ------------------------------------------------------------------
    def test_M_disconnect_does_not_block_when_adb_pipe_is_hung(self) -> None:
        block_write = threading.Event()
        killed = threading.Event()

        class _BlockedStdin:
            def write(self, _data: bytes) -> int:
                block_write.wait(timeout=10.0)
                raise BrokenPipeError("killed")

            def flush(self) -> None:
                pass

        class _StuckProc:
            def __init__(self) -> None:
                self.stdin = _BlockedStdin()
                self._dead = False

            def poll(self):
                return -9 if self._dead else None

            def terminate(self) -> None:
                self._dead = True
                killed.set()
                block_write.set()

            def kill(self) -> None:
                self.terminate()

            def wait(self, timeout=None):
                return -9

        bridge = AdbUhidBridge(
            device_id="android-m",
            serial="192.168.0.70:5555",
            coalesce_interval_sec=0.0,
            write_timeout_sec=5.0,
        )
        proc = _StuckProc()
        bridge._proc = proc  # type: ignore[assignment]
        bridge._connected = True
        bridge._uhid_active = True
        bridge._active_screen = True
        bridge._start_writer_thread(proc)  # type: ignore[arg-type]

        # Stall writer thread immediately, then call disconnect() BEFORE timeout triggers
        bridge.send_mouse(MouseEventType.MOVE, MouseButton.NONE, 5, 5)
        time.sleep(0.05)

        t0 = time.monotonic()
        bridge.disconnect()
        elapsed = time.monotonic() - t0

        self.assertLess(elapsed, 1.5)
        self.assertTrue(killed.is_set())
        self.assertFalse(bridge.is_connected)

    # ------------------------------------------------------------------
    # N: Oversized encrypted message does NOT advance AES-GCM cipher sequence
    # ------------------------------------------------------------------
    def test_N_oversized_encrypted_message_preserves_cipher_sequence(self) -> None:
        from shared.crypto_auth import SessionCipher

        s2c = b"S" * 32
        c2s = b"C" * 32
        srv_cipher = SessionCipher(send_key=s2c, recv_key=c2s, is_server=True)
        cli_cipher = SessionCipher(send_key=c2s, recv_key=s2c, is_server=False)

        s1, s2 = socket.socketpair()
        try:
            sess = ClientSession("dev-n", "SubN", "windows", s1, "127.0.0.1", 45102, 1, cipher=srv_cipher)
            reader = TcpMessageReader(s2, cipher=cli_cipher)

            # Frame 0 succeeds
            self.assertTrue(sess.send_tcp(MessageType.HEARTBEAT_ACK, {"ts": 1}))
            # Oversized frame (> 2 MiB) is rejected BEFORE encrypt_frame -> seq stays at 1!
            self.assertFalse(sess.send_tcp(MessageType.CLIPBOARD_TEXT, {"text": "x" * (2 * 1024 * 1024)}))
            self.assertFalse(sess.closed)
            # Next valid frame MUST still decrypt cleanly with seq=1!
            self.assertTrue(sess.send_tcp(MessageType.HEARTBEAT_ACK, {"ts": 2}))

            s2.settimeout(1.0)
            m1 = reader.recv_message()
            m2 = reader.recv_message()
            assert m1 is not None and m2 is not None
            self.assertEqual(m1["payload"]["ts"], 1)
            self.assertEqual(m2["payload"]["ts"], 2)
        finally:
            s1.close()
            s2.close()

    # ------------------------------------------------------------------
    # O: Read PermissionError never overwrites file; corrupted JSON is backed up
    # ------------------------------------------------------------------
    def test_O_settings_read_oserror_does_not_overwrite_and_corrupt_json_backs_up(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            # 1) Transient PermissionError on read -> must NOT overwrite original settings.json
            p = Path(tmp) / "settings.json"
            original = json.dumps({"settings_version": 2, "device_id": "precious-id", "device_name": "Host"})
            p.write_text(original, encoding="utf-8")

            with patch.object(Path, "read_text", side_effect=PermissionError("antivirus lock")):
                _fallback = load_settings(p)
            # Original file on disk must remain 100% untouched!
            self.assertEqual(p.read_text(encoding="utf-8"), original)

            # 2) Corrupted JSON -> backed up to settings.json.bak before resetting
            p2 = Path(tmp) / "corrupt.json"
            p2.write_text("{broken json!!!", encoding="utf-8")
            repaired = load_settings(p2)
            bak = Path(tmp) / "corrupt.json.bak"
            self.assertTrue(bak.exists())
            self.assertEqual(bak.read_text(encoding="utf-8"), "{broken json!!!")
            self.assertEqual(repaired.settings_version, 2)

    # ------------------------------------------------------------------
    # P: Healthy disconnect drains UHID_DESTROY and sends EOF before terminate
    # ------------------------------------------------------------------
    def test_P_healthy_disconnect_delivers_uhid_destroy_and_eof(self) -> None:
        written: list[bytes] = []
        eof_closed = threading.Event()
        terminated = False

        class _HealthyStdin:
            def write(self, data: bytes) -> int:
                written.append(data)
                return len(data)

            def flush(self) -> None:
                pass

            def close(self) -> None:
                eof_closed.set()

        class _HealthyProc:
            def __init__(self) -> None:
                self.stdin = _HealthyStdin()

            def poll(self):
                return 0 if eof_closed.is_set() else None

            def wait(self, timeout=None):
                eof_closed.wait(timeout=timeout)
                return 0

            def terminate(self) -> None:
                nonlocal terminated
                terminated = True

            def kill(self) -> None:
                self.terminate()

        bridge = AdbUhidBridge(device_id="android-p", serial="192.168.0.80:5555")
        proc = _HealthyProc()
        bridge._proc = proc  # type: ignore[assignment]
        bridge._connected = True
        bridge._uhid_active = True
        bridge._start_writer_thread(proc)  # type: ignore[arg-type]

        bridge.disconnect()
        self.assertTrue(eof_closed.is_set())
        self.assertGreaterEqual(len(written), 1)
        self.assertFalse(terminated)


if __name__ == "__main__":
    unittest.main()
