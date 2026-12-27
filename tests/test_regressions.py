"""Regression tests covering GitHub Issue #1 items (#1-#10, #17, #19)."""

from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from client_android.adb_uhid_bridge import AdbUhidBridge, encode_mksh_octal_line
from client_windows.input_injector import (
    INPUT_MOUSE,
    MOUSEEVENTF_LEFTUP,
    WindowsInputInjector,
)
from client_windows.net_client import (
    ClientCredential,
    ClientCredentialStore,
    CrossFlowNetClient,
    DiscoveredServer,
)
from server_windows.clipboard_sync import ClipboardSyncManager
from server_windows.input_hook import (
    VK_ESCAPE,
    VK_LCONTROL,
    VK_LMENU,
    VK_SCROLL,
    WM_KEYDOWN,
    WM_KEYUP,
    WM_LBUTTONDOWN,
    WM_LBUTTONUP,
    WM_MOUSEMOVE,
    LowLevelInputHook,
)
from server_windows.net_server import ClientSession, CrossFlowNetServer
from shared.config import AppSettings
from shared.crypto_auth import PairingManager
from shared.device_store import DeviceStore, TopologyStore
from shared.protocol import (
    MessageType,
    MouseButton,
    MouseEventType,
    MousePacket,
    TcpMessageReader,
    encode_discovery_packet,
    encode_tcp_message,
    pack_authenticated_mouse_packet,
    pack_mouse_packet,
    recv_tcp_message,
)


class _DummyDeadProc:
    def __init__(self, dead: bool = False) -> None:
        self._dead = dead
        self.stdin = None

    def poll(self):
        return 1 if self._dead else None

    def wait(self, timeout=None):
        return 1


class TestIssue1Regressions(unittest.TestCase):
    # ------------------------------------------------------------------
    # #1: Android disconnect must notify on_disconnected & watchdog must recover
    # ------------------------------------------------------------------
    def test_01_android_disconnect_notifies_once_and_watchdog_recovers(self) -> None:
        disconnected_events: list[tuple[str, str]] = []
        done = threading.Event()

        def on_disc(did: str, reason: str) -> None:
            disconnected_events.append((did, reason))
            done.set()

        bridge = AdbUhidBridge(
            device_id="android-test",
            serial="192.168.0.20:5555",
            on_disconnected=on_disc,
        )
        # Simulate live connection whose subprocess then terminates
        proc = _DummyDeadProc(dead=False)
        bridge._proc = proc  # type: ignore[assignment]
        bridge._connected = True
        self.assertTrue(bridge.is_connected)

        proc._dead = True
        self.assertFalse(bridge.is_connected)
        self.assertTrue(done.wait(timeout=1.0))
        # Second poll must NOT fire duplicate notification
        self.assertFalse(bridge.is_connected)
        time.sleep(0.05)
        self.assertEqual(len(disconnected_events), 1)
        self.assertEqual(disconnected_events[0][0], "android-test")

        # Watchdog must also detect a dead active virtual target
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            lost_calls: list[tuple[str, str]] = []
            srv = CrossFlowNetServer(
                settings=AppSettings(device_id="srv-1"),
                device_store=DeviceStore(tmp_dir / "devices.json"),
                topology_store=TopologyStore(tmp_dir / "topology.json"),
                pairing_manager=PairingManager(),
                on_active_client_lost=lambda d, r: lost_calls.append((d, r)),
            )
            srv.register_virtual_target(bridge)
            srv.set_active_target("android-test")
            srv.check_watchdog_once()
            self.assertEqual(len(lost_calls), 1)
            self.assertEqual(lost_calls[0][0], "android-test")

    # ------------------------------------------------------------------
    # #2: Triggering edge mouse move must be suppressed once REMOTE mode activates
    # ------------------------------------------------------------------
    def test_02_edge_transition_suppresses_triggering_mouse_move(self) -> None:
        hook: LowLevelInputHook

        def on_local_move(x: int, _y: int) -> None:
            if x >= 1919:
                hook.enter_remote_mode()

        hook = LowLevelInputHook(on_local_mouse_move=on_local_move, anchor_pos=(960, 540))
        # Normal local move -> not suppressed (False)
        self.assertFalse(hook.process_mouse_event(WM_MOUSEMOVE, 500, 500))
        # Edge move that enters remote mode -> MUST be suppressed (True)
        self.assertTrue(hook.process_mouse_event(WM_MOUSEMOVE, 1919, 500))
        self.assertTrue(hook.is_remote_mode)

    # ------------------------------------------------------------------
    # #3: UDP loops survive Windows 10054 / 10040 OSErrors
    # ------------------------------------------------------------------
    def test_03_client_udp_loop_survives_10054_and_10040(self) -> None:
        received_moves: list[tuple[int, int]] = []
        done = threading.Event()

        mac_key = b"K" * 32

        class _FlakyUdpSocket:
            def __init__(self) -> None:
                self._step = 0
                self._closed = False

            def fileno(self) -> int:
                return -1 if self._closed else 42

            def recvfrom(self, _bufsize: int):
                self._step += 1
                if self._step == 1:
                    raise OSError(10054, "WSAECONNRESET")
                if self._step == 2:
                    raise OSError(10040, "WSAEMSGSIZE")
                if self._step == 3:
                    return (
                        pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 12, -5, 1, 7, mac_key),
                        ("127.0.0.1", 45102),
                    )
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
            cli._session_tag = 7
            cli._udp_mac_key = mac_key
            cli._connected_server_ip = "127.0.0.1"
            cli._udp_sock = _FlakyUdpSocket()  # type: ignore[assignment]
            cli.injector.inject_mouse = lambda pkt: (received_moves.append((pkt.dx, pkt.dy)), None)[1]  # type: ignore[method-assign]

            t = threading.Thread(target=cli._udp_mouse_loop, daemon=True)
            t.start()
            self.assertTrue(done.wait(timeout=2.0))
            cli._running = False
            t.join(timeout=1.5)

        self.assertEqual(received_moves, [(12, -5)])

    # ------------------------------------------------------------------
    # #4: Held mouse button released on drag-return & reliable TCP button send
    # ------------------------------------------------------------------
    def test_04_mouse_button_released_on_return_and_sent_over_tcp(self) -> None:
        injected: list[tuple[int, int]] = []
        inj = WindowsInputInjector(return_overshoot_px=3)
        inj._bounds = (0, 0, 1920, 1080)
        inj._active = True
        inj._entry_edge = "left"
        inj._cur_x = 2
        inj._cur_y = 500
        inj._entered_at = 0.0
        inj._send_input = lambda inp: injected.append((inp.type, inp.union.mi.dwFlags))  # type: ignore[method-assign]

        # Press left button while active
        inj.inject_mouse_button(MouseButton.LEFT, True)
        self.assertIn(MouseButton.LEFT, inj._pressed_buttons)

        # Drag left past return edge -> must return ("left", ...) AND emit LEFTUP!
        ret = inj.inject_mouse(MousePacket(MouseEventType.MOVE, MouseButton.NONE, -10, 0, 1, 1))
        self.assertIsNotNone(ret)
        self.assertFalse(inj.is_active)
        self.assertEqual(len(inj._pressed_buttons), 0)
        self.assertTrue(any(t == INPUT_MOUSE and (f & MOUSEEVENTF_LEFTUP) for t, f in injected))

        # Verify server routes BUTTON_DOWN / BUTTON_UP over TCP reliably
        s1, s2 = socket.socketpair()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                srv = CrossFlowNetServer(
                    settings=AppSettings(device_id="srv-1"),
                    device_store=DeviceStore(tmp_dir / "devices.json"),
                    topology_store=TopologyStore(tmp_dir / "topology.json"),
                    pairing_manager=PairingManager(),
                )
                sess = ClientSession("dev-1", "Sub", "windows", s1, "127.0.0.1", 45102, 7)
                srv._sessions["dev-1"] = sess
                srv.set_active_target("dev-1")

                srv.send_mouse_to_active(MouseEventType.BUTTON_DOWN, MouseButton.LEFT, 0, 0)
                srv.send_mouse_to_active(MouseEventType.BUTTON_UP, MouseButton.LEFT, 0, 0)

                s2.settimeout(1.0)
                m1 = recv_tcp_message(s2)
                m2 = recv_tcp_message(s2)
                self.assertIsNotNone(m1)
                self.assertIsNotNone(m2)
                assert m1 is not None and m2 is not None
                self.assertEqual(m1["type"], MessageType.MOUSE_BUTTON)
                self.assertTrue(m1["payload"]["is_down"])
                self.assertEqual(m2["type"], MessageType.MOUSE_BUTTON)
                self.assertFalse(m2["payload"]["is_down"])
        finally:
            s1.close()
            s2.close()

    # ------------------------------------------------------------------
    # #5: Heartbeat timeout sends RELEASE_ALL_KEYS & PANIC_RELEASE before clearing active
    # ------------------------------------------------------------------
    def test_05_heartbeat_timeout_sends_release_messages(self) -> None:
        s1, s2 = socket.socketpair()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                srv = CrossFlowNetServer(
                    settings=AppSettings(device_id="srv-1", heartbeat_timeout_sec=1.0),
                    device_store=DeviceStore(tmp_dir / "devices.json"),
                    topology_store=TopologyStore(tmp_dir / "topology.json"),
                    pairing_manager=PairingManager(),
                )
                # Wire realistic controller panic_release behavior
                srv.on_active_client_lost = lambda did, reason: (
                    srv.send_leave_and_release(did, reason) if srv.active_target_id == did else None
                )
                sess = ClientSession("dev-1", "Sub", "windows", s1, "127.0.0.1", 45102, 7)
                sess.last_heartbeat = time.monotonic() - 1.5  # Timed out (>1.0s) but not yet stale (<2.5s)
                srv._sessions["dev-1"] = sess
                srv.set_active_target("dev-1")

                srv.check_watchdog_once()
                self.assertIsNone(srv.active_target_id)

                s2.settimeout(1.0)
                m1 = recv_tcp_message(s2)
                m2 = recv_tcp_message(s2)
                assert m1 is not None and m2 is not None
                self.assertEqual(m1["type"], MessageType.RELEASE_ALL_KEYS)
                self.assertEqual(m2["type"], MessageType.PANIC_RELEASE)
        finally:
            s1.close()
            s2.close()

    # ------------------------------------------------------------------
    # #6-1: Locally held Ctrl / Mouse button UP passes through to local OS after switching
    # ------------------------------------------------------------------
    def test_06_1_local_held_key_and_button_up_pass_through(self) -> None:
        remote_keys: list[tuple[int, bool]] = []
        remote_mouse: list[tuple[MouseEventType, MouseButton]] = []
        hook = LowLevelInputHook(
            on_remote_key=lambda vk, _sc, down, _ext: remote_keys.append((vk, down)),
            on_remote_mouse=lambda ev, btn, _dx, _dy: remote_mouse.append((ev, btn)),
        )

        # Press LCtrl and Left Mouse Button locally BEFORE switching
        self.assertFalse(hook.process_key_event(WM_KEYDOWN, VK_LCONTROL, 0x1D, False))
        self.assertFalse(hook.process_mouse_event(WM_LBUTTONDOWN, 100, 100))

        # Switch to REMOTE mode
        hook.enter_remote_mode()

        # Releasing locally-held Ctrl & Left button must return False (pass to local Windows)
        # and NOT be forwarded to remote
        self.assertFalse(hook.process_key_event(WM_KEYUP, VK_LCONTROL, 0x1D, False))
        self.assertFalse(hook.process_mouse_event(WM_LBUTTONUP, 960, 540))
        self.assertEqual(remote_keys, [])
        self.assertEqual(remote_mouse, [])

        # Subsequent key press & release in REMOTE mode MUST be suppressed (True) & forwarded
        self.assertTrue(hook.process_key_event(WM_KEYDOWN, 0x41, 0x1E, False))
        self.assertTrue(hook.process_key_event(WM_KEYUP, 0x41, 0x1E, False))
        self.assertEqual(remote_keys, [(0x41, True), (0x41, False)])

    # ------------------------------------------------------------------
    # #6-2: Inactive client ignores late key-down
    # ------------------------------------------------------------------
    def test_06_2_inactive_client_ignores_late_key_down(self) -> None:
        calls: list[int] = []
        inj = WindowsInputInjector()
        inj._active = False
        inj._send_input = lambda inp: calls.append(inp.type)  # type: ignore[method-assign]

        inj.inject_key(0x41, 0x1E, is_down=True, is_extended=False)
        self.assertEqual(calls, [])
        self.assertEqual(len(inj._pressed_keys), 0)

    # ------------------------------------------------------------------
    # #7: TcpMessageReader preserves partial frame across socket.timeout
    # ------------------------------------------------------------------
    def test_07_tcp_message_reader_survives_mid_frame_timeout(self) -> None:
        s1, s2 = socket.socketpair()
        try:
            frame = encode_tcp_message(MessageType.CLIPBOARD_TEXT, {"text": "delayed-frame-ok"})
            reader = TcpMessageReader(s2)
            s2.settimeout(0.05)

            # Send only first 6 bytes (header + 2 bytes of body)
            s1.sendall(frame[:6])
            with self.assertRaises(socket.timeout):
                reader.recv_message()

            # Send remaining bytes after delay -> must decode cleanly!
            s1.sendall(frame[6:])
            s2.settimeout(1.0)
            msg = reader.recv_message()
            self.assertIsNotNone(msg)
            assert msg is not None
            self.assertEqual(msg["type"], MessageType.CLIPBOARD_TEXT)
            self.assertEqual(msg["payload"]["text"], "delayed-frame-ok")
        finally:
            s1.close()
            s2.close()

    # ------------------------------------------------------------------
    # #8: Client re-discovers changed server IP strictly matching server_id
    # ------------------------------------------------------------------
    def test_08_client_rediscovers_server_ip_by_matching_server_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ClientCredentialStore(Path(tmp) / "client_auth.json")
            store.save(
                ClientCredential(
                    server_id="srv-real",
                    server_name="MainPC",
                    server_ip="192.168.0.10",
                    control_port=45101,
                    psk="secret",
                )
            )

            # First discovery only sees an unrelated server -> MUST NOT switch
            cli = CrossFlowNetClient(
                settings=AppSettings(device_id="cli-1"),
                cred_store=store,
                discover_fn=lambda _p, _t: [
                    DiscoveredServer("192.168.0.55", "srv-other", "OtherPC", 45101, 45102)
                ],
            )
            self.assertIsNone(cli.rediscover_paired_server())
            self.assertEqual(store.get().server_ip, "192.168.0.10")

            # Discovery finds matching server_id at new IP -> updates target & store
            cli._discover_fn = lambda _p, _t: [
                DiscoveredServer("192.168.0.55", "srv-other", "OtherPC", 45101, 45102),
                DiscoveredServer("192.168.0.99", "srv-real", "MainPC", 45101, 45102),
            ]
            matched = cli.rediscover_paired_server()
            self.assertIsNotNone(matched)
            self.assertEqual(cli._target_ip, "192.168.0.99")
            self.assertEqual(store.get().server_ip, "192.168.0.99")

    # ------------------------------------------------------------------
    # #9: Non-active client LEAVE_SCREEN or disconnect must not exit active control
    # ------------------------------------------------------------------
    def test_09_non_active_device_cannot_release_active_device(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            srv = CrossFlowNetServer(
                settings=AppSettings(device_id="srv-1"),
                device_store=DeviceStore(tmp_dir / "devices.json"),
                topology_store=TopologyStore(tmp_dir / "topology.json"),
                pairing_manager=PairingManager(),
            )
            hook = LowLevelInputHook()
            hook.enter_remote_mode()
            srv.set_active_target("dev-A")

            # Simulate controller guard logic from main_server._on_remote_leave / _on_active_client_lost
            def handle_leave(did: str) -> None:
                if srv.active_target_id != did:
                    return
                srv.clear_active_target_if(did)
                hook.exit_remote_mode()

            # Spurious leave from dev-B must be ignored
            handle_leave("dev-B")
            self.assertTrue(hook.is_remote_mode)
            self.assertEqual(srv.active_target_id, "dev-A")

            # Legitimate leave from dev-A exits remote mode
            handle_leave("dev-A")
            self.assertFalse(hook.is_remote_mode)
            self.assertIsNone(srv.active_target_id)

    # ------------------------------------------------------------------
    # #10: Clipboard retries when busy and only advances digest after write succeeds
    # ------------------------------------------------------------------
    def test_10_clipboard_retries_on_busy_and_failed_write(self) -> None:
        emitted: list[str] = []
        seq_val = [1]
        read_results = [(False, None), (True, "copied-text")]
        write_results = [False, True]

        mgr = ClipboardSyncManager(
            on_local_change=lambda t: emitted.append(t),
            enabled=True,
            read_fn=lambda: read_results.pop(0),
            write_fn=lambda _t: write_results.pop(0),
            seq_fn=lambda: seq_val[0],
        )
        mgr._last_seq = 0

        # Poll 1: clipboard busy -> should NOT advance _last_seq and NOT emit
        self.assertFalse(mgr.poll_once())
        self.assertEqual(mgr._last_seq, 0)
        self.assertEqual(emitted, [])

        # Poll 2: same seq=1, now readable -> MUST emit and advance _last_seq
        self.assertTrue(mgr.poll_once())
        self.assertEqual(mgr._last_seq, 1)
        self.assertEqual(emitted, ["copied-text"])

        # Remote write failure must NOT poison _last_digest
        self.assertFalse(mgr.apply_remote_text("remote-msg"))
        self.assertTrue(mgr.apply_remote_text("remote-msg"))

    # ------------------------------------------------------------------
    # #17 & #19: Configurable panic hotkey mode & zero-fork mksh octal encoding
    # ------------------------------------------------------------------
    def test_17_and_19_panic_hotkey_modes_and_mksh_encoding(self) -> None:
        panics: list[str] = []
        hook = LowLevelInputHook(on_panic=lambda r: panics.append(r), panic_hotkey="ScrollLock")
        hook.enter_remote_mode()
        # Ctrl+Alt+Esc ignored in ScrollLock-only mode
        hook.process_key_event(WM_KEYDOWN, VK_LCONTROL, 0, False)
        hook.process_key_event(WM_KEYDOWN, VK_LMENU, 0, False)
        hook.process_key_event(WM_KEYDOWN, VK_ESCAPE, 0, False)
        self.assertTrue(hook.is_remote_mode)
        # ScrollLock triggers panic
        hook.process_key_event(WM_KEYDOWN, VK_SCROLL, 0, False)
        self.assertFalse(hook.is_remote_mode)

        hook.set_panic_hotkey("Ctrl+Alt+Esc")
        hook.enter_remote_mode()
        # ScrollLock ignored in Ctrl+Alt+Esc-only mode
        hook.process_key_event(WM_KEYDOWN, VK_SCROLL, 0, False)
        self.assertTrue(hook.is_remote_mode)
        hook.process_key_event(WM_KEYDOWN, VK_ESCAPE, 0, False)
        self.assertFalse(hook.is_remote_mode)

        encoded = encode_mksh_octal_line(b"\x0c\x00\xff")
        self.assertEqual(encoded, b"\\0014\\0000\\0377\n")


if __name__ == "__main__":
    unittest.main()
