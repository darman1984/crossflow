"""Tests for full bidirectional PC <-> PC control (Client -> Server + physical mouse takeover)."""

from __future__ import annotations

import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from client_windows.net_client import ClientCredential, ClientCredentialStore, CrossFlowNetClient
from server_windows.edge_detector import EdgeDetector
from server_windows.net_server import CrossFlowNetServer
from shared.config import AppSettings
from shared.crypto_auth import PairingManager
from shared.device_store import SERVER_NODE_ID, DeviceRecord, DeviceStore, MonitorRect, TopologyNode, TopologyStore
from shared.protocol import (
    MouseButton,
    MouseEventType,
    MousePacket,
    pack_authenticated_mouse_packet,
)


def _free_tcp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class TestBidirectionalControl(unittest.TestCase):
    def test_client_edge_to_server_all_four_sides(self) -> None:
        monitors = [MonitorRect("DISPLAY1", "Main", 0, 0, 1920, 1080, 1.0, True)]
        nodes = [
            TopologyNode(SERVER_NODE_ID, "MainPC", "server", 0, 0, 1920, 1080, 1920, 1080, 1.0, True),
            TopologyNode("dev-right", "Right", "windows", 1920, 0, 1920, 1080, 1920, 1080, 1.0, True),
            TopologyNode("dev-left", "Left", "windows", -1920, 0, 1920, 1080, 1920, 1080, 1.0, True),
            TopologyNode("dev-top", "Top", "windows", 0, -1080, 1920, 1080, 1920, 1080, 1.0, True),
            TopologyNode("dev-bottom", "Bottom", "windows", 0, 1080, 1920, 1080, 1920, 1080, 1.0, True),
            TopologyNode("dev-far", "Far", "windows", 5000, 0, 1920, 1080, 1920, 1080, 1.0, True),
        ]
        det = EdgeDetector(monitors, nodes)
        self.assertEqual(det.get_client_edge_to_server("dev-right"), "left")
        self.assertEqual(det.get_client_edge_to_server("dev-left"), "right")
        self.assertEqual(det.get_client_edge_to_server("dev-top"), "bottom")
        self.assertEqual(det.get_client_edge_to_server("dev-bottom"), "top")
        self.assertIsNone(det.get_client_edge_to_server("dev-far"))

    def test_live_bidirectional_client_to_server_control_and_return(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ctrl_port = _free_tcp_port()
            disc_port = _free_udp_port()
            srv_mouse_port = _free_udp_port()
            cli_mouse_port = _free_udp_port()

            got_enter = threading.Event()
            got_move = threading.Event()
            got_btn = threading.Event()
            got_key = threading.Event()
            seen_enter: list[tuple[str, str]] = []
            seen_moves: list[tuple[int, int]] = []
            seen_btns: list[tuple[MouseButton, bool]] = []
            seen_keys: list[tuple[int, bool]] = []

            srv_settings = AppSettings(
                device_id="srv-bi",
                device_name="MainPC",
                discovery_port=disc_port,
                control_port=ctrl_port,
                mouse_port=srv_mouse_port,
            )
            dev_store = DeviceStore(tmp_dir / "devices.json")
            topo_store = TopologyStore(tmp_dir / "topology.json")
            pm = PairingManager()

            server: CrossFlowNetServer

            def on_enter(did: str, edge: str, _norm: float) -> None:
                server.set_remote_controller(did)
                seen_enter.append((did, edge))
                got_enter.set()

            def on_mouse(_did: str, pkt: MousePacket) -> None:
                seen_moves.append((pkt.dx, pkt.dy))
                got_move.set()

            def on_btn(_did: str, btn: MouseButton, down: bool) -> None:
                seen_btns.append((btn, down))
                got_btn.set()

            def on_key(_did: str, vk: int, _sc: int, down: bool, _ext: bool) -> None:
                seen_keys.append((vk, down))
                got_key.set()

            server = CrossFlowNetServer(
                srv_settings,
                dev_store,
                topo_store,
                pm,
                on_peer_enter_server=on_enter,
                on_peer_mouse_packet=on_mouse,
                on_peer_mouse_button=on_btn,
                on_peer_key_event=on_key,
            )
            server.start()

            psk = "b" * 64
            dev_store.add_or_update(DeviceRecord(device_id="cli-bi", name="SubPC", psk=psk))
            cred_store = ClientCredentialStore(tmp_dir / "cli_auth.json")
            cred_store.save(ClientCredential("srv-bi", "MainPC", "127.0.0.1", ctrl_port, psk))

            client = CrossFlowNetClient(
                AppSettings(device_id="cli-bi", mouse_port=cli_mouse_port),
                cred_store=cred_store,
                enable_local_hook=False,  # Test hook decision logic deterministically without installing OS hooks
            )
            try:
                client.start("127.0.0.1", ctrl_port)
                deadline = time.monotonic() + 3.0
                while not (client.is_connected and server.is_device_connected("cli-bi")) and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(client.is_connected)

                # Server informs Client that Client's 'left' edge borders MainPC
                self.assertTrue(server.send_peer_edge_info("cli-bi", "left"))
                deadline = time.monotonic() + 2.0
                while client._server_edge != "left" and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(client._server_edge, "left")

                # Simulate Client physical cursor crossing its own LEFT edge (x=0, y=540)
                client._on_local_mouse_move(0, 540)
                self.assertTrue(client._controlling_server)
                self.assertTrue(client.input_hook.is_remote_mode)
                self.assertTrue(got_enter.wait(timeout=2.0))
                self.assertEqual(seen_enter, [("cli-bi", "right")])

                # Spoofed UDP packet with wrong MAC must be rejected by Server without poisoning seq
                bad_pkt = pack_authenticated_mouse_packet(MouseEventType.MOVE, MouseButton.NONE, 99, 99, 9999, 1, b"X" * 32)
                s_spoof = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s_spoof.sendto(bad_pkt, ("127.0.0.1", server._udp_mouse_port))
                s_spoof.close()

                # Client sends authenticated UDP move + reliable TCP click + TCP key to Server
                client._on_client_remote_mouse(MouseEventType.MOVE, MouseButton.NONE, -15, 8)
                client._on_client_remote_mouse(MouseEventType.BUTTON_DOWN, MouseButton.LEFT, 0, 0)
                client._on_client_remote_key(0x42, 0x30, True, False)

                self.assertTrue(got_move.wait(timeout=2.0))
                self.assertTrue(got_btn.wait(timeout=2.0))
                self.assertTrue(got_key.wait(timeout=2.0))
                self.assertEqual(seen_moves, [(-15, 8)])
                self.assertEqual(seen_btns, [(MouseButton.LEFT, True)])
                self.assertEqual(seen_keys, [(0x42, True)])

                # Server sends LEAVE_SCREEN back to Client -> Client smoothly exits remote mode
                self.assertTrue(server.send_leave_screen_to_controller("cli-bi", "right", 0.5))
                deadline = time.monotonic() + 2.0
                while client._controlling_server and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertFalse(client._controlling_server)
                self.assertFalse(client.input_hook.is_remote_mode)
            finally:
                client.stop()
                server.stop()

    def test_client_physical_mouse_move_reclaims_local_control(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client = CrossFlowNetClient(
                AppSettings(device_id="cli-reclaim"),
                cred_store=ClientCredentialStore(Path(tmp) / "auth.json"),
                enable_local_hook=False,
            )
            client.injector._active = True
            client._server_control_started_at = 0.0
            # First physical move sets anchor
            client._on_local_mouse_move(400, 400)
            self.assertTrue(client.injector.is_active)
            # Tiny 10px nudge does NOT reclaim
            client._on_local_mouse_move(410, 405)
            self.assertTrue(client.injector.is_active)
            # Intentional >= 30px physical movement reclaims local control immediately
            client._on_local_mouse_move(440, 400)
            self.assertFalse(client.injector.is_active)
            # Reclaim LEAVE_SCREEN queued for server
            item = client._dispatch_queue.get_nowait()
            assert item is not None
            self.assertEqual(item[0], "reclaim_local")

    def test_absolute_1to1_mouse_injection_and_pre_anchor_jump_suppression(self) -> None:
        from client_windows.input_injector import (
            MOUSEEVENTF_ABSOLUTE,
            MOUSEEVENTF_MOVE,
            MOUSEEVENTF_VIRTUALDESK,
            WindowsInputInjector,
        )
        from server_windows.input_hook import WM_MOUSEMOVE, LowLevelInputHook

        sent_flags: list[int] = []
        inj = WindowsInputInjector()
        inj._bounds = (0, 0, 1920, 1080)
        inj._send_input = lambda inp: sent_flags.append(inp.union.mi.dwFlags)  # type: ignore[method-assign]
        inj.enter_screen("left", 0.5, exact_pos=(10, 540))
        self.assertEqual((inj._cur_x, inj._cur_y), (10, 540))
        sent_flags.clear()
        inj.inject_mouse(MousePacket(MouseEventType.MOVE, MouseButton.NONE, 25, -10, 1, 1))
        self.assertEqual((inj._cur_x, inj._cur_y), (35, 530))
        expected_flag = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK
        self.assertIn(expected_flag, sent_flags)

        # When OS cursor is hidden (e.g. client PC with no USB mouse), software cursor overlay auto-activates
        from unittest.mock import patch

        shown_positions: list[tuple[int, int]] = []
        hidden_calls: list[bool] = []
        inj._soft_cursor.show_at = lambda x, y: shown_positions.append((x, y))  # type: ignore[method-assign]
        inj._soft_cursor.hide = lambda: hidden_calls.append(True)  # type: ignore[method-assign]
        with patch("client_windows.input_injector.is_os_cursor_visible", return_value=False):
            inj.enter_screen("left", 0.5, exact_pos=(20, 400))
            self.assertTrue(inj._use_soft_cursor)
            inj.inject_mouse(MousePacket(MouseEventType.MOVE, MouseButton.NONE, 15, 5, 2, 1))
            self.assertIn((35, 405), shown_positions)
        inj.leave_screen()
        self.assertFalse(inj._use_soft_cursor)
        self.assertTrue(len(hidden_calls) >= 1)

        # Pre-SetCursorPos stale edge coordinate (~960px jump) within 60ms of enter_remote_mode is ignored
        deltas: list[tuple[int, int]] = []
        hook = LowLevelInputHook(
            on_remote_mouse=lambda _ev, _btn, dx, dy: deltas.append((dx, dy)),
            anchor_pos=(960, 540),
        )
        hook.enter_remote_mode()
        hook.process_mouse_event(WM_MOUSEMOVE, 0, 540)      # stale edge (-960px) -> ignored!
        hook.process_mouse_event(WM_MOUSEMOVE, 968, 542)    # real delta (+8, +2) -> delivered!
        self.assertEqual(deltas, [(8, 2)])


if __name__ == "__main__":
    unittest.main()
