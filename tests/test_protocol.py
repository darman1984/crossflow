"""Unit tests for CrossFlow wire protocol, authentication, and persistent stores."""

from __future__ import annotations

import socket
import tempfile
import threading
import unittest
from pathlib import Path

from shared.crypto_auth import (
    PairingManager,
    compute_hmac,
    derive_session_tag,
    generate_nonce,
    generate_pin,
    generate_psk,
    verify_hmac,
)
from shared.device_store import DeviceRecord, DeviceStore, TopologyStore
from shared.protocol import (
    MOUSE_PACKET_SIZE,
    MessageType,
    MouseButton,
    MouseEventType,
    ProtocolError,
    decode_discovery_packet,
    decode_tcp_payload,
    encode_discovery_packet,
    encode_tcp_message,
    is_seq_newer,
    pack_mouse_packet,
    recv_tcp_message,
    send_tcp_message,
    unpack_mouse_packet,
)


class TestProtocol(unittest.TestCase):
    def test_mouse_packet_exact_11_bytes_roundtrip(self) -> None:
        raw = pack_mouse_packet(
            event_type=MouseEventType.MOVE,
            button=MouseButton.NONE,
            dx=-145,
            dy=320,
            seq=1048576,
            session_tag=42,
        )
        self.assertEqual(len(raw), 11)
        self.assertEqual(len(raw), MOUSE_PACKET_SIZE)

        pkt = unpack_mouse_packet(raw)
        self.assertEqual(pkt.event_type, MouseEventType.MOVE)
        self.assertEqual(pkt.button, MouseButton.NONE)
        self.assertEqual(pkt.dx, -145)
        self.assertEqual(pkt.dy, 320)
        self.assertEqual(pkt.seq, 1048576)
        self.assertEqual(pkt.session_tag, 42)

    def test_mouse_packet_clamping_and_buttons(self) -> None:
        raw = pack_mouse_packet(
            event_type=MouseEventType.BUTTON_DOWN,
            button=MouseButton.RIGHT,
            dx=99999,
            dy=-99999,
            seq=0xFFFFFFFF,
            session_tag=255,
        )
        pkt = unpack_mouse_packet(raw)
        self.assertEqual(pkt.dx, 32767)
        self.assertEqual(pkt.dy, -32768)
        self.assertEqual(pkt.button, MouseButton.RIGHT)
        self.assertEqual(pkt.seq, 0xFFFFFFFF)

    def test_mouse_packet_invalid_length_raises(self) -> None:
        with self.assertRaises(ProtocolError):
            unpack_mouse_packet(b"\x01\x02\x03")

    def test_sequence_wraparound(self) -> None:
        self.assertTrue(is_seq_newer(1, 0))
        self.assertFalse(is_seq_newer(0, 1))
        self.assertFalse(is_seq_newer(5, 5))
        self.assertTrue(is_seq_newer(0, 0xFFFFFFFF))
        self.assertFalse(is_seq_newer(0xFFFFFFFF, 0))

    def test_tcp_message_socket_roundtrip(self) -> None:
        s1, s2 = socket.socketpair()
        try:
            payload = {"text": "안녕하세요 CrossFlow 📋", "seq": 7}
            err_holder: list[Exception] = []

            def sender() -> None:
                try:
                    send_tcp_message(s1, MessageType.CLIPBOARD_TEXT, payload)
                except Exception as exc:
                    err_holder.append(exc)

            t = threading.Thread(target=sender)
            t.start()
            received = recv_tcp_message(s2)
            t.join(timeout=2.0)

            self.assertFalse(err_holder)
            self.assertIsNotNone(received)
            assert received is not None
            self.assertEqual(received["type"], MessageType.CLIPBOARD_TEXT)
            self.assertEqual(received["payload"]["text"], "안녕하세요 CrossFlow 📋")
            self.assertEqual(received["payload"]["seq"], 7)
        finally:
            s1.close()
            s2.close()

    def test_tcp_encode_decode(self) -> None:
        frame = encode_tcp_message(MessageType.KEY_EVENT, {"vk_code": 65, "is_down": True})
        decoded = decode_tcp_payload(frame[4:])
        self.assertEqual(decoded["type"], "key_event")
        self.assertEqual(decoded["payload"]["vk_code"], 65)

    def test_discovery_packet_roundtrip(self) -> None:
        raw = encode_discovery_packet(
            MessageType.DISCOVER_PONG,
            {"server_id": "srv-1", "server_name": "MainPC", "control_port": 45101},
        )
        decoded = decode_discovery_packet(raw)
        self.assertIsNotNone(decoded)
        assert decoded is not None
        self.assertEqual(decoded["type"], MessageType.DISCOVER_PONG)
        self.assertEqual(decoded["payload"]["server_name"], "MainPC")
        self.assertIsNone(decode_discovery_packet(b'{"magic":"OTHER","type":"x"}'))

    def test_crypto_auth_and_pairing(self) -> None:
        pin = generate_pin()
        self.assertEqual(len(pin), 6)
        self.assertTrue(pin.isdigit())

        psk = generate_psk()
        nonce = generate_nonce()
        sig = compute_hmac(psk, nonce, "dev-123")
        self.assertTrue(verify_hmac(psk, nonce, "dev-123", sig))
        self.assertFalse(verify_hmac(psk, nonce, "dev-999", sig))
        self.assertFalse(verify_hmac(psk, nonce, "dev-123", "0" * 64))

        tag = derive_session_tag(psk, nonce)
        self.assertGreaterEqual(tag, 1)
        self.assertLessEqual(tag, 255)

        pm = PairingManager(ttl_seconds=60.0, max_attempts=2)
        state = pm.start_pairing()
        ok, _ = pm.verify_pin("000000" if state.pin != "000000" else "999999")
        self.assertFalse(ok)
        ok, _ = pm.verify_pin(state.pin)
        self.assertTrue(ok)
        # Consumed after success
        ok, _ = pm.verify_pin(state.pin)
        self.assertFalse(ok)

    def test_device_and_topology_stores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dev_store = DeviceStore(tmp_dir / "devices.json")
            topo_store = TopologyStore(tmp_dir / "topology.json")

            rec = DeviceRecord(
                device_id="win-sub-1",
                name="SubLaptop",
                device_type="windows",
                psk="secret-psk",
                screen_width=2560,
                screen_height=1440,
                dpi_scale=1.25,
            )
            dev_store.add_or_update(rec)
            self.assertTrue(dev_store.rename("win-sub-1", "WorkLaptop"))
            self.assertTrue(dev_store.set_blocked("win-sub-1", True))

            reloaded = DeviceStore(tmp_dir / "devices.json")
            got = reloaded.get("win-sub-1")
            self.assertIsNotNone(got)
            assert got is not None
            self.assertEqual(got.name, "WorkLaptop")
            self.assertTrue(got.blocked)

            topo_store.update_server_bounds("MainPC", 0, 0, 1920, 1080, 1.0)
            node = topo_store.ensure_device_node(got)
            self.assertAlmostEqual(node.x, 1920.0)
            self.assertAlmostEqual(node.width, 2560 / 1.25)

    def test_android_uhid_frame_packing(self) -> None:
        from client_android.adb_uhid_bridge import (
            COMPOSITE_HID_DESCRIPTOR,
            REPORT_ID_KEYBOARD,
            REPORT_ID_MOUSE,
            UHID_CREATE2,
            UHID_DESTROY,
            UHID_INPUT2,
            pack_keyboard_hid_report,
            pack_mouse_hid_report,
            pack_uhid_create2,
            pack_uhid_destroy,
            pack_uhid_input2,
        )
        import struct

        create_frame = pack_uhid_create2()
        ev_type = struct.unpack_from("<I", create_frame, 0)[0]
        self.assertEqual(ev_type, UHID_CREATE2)
        self.assertTrue(create_frame.endswith(COMPOSITE_HID_DESCRIPTOR))

        mouse_rep = pack_mouse_hid_report(0x01, 200, -200, wheel=1, pan=-1)
        self.assertEqual(len(mouse_rep), 6)
        self.assertEqual(mouse_rep[0], REPORT_ID_MOUSE)
        # dx/dy clamped to int8 [-127, 127]
        _, btns, dx, dy, wh, pan = struct.unpack("<BBbbbb", mouse_rep)
        self.assertEqual((btns, dx, dy, wh, pan), (1, 127, -127, 1, -1))

        inp_frame = pack_uhid_input2(mouse_rep)
        in_type, in_len = struct.unpack_from("<IH", inp_frame, 0)
        self.assertEqual((in_type, in_len), (UHID_INPUT2, 6))

        kbd_rep = pack_keyboard_hid_report(0x01, [0x04, 0x05])
        self.assertEqual(len(kbd_rep), 9)
        self.assertEqual(kbd_rep[0], REPORT_ID_KEYBOARD)

        self.assertEqual(struct.unpack("<I", pack_uhid_destroy())[0], UHID_DESTROY)

    def test_loopback_server_client_pairing_and_auth(self) -> None:
        from client_windows.net_client import ClientCredentialStore, CrossFlowNetClient
        from server_windows.net_server import CrossFlowNetServer
        from shared.config import AppSettings

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Pick ephemeral free TCP/UDP ports for isolated test
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.bind(("127.0.0.1", 0))
            ctrl_port = probe.getsockname()[1]
            probe.close()

            probe_u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe_u.bind(("127.0.0.1", 0))
            disc_port = probe_u.getsockname()[1]
            probe_u.close()

            probe_m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe_m.bind(("127.0.0.1", 0))
            mouse_port = probe_m.getsockname()[1]
            probe_m.close()

            srv_settings = AppSettings(
                device_id="srv-test-1",
                device_name="TestMainPC",
                discovery_port=disc_port,
                control_port=ctrl_port,
                mouse_port=mouse_port,
            )
            dev_store = DeviceStore(tmp_dir / "devices.json")
            topo_store = TopologyStore(tmp_dir / "topology.json")
            pm = PairingManager(ttl_seconds=30.0)
            server = CrossFlowNetServer(srv_settings, dev_store, topo_store, pm)
            server.start()
            try:
                cli_settings = AppSettings(
                    device_id="cli-test-1",
                    device_name="TestSubPC",
                    discovery_port=disc_port,
                    control_port=ctrl_port,
                    mouse_port=mouse_port,
                )
                cred_store = ClientCredentialStore(tmp_dir / "client_auth.json")
                client = CrossFlowNetClient(cli_settings, cred_store=cred_store)

                state = pm.start_pairing()
                ok, msg = client.pair_with_server("127.0.0.1", ctrl_port, state.pin)
                self.assertTrue(ok, msg)

                stored_dev = dev_store.get("cli-test-1")
                self.assertIsNotNone(stored_dev)
                assert stored_dev is not None
                self.assertEqual(stored_dev.name, "TestSubPC")
                self.assertTrue(len(stored_dev.psk) >= 32)
                self.assertEqual(cred_store.get().psk, stored_dev.psk)
            finally:
                server.stop()


if __name__ == "__main__":
    unittest.main()
