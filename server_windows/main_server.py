"""CrossFlow Windows Main PC (Server) entry point: System Tray + Core KVM Controller."""

from __future__ import annotations

import logging
import queue
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

# Ensure project root is importable when invoked directly
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from client_android.adb_uhid_bridge import AdbUhidBridge
from client_windows.input_injector import WindowsInputInjector
from server_windows.clipboard_sync import ClipboardSyncManager
from server_windows.edge_detector import OPPOSITE_EDGE, EdgeDetector
from server_windows.input_hook import LowLevelInputHook, SingleInstanceGuard
from server_windows.monitor_info import (
    compute_virtual_bounds,
    enable_dpi_awareness,
    get_monitors,
    get_primary_monitor,
)
from server_windows.net_server import CrossFlowNetServer
from shared.config import APP_NAME, AppSettings, load_settings, save_settings
from shared.crypto_auth import PairingManager
from shared.device_store import DeviceRecord, DeviceStore, MonitorRect, TopologyStore
from shared.protocol import MouseButton, MouseEventType, MousePacket

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("crossflow.server")


class _SimpleSignal:
    """GUI-agnostic thread-safe signal supporting both PyQt6 and built-in Tkinter backends."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._callbacks: list[Any] = []

    def connect(self, cb: Any) -> None:
        with self._lock:
            self._callbacks.append(cb)

    def emit(self, *args: Any) -> None:
        with self._lock:
            cbs = list(self._callbacks)
        for cb in cbs:
            try:
                cb(*args)
            except Exception:
                pass


class ServerSignals:
    """Signal bus used by CrossFlowServerController without requiring PyQt6 DLLs."""

    def __init__(self) -> None:
        self.clients_changed = _SimpleSignal()
        self.mode_changed = _SimpleSignal()
        self.toast_requested = _SimpleSignal()


class CrossFlowServerController:
    """Orchestrates MonitorInfo, InputHook, EdgeDetector, NetServer, ClipboardSync, and Android UHID.

    - Uses a dedicated FIFO dispatch queue (#11) so low-level Win32 hook callbacks never block on I/O.
    - Strictly validates device ownership on remote leave / disconnect events (#5, #9).
    """

    def __init__(self, signals: ServerSignals) -> None:
        self.signals = signals
        self.settings = load_settings()
        self.device_store = DeviceStore()
        self.topology_store = TopologyStore()
        self.pairing_manager = PairingManager(ttl_seconds=120.0, max_attempts=5)

        self._lock = threading.RLock()
        self._monitors: list[MonitorRect] = []
        self._android_bridges: dict[str, AdbUhidBridge] = {}
        self._return_cooldown_until: float = 0.0
        # Track last-applied ports separately from shared settings object (Issue #1-A)
        self._applied_ports: tuple[int, int, int] = (
            self.settings.discovery_port,
            self.settings.control_port,
            self.settings.mouse_port,
        )
        # Monotonic generation counter to discard stale queued enter/input after panic/leave (Issue #1-G)
        self._control_gen: int = 0

        # Non-blocking FIFO dispatch queue for hook -> network/ADB I/O (#11)
        self._dispatch_queue: queue.SimpleQueue[Optional[tuple[str, int, Any]]] = queue.SimpleQueue()
        self._dispatch_running = False
        self._dispatch_thread: Optional[threading.Thread] = None

        self.edge_detector = EdgeDetector(
            monitors=[],
            nodes=[],
            edge_margin_px=self.settings.edge_trigger_margin_px,
            enable_corner_deadzone=self.settings.enable_corner_deadzone,
            corner_deadzone_px=self.settings.corner_deadzone_px,
            edge_dwell_ms=self.settings.edge_dwell_ms,
        )

        self.net_server = CrossFlowNetServer(
            settings=self.settings,
            device_store=self.device_store,
            topology_store=self.topology_store,
            pairing_manager=self.pairing_manager,
            on_clients_changed=self._on_clients_changed,
            on_remote_leave=self._on_remote_leave,
            on_remote_clipboard=self._on_remote_clipboard,
            on_active_client_lost=self._on_active_client_lost,
            on_peer_enter_server=self._on_peer_enter_server,
            on_peer_mouse_packet=self._on_peer_mouse_packet,
            on_peer_mouse_button=self._on_peer_mouse_button,
            on_peer_key_event=self._on_peer_key_event,
            on_peer_release_inputs=self._on_peer_release_inputs,
            on_peer_release_server=self._on_peer_release_server,
        )

        # Enables peer clients (Sub PC) to inject mouse/keyboard onto this Main PC (Bidirectional KVM)
        self.input_injector = WindowsInputInjector()
        self._peer_physical_anchor: Optional[tuple[int, int]] = None
        self._peer_control_started_at: float = 0.0

        self.input_hook = LowLevelInputHook(
            on_local_mouse_move=self._on_local_mouse_move,
            on_remote_mouse=self._on_remote_mouse,
            on_remote_key=self._on_remote_key,
            on_panic=self._on_panic,
            mouse_sensitivity=self.settings.mouse_sensitivity,
            panic_hotkey=self.settings.panic_hotkey,
        )

        self.clipboard = ClipboardSyncManager(
            on_local_change=self._on_local_clipboard_change,
            enabled=self.settings.clipboard_sync_enabled,
            max_bytes=self.settings.clipboard_max_bytes,
        )

        self.refresh_monitors()

    def get_monitors(self) -> list[MonitorRect]:
        with self._lock:
            return list(self._monitors)

    def refresh_monitors(self) -> None:
        monitors = get_monitors()
        vx, vy, vw, vh = compute_virtual_bounds(monitors)
        primary = get_primary_monitor(monitors)
        anchor = (primary.x + primary.width // 2, primary.y + primary.height // 2)

        with self._lock:
            self._monitors = monitors
            self.topology_store.update_server_bounds(
                label=self.settings.device_name,
                x=vx,
                y=vy,
                width=vw,
                height=vh,
                dpi_scale=primary.dpi_scale,
            )
            for dev in self.device_store.list_all():
                self.topology_store.ensure_device_node(dev)
            self.input_hook.set_anchor(anchor[0], anchor[1])
            self.reload_topology()

    def reload_topology(self) -> None:
        with self._lock:
            self.edge_detector.update_layout(
                monitors=self._monitors,
                nodes=self.topology_store.list_nodes(),
            )
        self.sync_peer_edges()

    def sync_peer_edges(self) -> None:
        """Push each connected Windows client's adjacent server edge & settings for bidirectional control."""
        for did in self.net_server.get_connected_device_ids():
            edge = self.edge_detector.get_client_edge_to_server(did)
            self.net_server.send_peer_edge_info(did, edge)

    def apply_settings(self, settings: AppSettings) -> None:
        new_ports = (
            int(settings.discovery_port),
            int(settings.control_port),
            int(settings.mouse_port),
        )
        ports_changed = new_ports != self._applied_ports
        self.settings = settings
        self.net_server.settings = settings
        self.edge_detector.update_options(
            edge_margin_px=settings.edge_trigger_margin_px,
            enable_corner_deadzone=settings.enable_corner_deadzone,
            corner_deadzone_px=settings.corner_deadzone_px,
            edge_dwell_ms=settings.edge_dwell_ms,
        )
        self.input_hook.set_mouse_sensitivity(settings.mouse_sensitivity)
        self.input_hook.set_panic_hotkey(settings.panic_hotkey)
        self.clipboard.enabled = settings.clipboard_sync_enabled
        if ports_changed:
            self._applied_ports = new_ports
            logger.info("Network ports changed -> restarting NetServer (#16, Issue #1-A)")
            self.net_server.restart()
        else:
            self.sync_peer_edges()

    def start(self) -> None:
        self._dispatch_running = True
        self._dispatch_thread = threading.Thread(
            target=self._dispatch_loop, name="CrossFlow-InputDispatch", daemon=True
        )
        self._dispatch_thread.start()

        self.net_server.start()
        self.clipboard.start()
        ok = self.input_hook.start()
        if not ok:
            logger.warning("Low-level Win32 input hook could not be installed.")
        self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")

        threading.Thread(target=self._auto_connect_android_devices, daemon=True).start()

    def stop(self) -> None:
        self.panic_release("서버 종료")
        self.input_hook.stop()
        self._dispatch_running = False
        self._dispatch_queue.put(None)
        if self._dispatch_thread and self._dispatch_thread.is_alive():
            self._dispatch_thread.join(timeout=1.5)
        self.clipboard.stop()
        for did in list(self._android_bridges.keys()):
            self.disconnect_android_device(did)
        self.net_server.stop()

    def _dispatch_loop(self) -> None:
        """Processes queued hook events strictly in FIFO order off the Win32 hook thread (#11, Issue #1-G)."""
        while self._dispatch_running:
            item = self._dispatch_queue.get()
            if item is None:
                break
            kind, gen, args = item
            if gen != self._control_gen:
                continue
            try:
                if kind == "enter":
                    target_id, entry_edge, norm_pos = args
                    ok = self.net_server.send_enter_screen(target_id, entry_edge, norm_pos)
                    if gen != self._control_gen:
                        # Panic/leave occurred while ENTER_SCREEN was in flight -> immediately undo on target
                        self.net_server.send_leave_and_release(target_id, reason="cancelled_enter")
                    elif not ok:
                        self.panic_release("원격 화면 진입 실패", expected_device_id=target_id)
                elif kind == "mouse":
                    ev_type, btn, dx, dy = args
                    self.net_server.send_mouse_to_active(ev_type, btn, dx, dy)
                elif kind == "key":
                    vk, scan, is_down, is_ext = args
                    self.net_server.send_key_to_active(vk, scan, is_down, is_ext)
            except Exception as exc:
                logger.debug("Input dispatch error (%s): %s", kind, exc)

    def _auto_connect_android_devices(self) -> None:
        for dev in self.device_store.list_all():
            if dev.device_type == "android" and not dev.blocked and dev.adb_serial:
                self.connect_android_device(dev)

    def connect_android_device(self, rec: DeviceRecord) -> tuple[bool, str]:
        self.disconnect_android_device(rec.device_id)
        bridge = AdbUhidBridge(
            device_id=rec.device_id,
            serial=rec.adb_serial,
            adb_path=self.settings.adb_path,
            screen_width=rec.screen_width,
            screen_height=rec.screen_height,
            mouse_scale=self.settings.android_mouse_scale,
            on_return_to_server=self._on_remote_leave,
            on_disconnected=self._on_active_client_lost,
        )
        ok, msg = bridge.connect()
        if ok:
            with self._lock:
                self._android_bridges[rec.device_id] = bridge
            self.device_store.update_connection_info(
                rec.device_id,
                screen_width=bridge.screen_width,
                screen_height=bridge.screen_height,
            )
            self.net_server.register_virtual_target(bridge)
            self.reload_topology()
        return ok, msg

    def disconnect_android_device(self, device_id: str) -> None:
        with self._lock:
            bridge = self._android_bridges.pop(device_id, None)
        if bridge is not None:
            if self.net_server.active_target_id == device_id:
                self.panic_release("Android 연결 해제", expected_device_id=device_id)
            self.net_server.unregister_virtual_target(device_id)
            bridge.disconnect()

    # ------------------------------------------------------------------
    # KVM Switching & Safety Handlers (hook callbacks are non-blocking, #11)
    # ------------------------------------------------------------------
    def _on_local_mouse_move(self, x: int, y: int) -> None:
        now = time.monotonic()

        # If a peer client is currently controlling this Main PC and the user deliberately
        # moves Main PC's own physical mouse (>= 30px after 0.35s entry grace), reclaim local control!
        controller_id = self.net_server.remote_controller_id
        if controller_id:
            if (now - self._peer_control_started_at) < 0.35:
                return
            anchor = self._peer_physical_anchor
            if anchor is None:
                self._peer_physical_anchor = (x, y)
                return
            if abs(x - anchor[0]) >= 30 or abs(y - anchor[1]) >= 30:
                self._peer_physical_anchor = None
                self.input_injector.leave_screen()
                self.net_server.send_panic_release_to_peer(controller_id, "메인 PC 물리 마우스 조작")
                self._return_cooldown_until = now + 0.25
                self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")
            return

        if now < self._return_cooldown_until:
            return

        connected = self.net_server.get_connected_device_ids()
        if not connected:
            return

        tr = self.edge_detector.check_cursor(x, y, connected_ids=connected, now=now)
        if tr is None:
            return

        # Enter remote mode synchronously so input_hook immediately suppresses the triggering
        # edge-move (#2), then enqueue ENTER_SCREEN with a fresh generation ID (Issue #1-G).
        with self._lock:
            self._control_gen += 1
            gen = self._control_gen
        self.net_server.set_active_target(tr.target_node_id)
        self.input_hook.enter_remote_mode()
        self._dispatch_queue.put(("enter", gen, (tr.target_node_id, tr.target_entry_edge, tr.norm_pos)))

        rec = self.device_store.get(tr.target_node_id)
        label = rec.name if rec else tr.target_node_id
        self.signals.mode_changed.emit("remote", f"원격 제어 중: {label}")

    def _on_remote_mouse(self, ev_type: MouseEventType, btn: MouseButton, dx: int, dy: int) -> None:
        self._dispatch_queue.put(("mouse", self._control_gen, (ev_type, btn, dx, dy)))

    def _on_remote_key(self, vk: int, scan: int, is_down: bool, is_ext: bool) -> None:
        self._dispatch_queue.put(("key", self._control_gen, (vk, scan, is_down, is_ext)))

    def _on_remote_leave(self, device_id: str, return_edge: str, norm_pos: float) -> None:
        if self.net_server.active_target_id != device_id:
            return
        with self._lock:
            self._control_gen += 1
        rx, ry = self.edge_detector.map_return_point(device_id, return_edge, norm_pos, inset_px=10)
        self._return_cooldown_until = time.monotonic() + 0.18
        self.net_server.clear_active_target_if(device_id)
        self.input_hook.exit_remote_mode(restore_pos=(rx, ry))
        self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")

    def panic_release(
        self,
        reason: str = "사용자 비상 탈출",
        expected_device_id: Optional[str] = None,
    ) -> bool:
        """Restore local control first, invalidate queued events, then release active target (#5, #9, G)."""
        active = self.net_server.active_target_id
        if expected_device_id is not None and active != expected_device_id:
            return False

        with self._lock:
            self._control_gen += 1
        self._return_cooldown_until = time.monotonic() + 0.35
        self.input_hook.exit_remote_mode()
        if active:
            self.net_server.send_leave_and_release(active, reason=reason)
        self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")
        return True

    def _on_panic(self, reason: str) -> None:
        logger.warning("PANIC SWITCH activated: %s", reason)
        self.panic_release(reason)
        self.signals.toast_requested.emit("비상 탈출(Panic Switch)", f"메인 PC로 즉시 복귀했습니다. ({reason})")

    def _on_active_client_lost(self, device_id: str, reason: str) -> None:
        logger.warning("Target lost (%s): %s", device_id, reason)
        # Only exit remote mode if the lost device is the currently active target (#9)
        if self.net_server.active_target_id == device_id:
            self.panic_release(reason, expected_device_id=device_id)
            self.signals.toast_requested.emit(
                "연결 끊김 안전 복귀",
                f"원격 기기 연결이 끊겨 메인 PC로 복귀했습니다. ({reason})",
            )
        self.signals.clients_changed.emit()

    def _on_clients_changed(self) -> None:
        self.reload_topology()
        self.signals.clients_changed.emit()

    # ------------------------------------------------------------------
    # Bidirectional Peer -> Server Control Handlers
    # ------------------------------------------------------------------
    def _on_peer_enter_server(self, device_id: str, entry_edge: str, norm_pos: float) -> None:
        # Server is authoritative on simultaneous crossing conflict
        if self.input_hook.is_remote_mode:
            self.net_server.send_panic_release_to_peer(device_id, "메인 PC가 이미 원격 제어 중")
            return
        self.net_server.set_remote_controller(device_id)
        self._peer_physical_anchor = None
        self._peer_control_started_at = time.monotonic()
        # Compute exact pixel on Server monitor matching the topology boundary and warp ONCE via SendInput!
        client_return_edge = OPPOSITE_EDGE.get(entry_edge, "left")
        rx, ry = self.edge_detector.map_return_point(device_id, client_return_edge, norm_pos, inset_px=10)
        self.input_injector.enter_screen(entry_edge, norm_pos, exact_pos=(rx, ry))
        rec = self.device_store.get(device_id)
        label = rec.name if rec else device_id
        self.signals.mode_changed.emit("remote", f"피어에서 제어 중: {label}")

    def _on_peer_mouse_packet(self, device_id: str, pkt: MousePacket) -> None:
        if self.net_server.remote_controller_id != device_id:
            return
        returned = self.input_injector.inject_mouse(pkt)
        if returned is not None:
            return_edge, norm_pos = returned
            self._peer_physical_anchor = None
            self._return_cooldown_until = time.monotonic() + 0.18
            self.net_server.send_leave_screen_to_controller(device_id, return_edge, norm_pos)
            self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")

    def _on_peer_mouse_button(self, device_id: str, button: MouseButton, is_down: bool) -> None:
        if self.net_server.remote_controller_id != device_id:
            return
        self.input_injector.inject_mouse_button(button, is_down)

    def _on_peer_key_event(self, device_id: str, vk: int, scan: int, is_down: bool, is_ext: bool) -> None:
        if self.net_server.remote_controller_id != device_id:
            return
        self.input_injector.inject_key(vk, scan, is_down, is_ext)

    def _on_peer_release_inputs(self, device_id: str) -> None:
        if self.net_server.remote_controller_id != device_id:
            return
        self.input_injector.release_all_inputs()

    def _on_peer_release_server(self, device_id: str, _reason: str) -> None:
        if self.net_server.clear_remote_controller_if(device_id):
            self._peer_physical_anchor = None
            self.input_injector.leave_screen()
            self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")

    def _on_local_clipboard_change(self, text: str) -> None:
        if self.settings.clipboard_sync_enabled:
            self.net_server.broadcast_clipboard(text)

    def _on_remote_clipboard(self, device_id: str, text: str) -> None:
        if not self.settings.clipboard_sync_enabled:
            return
        self.clipboard.apply_remote_text(text)
        self.net_server.broadcast_clipboard(text, exclude_device_id=device_id)


def _run_pyqt_server(controller: CrossFlowServerController, instance_guard: SingleInstanceGuard) -> int:
    from PyQt6.QtCore import QObject, Qt, pyqtSignal
    from PyQt6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
    from PyQt6.QtWidgets import QApplication, QMenu, QSystemTrayIcon
    from server_windows.settings_gui import SettingsWindow

    class _QtBridge(QObject):
        clients_changed = pyqtSignal()
        mode_changed = pyqtSignal(str, str)
        toast_requested = pyqtSignal(str, str)

    def _make_tray_icon(color_hex: str) -> QIcon:
        pm = QPixmap(64, 64)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setBrush(QColor(color_hex))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawRoundedRect(6, 6, 52, 52, 14, 14)
        p.setPen(QColor("#FFFFFF"))
        p.setBrush(QColor("#FFFFFF"))
        p.drawRoundedRect(14, 20, 16, 22, 3, 3)
        p.drawRoundedRect(34, 20, 16, 22, 3, 3)
        p.end()
        return QIcon(pm)

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName(APP_NAME)

    qt_bridge = _QtBridge()
    controller.signals.clients_changed.connect(lambda: qt_bridge.clients_changed.emit())
    controller.signals.mode_changed.connect(lambda m, d: qt_bridge.mode_changed.emit(m, d))
    controller.signals.toast_requested.connect(lambda t, m: qt_bridge.toast_requested.emit(t, m))

    window = SettingsWindow(
        settings=controller.settings,
        device_store=controller.device_store,
        topology_store=controller.topology_store,
        pairing_manager=controller.pairing_manager,
        get_monitors_fn=controller.get_monitors,
        get_connected_ids_fn=controller.net_server.get_connected_device_ids,
        on_refresh_monitors=controller.refresh_monitors,
        on_topology_changed=controller.reload_topology,
        on_settings_saved=controller.apply_settings,
        on_disconnect_device=controller.net_server.disconnect_device,
        on_connect_android=controller.connect_android_device,
        on_disconnect_android=controller.disconnect_android_device,
        on_panic_test=lambda: controller.panic_release("설정 창 수동 복귀"),
    )

    icon_local = _make_tray_icon("#2563EB")
    icon_remote = _make_tray_icon("#10B981")

    tray = QSystemTrayIcon(icon_local, app)
    tray.setToolTip(f"{APP_NAME} 서버 - 로컬 제어 중")

    menu = QMenu()
    act_status = QAction("상태: 로컬 메인 PC 제어 중")
    act_status.setEnabled(False)
    menu.addAction(act_status)
    menu.addSeparator()

    act_open = QAction("기기 등록 및 디스플레이 배치 열기...")
    act_open.triggered.connect(lambda: (window.refresh_all(), window.show(), window.raise_(), window.activateWindow()))
    menu.addAction(act_open)

    act_pin = QAction("6자리 페어링 PIN 빠른 생성...")
    act_pin.triggered.connect(window.start_quick_pin_pairing)
    menu.addAction(act_pin)

    act_panic = QAction("비상 탈출 (메인 PC로 즉시 복귀)")
    act_panic.triggered.connect(lambda: controller.panic_release("트레이 메뉴 비상 탈출"))
    menu.addAction(act_panic)

    act_clip = QAction("클립보드 동기화 사용")
    act_clip.setCheckable(True)
    act_clip.setChecked(controller.settings.clipboard_sync_enabled)

    def _toggle_clip(checked: bool) -> None:
        controller.settings.clipboard_sync_enabled = checked
        controller.clipboard.enabled = checked
        save_settings(controller.settings)

    act_clip.toggled.connect(_toggle_clip)
    menu.addAction(act_clip)
    menu.addSeparator()

    act_quit = QAction("CrossFlow 서버 종료")

    def _quit() -> None:
        controller.stop()
        instance_guard.release()
        tray.hide()
        app.quit()

    act_quit.triggered.connect(_quit)
    menu.addAction(act_quit)

    tray.setContextMenu(menu)
    tray.activated.connect(
        lambda reason: (window.refresh_all(), window.show(), window.raise_(), window.activateWindow())
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick
        else None
    )
    tray.show()

    def _on_mode(mode: str, detail: str) -> None:
        cnt = len(controller.net_server.get_connected_device_ids())
        act_status.setText(f"상태: {detail} (연결 {cnt}대)")
        tray.setToolTip(f"{APP_NAME} 서버 - {detail}")
        tray.setIcon(icon_remote if mode == "remote" else icon_local)

    qt_bridge.mode_changed.connect(_on_mode)
    qt_bridge.clients_changed.connect(
        lambda: (
            window.refresh_all(),
            _on_mode(
                "remote" if controller.input_hook.is_remote_mode else "local",
                "원격 제어 중" if controller.input_hook.is_remote_mode else "로컬 메인 PC 제어 중",
            ),
        )
    )
    qt_bridge.toast_requested.connect(
        lambda title, msg: tray.showMessage(title, msg, QSystemTrayIcon.MessageIcon.Warning, 3000)
    )

    controller.start()
    window.show()
    tray.showMessage(
        f"{APP_NAME} 서버 실행됨",
        f"비상 탈출 단축키: {controller.settings.panic_hotkey}",
        QSystemTrayIcon.MessageIcon.Information,
        3000,
    )
    return app.exec()


def main() -> int:
    enable_dpi_awareness()

    # Prevent duplicate server instances from fighting over ports/hooks (#12)
    instance_guard = SingleInstanceGuard("Global\\CrossFlowServerSingleInstance")
    if not instance_guard.acquire():
        msg = "CrossFlow 서버가 이미 실행 중입니다.\n실행 중인 창 또는 시스템 트레이를 확인해 주세요."
        logger.warning(msg)
        try:
            import tkinter as tk
            from tkinter import messagebox

            r = tk.Tk()
            r.withdraw()
            messagebox.showwarning(APP_NAME, msg)
            r.destroy()
        except Exception:
            pass
        return 1

    signals = ServerSignals()
    controller = CrossFlowServerController(signals)

    try:
        try:
            import PyQt6.QtWidgets  # noqa: F401
            pyqt_ok = True
        except Exception as exc:
            logger.warning(
                "PyQt6를 불러올 수 없어 내장 Tkinter UI로 자동 전환합니다. (사유: %s)",
                exc,
            )
            pyqt_ok = False

        if pyqt_ok:
            return _run_pyqt_server(controller, instance_guard)

        from server_windows.tk_gui import run_tk_server_app

        return run_tk_server_app(controller, instance_guard)
    finally:
        instance_guard.release()


if __name__ == "__main__":
    raise SystemExit(main())
