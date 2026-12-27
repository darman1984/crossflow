"""CrossFlow Windows Main PC (Server) entry point: System Tray + Core KVM Controller."""

from __future__ import annotations

import logging
import sys
import threading
import time
from pathlib import Path
from typing import Optional

# Ensure project root is importable when invoked directly
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from PyQt6.QtCore import QObject, Qt, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PyQt6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

from client_android.adb_uhid_bridge import AdbUhidBridge
from server_windows.clipboard_sync import ClipboardSyncManager
from server_windows.edge_detector import EdgeDetector
from server_windows.input_hook import LowLevelInputHook
from server_windows.monitor_info import (
    compute_virtual_bounds,
    enable_dpi_awareness,
    get_monitors,
    get_primary_monitor,
)
from server_windows.net_server import CrossFlowNetServer
from server_windows.settings_gui import SettingsWindow
from shared.config import APP_NAME, AppSettings, load_settings, save_settings
from shared.crypto_auth import PairingManager
from shared.device_store import DeviceRecord, DeviceStore, MonitorRect, TopologyStore
from shared.protocol import MouseButton, MouseEventType

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("crossflow.server")


class ServerSignals(QObject):
    clients_changed = pyqtSignal()
    mode_changed = pyqtSignal(str, str)  # (mode: 'local'|'remote', detail)
    toast_requested = pyqtSignal(str, str)


class CrossFlowServerController:
    """Orchestrates MonitorInfo, InputHook, EdgeDetector, NetServer, ClipboardSync, and Android UHID."""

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
        )

        self.input_hook = LowLevelInputHook(
            on_local_mouse_move=self._on_local_mouse_move,
            on_remote_mouse=self._on_remote_mouse,
            on_remote_key=self._on_remote_key,
            on_panic=self._on_panic,
            mouse_sensitivity=self.settings.mouse_sensitivity,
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
            # Ensure every registered device has an up-to-date node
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

    def apply_settings(self, settings: AppSettings) -> None:
        self.settings = settings
        self.edge_detector.update_options(
            edge_margin_px=settings.edge_trigger_margin_px,
            enable_corner_deadzone=settings.enable_corner_deadzone,
            corner_deadzone_px=settings.corner_deadzone_px,
            edge_dwell_ms=settings.edge_dwell_ms,
        )
        self.input_hook.set_mouse_sensitivity(settings.mouse_sensitivity)
        self.clipboard.enabled = settings.clipboard_sync_enabled

    def start(self) -> None:
        self.net_server.start()
        self.clipboard.start()
        ok = self.input_hook.start()
        if not ok:
            logger.warning("Low-level Win32 input hook could not be installed.")
        self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")

        # Try connecting previously registered Android devices in the background
        threading.Thread(target=self._auto_connect_android_devices, daemon=True).start()

    def stop(self) -> None:
        self.panic_release("서버 종료")
        self.input_hook.stop()
        self.clipboard.stop()
        for did in list(self._android_bridges.keys()):
            self.disconnect_android_device(did)
        self.net_server.stop()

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
            self.net_server.unregister_virtual_target(device_id)
            bridge.disconnect()

    # ------------------------------------------------------------------
    # KVM Switching & Safety Handlers
    # ------------------------------------------------------------------
    def _on_local_mouse_move(self, x: int, y: int) -> None:
        now = time.monotonic()
        if now < self._return_cooldown_until:
            return

        connected = self.net_server.get_connected_device_ids()
        if not connected:
            return

        tr = self.edge_detector.check_cursor(x, y, connected_ids=connected, now=now)
        if tr is None:
            return

        if self.net_server.send_enter_screen(tr.target_node_id, tr.target_entry_edge, tr.norm_pos):
            self.input_hook.enter_remote_mode()
            rec = self.device_store.get(tr.target_node_id)
            label = rec.name if rec else tr.target_node_id
            self.signals.mode_changed.emit("remote", f"원격 제어 중: {label}")

    def _on_remote_mouse(self, ev_type: MouseEventType, btn: MouseButton, dx: int, dy: int) -> None:
        self.net_server.send_mouse_to_active(ev_type, btn, dx, dy)

    def _on_remote_key(self, vk: int, scan: int, is_down: bool, is_ext: bool) -> None:
        self.net_server.send_key_to_active(vk, scan, is_down, is_ext)

    def _on_remote_leave(self, device_id: str, return_edge: str, norm_pos: float) -> None:
        if self.net_server.active_target_id != device_id and not self.input_hook.is_remote_mode:
            return
        rx, ry = self.edge_detector.map_return_point(device_id, return_edge, norm_pos, inset_px=10)
        self._return_cooldown_until = time.monotonic() + 0.18
        self.net_server.set_active_target(None)
        self.input_hook.exit_remote_mode(restore_pos=(rx, ry))
        self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")

    def panic_release(self, reason: str = "사용자 비상 탈출") -> None:
        active = self.net_server.active_target_id
        self._return_cooldown_until = time.monotonic() + 0.35
        self.input_hook.exit_remote_mode()
        if active:
            self.net_server.send_leave_and_release(active, reason=reason)
        self.signals.mode_changed.emit("local", "로컬 메인 PC 제어 중")

    def _on_panic(self, reason: str) -> None:
        logger.warning("PANIC SWITCH activated: %s", reason)
        self.panic_release(reason)
        self.signals.toast_requested.emit("비상 탈출(Panic Switch)", f"메인 PC로 즉시 복귀했습니다. ({reason})")

    def _on_active_client_lost(self, device_id: str, reason: str) -> None:
        logger.warning("Active target lost (%s): %s", device_id, reason)
        if self.input_hook.is_remote_mode or self.net_server.active_target_id == device_id:
            self.panic_release(reason)
            self.signals.toast_requested.emit("연결 끊김 안전 복귀", f"원격 기기 연결이 끊겨 메인 PC로 복귀했습니다. ({reason})")
        self.signals.clients_changed.emit()

    def _on_clients_changed(self) -> None:
        self.reload_topology()
        self.signals.clients_changed.emit()

    def _on_local_clipboard_change(self, text: str) -> None:
        if self.settings.clipboard_sync_enabled:
            self.net_server.broadcast_clipboard(text)

    def _on_remote_clipboard(self, device_id: str, text: str) -> None:
        if not self.settings.clipboard_sync_enabled:
            return
        self.clipboard.apply_remote_text(text)
        # Relay to other connected clients as well
        self.net_server.broadcast_clipboard(text, exclude_device_id=device_id)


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
    # Two linked monitor squares glyph
    p.drawRoundedRect(14, 20, 16, 22, 3, 3)
    p.drawRoundedRect(34, 20, 16, 22, 3, 3)
    p.end()
    return QIcon(pm)


def main() -> int:
    enable_dpi_awareness()
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName(APP_NAME)

    signals = ServerSignals()
    controller = CrossFlowServerController(signals)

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

    signals.mode_changed.connect(_on_mode)
    signals.clients_changed.connect(
        lambda: (
            window.refresh_all(),
            _on_mode(
                "remote" if controller.input_hook.is_remote_mode else "local",
                "원격 제어 중" if controller.input_hook.is_remote_mode else "로컬 메인 PC 제어 중",
            ),
        )
    )
    signals.toast_requested.connect(
        lambda title, msg: tray.showMessage(title, msg, QSystemTrayIcon.MessageIcon.Warning, 3000)
    )

    controller.start()

    # Open settings window on startup so user can immediately register devices / arrange topology
    window.show()
    tray.showMessage(
        f"{APP_NAME} 서버 실행됨",
        "비상 탈출 단축키: Scroll Lock 또는 Ctrl+Alt+Esc",
        QSystemTrayIcon.MessageIcon.Information,
        3000,
    )

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
