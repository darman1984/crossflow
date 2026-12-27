"""CrossFlow Windows Client entry point: System Tray + Auto-Discovery & 6-digit PIN Pairing UI."""

from __future__ import annotations

import argparse
import logging
import sys
import threading
from pathlib import Path
from typing import Optional

# Ensure project root is importable when launched directly via script path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from client_windows.net_client import (
    ClientCredentialStore,
    CrossFlowNetClient,
    DiscoveredServer,
    discover_servers,
)
from server_windows.monitor_info import enable_dpi_awareness
from shared.config import APP_NAME, CONTROL_PORT, load_settings, save_settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("crossflow.client")


def _run_gui(args: argparse.Namespace) -> int:
    from PyQt6.QtCore import QObject, Qt, pyqtSignal
    from PyQt6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
    from PyQt6.QtWidgets import (
        QApplication,
        QDialog,
        QFormLayout,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMenu,
        QMessageBox,
        QPushButton,
        QSystemTrayIcon,
        QVBoxLayout,
    )

    def make_tray_icon(color_hex: str) -> QIcon:
        pm = QPixmap(64, 64)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setBrush(QColor(color_hex))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawRoundedRect(6, 6, 52, 52, 14, 14)
        p.setBrush(QColor("#FFFFFF"))
        p.drawEllipse(22, 22, 20, 20)
        p.end()
        return QIcon(pm)

    class ClientBridgeSignals(QObject):
        status_changed = pyqtSignal(str, str)
        pairing_needed = pyqtSignal(str, str, int, str)

    class PairingDialog(QDialog):
        def __init__(
            self,
            client: CrossFlowNetClient,
            prefill_ip: str = "",
            prefill_port: int = CONTROL_PORT,
            notice: str = "",
        ) -> None:
            super().__init__()
            self.client = client
            self.setWindowTitle(f"{APP_NAME} 클라이언트 - 서버 연결 및 PIN 페어링")
            self.setMinimumWidth(460)

            layout = QVBoxLayout(self)

            self.notice_label = QLabel(
                notice
                or "메인 PC(서버)의 '기기 등록' 탭에서 [PIN 생성]을 누른 뒤 6자리 PIN을 입력하세요."
            )
            self.notice_label.setWordWrap(True)
            self.notice_label.setStyleSheet("color: #334155; padding: 4px 0;")
            layout.addWidget(self.notice_label)

            row = QHBoxLayout()
            row.addWidget(QLabel("동일 LAN 내 발견된 서버:"))
            self.btn_scan = QPushButton("다시 탐색")
            self.btn_scan.clicked.connect(self._scan_servers)
            row.addStretch()
            row.addWidget(self.btn_scan)
            layout.addLayout(row)

            self.server_list = QListWidget()
            self.server_list.setMaximumHeight(130)
            self.server_list.itemClicked.connect(self._on_server_selected)
            layout.addWidget(self.server_list)

            form = QFormLayout()
            self.ip_edit = QLineEdit(prefill_ip)
            self.ip_edit.setPlaceholderText("예: 192.168.0.10")
            self.port_edit = QLineEdit(str(prefill_port))
            self.pin_edit = QLineEdit()
            self.pin_edit.setPlaceholderText("6자리 숫자 PIN (예: 482910)")
            self.pin_edit.setMaxLength(6)
            form.addRow("서버 IP:", self.ip_edit)
            form.addRow("제어 포트:", self.port_edit)
            form.addRow("6자리 PIN:", self.pin_edit)
            layout.addLayout(form)

            btns = QHBoxLayout()
            self.btn_pair = QPushButton("PIN 페어링 및 연결")
            self.btn_pair.setDefault(True)
            self.btn_pair.clicked.connect(self._do_pair)
            self.btn_connect = QPushButton("기존 토큰으로 연결")
            self.btn_connect.clicked.connect(self._do_direct_connect)
            self.btn_close = QPushButton("닫기")
            self.btn_close.clicked.connect(self.reject)
            btns.addWidget(self.btn_pair)
            btns.addWidget(self.btn_connect)
            btns.addStretch()
            btns.addWidget(self.btn_close)
            layout.addLayout(btns)

            self._discovered: list[DiscoveredServer] = []
            self._scan_servers()

        def _scan_servers(self) -> None:
            self.btn_scan.setEnabled(False)
            self.btn_scan.setText("탐색 중...")
            self.server_list.clear()

            def worker() -> None:
                found = discover_servers(self.client.settings.discovery_port, timeout=1.5)
                QApplication.instance().postEvent  # ensure app alive
                self._discovered = found

            # Run quick synchronous scan or thread + timer
            found = discover_servers(self.client.settings.discovery_port, timeout=1.2)
            self._discovered = found
            self.btn_scan.setEnabled(True)
            self.btn_scan.setText("다시 탐색")

            if not found:
                item = QListWidgetItem("발견된 서버가 없습니다. 메인 PC에서 CrossFlow 서버를 실행했는지 확인하세요.")
                item.setFlags(Qt.ItemFlag.NoItemFlags)
                self.server_list.addItem(item)
                return

            for srv in found:
                tag = " [PIN 페어링 대기중]" if srv.pairing_active else ""
                item = QListWidgetItem(f"{srv.server_name}  ({srv.ip}:{srv.control_port}){tag}")
                item.setData(Qt.ItemDataRole.UserRole, srv)
                self.server_list.addItem(item)

            if not self.ip_edit.text().strip() and found:
                self.ip_edit.setText(found[0].ip)
                self.port_edit.setText(str(found[0].control_port))

        def _on_server_selected(self, item: QListWidgetItem) -> None:
            srv = item.data(Qt.ItemDataRole.UserRole)
            if isinstance(srv, DiscoveredServer):
                self.ip_edit.setText(srv.ip)
                self.port_edit.setText(str(srv.control_port))

        def _do_pair(self) -> None:
            ip = self.ip_edit.text().strip()
            pin = self.pin_edit.text().strip()
            try:
                port = int(self.port_edit.text().strip() or CONTROL_PORT)
            except ValueError:
                QMessageBox.warning(self, APP_NAME, "포트 번호가 올바르지 않습니다.")
                return
            if not ip:
                QMessageBox.warning(self, APP_NAME, "서버 IP를 입력하거나 목록에서 선택하세요.")
                return
            if len(pin) != 6 or not pin.isdigit():
                QMessageBox.warning(self, APP_NAME, "6자리 숫자 PIN을 입력하세요.")
                return

            self.btn_pair.setEnabled(False)
            ok, msg = self.client.pair_with_server(ip, port, pin)
            self.btn_pair.setEnabled(True)
            if ok:
                QMessageBox.information(self, APP_NAME, msg)
                self.accept()
            else:
                QMessageBox.critical(self, APP_NAME, msg)

        def _do_direct_connect(self) -> None:
            ip = self.ip_edit.text().strip()
            if not ip:
                QMessageBox.warning(self, APP_NAME, "서버 IP를 입력하세요.")
                return
            try:
                port = int(self.port_edit.text().strip() or CONTROL_PORT)
            except ValueError:
                port = CONTROL_PORT
            self.client.set_target_server(ip, port)
            self.accept()

    enable_dpi_awareness()
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setApplicationName(f"{APP_NAME} Client")

    settings = load_settings()
    cred_store = ClientCredentialStore()
    signals = ClientBridgeSignals()

    client = CrossFlowNetClient(
        settings=settings,
        cred_store=cred_store,
        on_status_changed=lambda s, d: signals.status_changed.emit(s, d),
        on_pairing_needed=lambda ip, name, port, reason: signals.pairing_needed.emit(ip, name, port, reason),
    )

    if args.server and args.pin:
        ok, msg = client.pair_with_server(args.server, args.port or settings.control_port, args.pin)
        logger.info("CLI pairing result: ok=%s, msg=%s", ok, msg)

    icon_connected = make_tray_icon("#10B981")
    icon_controlling = make_tray_icon("#2563EB")
    icon_waiting = make_tray_icon("#F59E0B")
    icon_disconnected = make_tray_icon("#64748B")

    tray = QSystemTrayIcon(icon_disconnected, app)
    tray.setToolTip(f"{APP_NAME} Client - 시작 중")

    menu = QMenu()
    status_action = QAction("상태: 시작 중")
    status_action.setEnabled(False)
    menu.addAction(status_action)
    menu.addSeparator()

    dialog_holder: dict[str, Optional[PairingDialog]] = {"dlg": None}

    def open_pairing_dialog(ip: str = "", port: int = CONTROL_PORT, notice: str = "") -> None:
        existing = dialog_holder.get("dlg")
        if existing is not None and existing.isVisible():
            existing.raise_()
            existing.activateWindow()
            return
        dlg = PairingDialog(client, prefill_ip=ip, prefill_port=port, notice=notice)
        dialog_holder["dlg"] = dlg
        dlg.exec()
        dialog_holder["dlg"] = None

    act_pair = QAction("서버 연결 / PIN 페어링...")
    act_pair.triggered.connect(lambda: open_pairing_dialog())
    menu.addAction(act_pair)

    act_reconnect = QAction("지금 재연결")
    act_reconnect.triggered.connect(client.reconnect_now)
    menu.addAction(act_reconnect)

    act_clip = QAction("클립보드 동기화 사용")
    act_clip.setCheckable(True)
    act_clip.setChecked(settings.clipboard_sync_enabled)

    def toggle_clip(checked: bool) -> None:
        settings.clipboard_sync_enabled = checked
        client.clipboard.enabled = checked
        save_settings(settings)

    act_clip.toggled.connect(toggle_clip)
    menu.addAction(act_clip)

    act_reset = QAction("저장된 페어링 초기화")

    def reset_pairing() -> None:
        client.reset_pairing()
        tray.showMessage(APP_NAME, "저장된 페어링 토큰을 삭제했습니다.", QSystemTrayIcon.MessageIcon.Information, 2500)

    act_reset.triggered.connect(reset_pairing)
    menu.addAction(act_reset)
    menu.addSeparator()

    act_quit = QAction("종료")

    def quit_app() -> None:
        client.stop()
        tray.hide()
        app.quit()

    act_quit.triggered.connect(quit_app)
    menu.addAction(act_quit)

    tray.setContextMenu(menu)
    tray.activated.connect(
        lambda reason: open_pairing_dialog() if reason == QSystemTrayIcon.ActivationReason.DoubleClick else None
    )
    tray.show()

    def on_status(state: str, detail: str) -> None:
        status_action.setText(f"상태: {detail}")
        tray.setToolTip(f"{APP_NAME} Client - {detail}")
        if state == "controlling":
            tray.setIcon(icon_controlling)
        elif state == "connected":
            tray.setIcon(icon_connected)
        elif state in ("connecting", "searching", "reconnecting", "pairing_required"):
            tray.setIcon(icon_waiting)
        else:
            tray.setIcon(icon_disconnected)

    pairing_prompted = {"done": False}

    def on_pair_needed(ip: str, _name: str, port: int, reason: str) -> None:
        if not pairing_prompted["done"]:
            pairing_prompted["done"] = True
            open_pairing_dialog(ip=ip, port=port, notice=reason)

    signals.status_changed.connect(on_status)
    signals.pairing_needed.connect(on_pair_needed)

    client.start(server_ip=args.server, control_port=args.port)
    tray.showMessage(
        f"{APP_NAME} 클라이언트 실행됨",
        "메인 PC를 자동 탐색합니다. 최초 실행 시 트레이 아이콘을 더블클릭해 PIN을 입력하세요.",
        QSystemTrayIcon.MessageIcon.Information,
        3000,
    )

    return app.exec()


def main() -> int:
    parser = argparse.ArgumentParser(description="CrossFlow Windows Client")
    parser.add_argument("--server", help="CrossFlow server IP address", default=None)
    parser.add_argument("--port", type=int, help="CrossFlow server TCP control port", default=None)
    parser.add_argument("--pin", help="Optional 6-digit pairing PIN", default=None)
    args = parser.parse_args()
    return _run_gui(args)


if __name__ == "__main__":
    raise SystemExit(main())
