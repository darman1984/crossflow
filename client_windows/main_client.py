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


def _run_tk_gui(args: argparse.Namespace) -> int:
    """Built-in Tkinter Client GUI fallback (works under Windows 11 Smart App Control)."""
    import queue
    import tkinter as tk
    from tkinter import messagebox, ttk

    enable_dpi_awareness()
    settings = load_settings()
    cred_store = ClientCredentialStore()
    ui_queue: queue.SimpleQueue[tuple[str, tuple]] = queue.SimpleQueue()

    client = CrossFlowNetClient(
        settings=settings,
        cred_store=cred_store,
        on_status_changed=lambda s, d: ui_queue.put(("status", (s, d))),
        on_pairing_needed=lambda ip, name, port, reason: ui_queue.put(("pair", (ip, name, port, reason))),
    )

    if args.server and args.pin:
        ok, msg = client.pair_with_server(args.server, args.port or settings.control_port, args.pin)
        logger.info("CLI pairing result: ok=%s, msg=%s", ok, msg)

    root = tk.Tk()
    root.title(f"{APP_NAME} 클라이언트 - 서버 연결 및 PIN 페어링")
    root.geometry("540x480")
    root.minsize(480, 420)

    main_frame = ttk.Frame(root, padding=12)
    main_frame.pack(fill="both", expand=True)

    status_var = tk.StringVar(value="상태: 시작 중...")
    status_lbl = tk.Label(main_frame, textvariable=status_var, font=("Segoe UI", 10, "bold"), fg="#1D4ED8")
    status_lbl.pack(anchor="w", pady=(0, 8))

    # Discovered servers box
    scan_row = ttk.Frame(main_frame)
    scan_row.pack(fill="x")
    ttk.Label(scan_row, text="동일 LAN 내 발견된 메인 PC(서버):").pack(side="left")

    discovered: list[DiscoveredServer] = []
    server_list = tk.Listbox(main_frame, height=5)
    server_list.pack(fill="x", pady=(4, 8))

    ip_var = tk.StringVar(value=args.server or cred_store.get().server_ip or "")
    port_var = tk.StringVar(value=str(args.port or cred_store.get().control_port or settings.control_port))
    pin_var = tk.StringVar(value=args.pin or "")

    def scan_servers() -> None:
        server_list.delete(0, tk.END)
        server_list.insert(tk.END, "탐색 중...")
        root.update_idletasks()
        found = discover_servers(settings.discovery_port, timeout=1.3)
        discovered.clear()
        discovered.extend(found)
        server_list.delete(0, tk.END)
        if not found:
            server_list.insert(tk.END, "발견된 서버가 없습니다. 메인 PC에서 run_server.bat 실행 및 방화벽 허용을 확인하세요.")
            return
        for srv in found:
            tag = " [PIN 페어링 대기중]" if srv.pairing_active else ""
            server_list.insert(tk.END, f"{srv.server_name}  ({srv.ip}:{srv.control_port}){tag}")
        if not ip_var.get().strip():
            ip_var.set(found[0].ip)
            port_var.set(str(found[0].control_port))

    def on_select(_evt: object) -> None:
        sel = server_list.curselection()
        if sel and sel[0] < len(discovered):
            srv = discovered[sel[0]]
            ip_var.set(srv.ip)
            port_var.set(str(srv.control_port))

    server_list.bind("<<ListboxSelect>>", on_select)
    ttk.Button(scan_row, text="다시 탐색", command=scan_servers).pack(side="right")

    # Connection & PIN form
    form = ttk.LabelFrame(main_frame, text="서버 연결 및 6자리 PIN 페어링", padding=10)
    form.pack(fill="x", pady=(0, 8))

    for label, var, hint in (
        ("서버 IP:", ip_var, "예: 192.168.0.10"),
        ("제어 포트:", port_var, "45101"),
        ("6자리 PIN:", pin_var, "메인 PC의 6자리 숫자"),
    ):
        row = ttk.Frame(form)
        row.pack(fill="x", pady=3)
        ttk.Label(row, text=label, width=12).pack(side="left")
        ttk.Entry(row, textvariable=var, width=26).pack(side="left", padx=4)
        ttk.Label(row, text=hint, foreground="#64748B").pack(side="left")

    def do_pair() -> None:
        ip = ip_var.get().strip()
        pin = pin_var.get().strip()
        try:
            port = int(port_var.get().strip() or CONTROL_PORT)
        except ValueError:
            messagebox.showwarning(APP_NAME, "포트 번호가 올바르지 않습니다.")
            return
        if not ip:
            messagebox.showwarning(APP_NAME, "서버 IP를 입력하거나 목록에서 선택하세요.")
            return
        if len(pin) != 6 or not pin.isdigit():
            messagebox.showwarning(APP_NAME, "6자리 숫자 PIN을 입력하세요.")
            return
        ok, msg = client.pair_with_server(ip, port, pin)
        if ok:
            messagebox.showinfo(APP_NAME, msg)
        else:
            messagebox.showerror(APP_NAME, msg)

    def do_connect() -> None:
        ip = ip_var.get().strip()
        if not ip:
            messagebox.showwarning(APP_NAME, "서버 IP를 입력하세요.")
            return
        try:
            port = int(port_var.get().strip() or CONTROL_PORT)
        except ValueError:
            port = CONTROL_PORT
        client.set_target_server(ip, port)

    btn_row = ttk.Frame(form)
    btn_row.pack(fill="x", pady=(8, 0))
    ttk.Button(btn_row, text="PIN 페어링 및 연결", command=do_pair).pack(side="left", padx=(0, 6))
    ttk.Button(btn_row, text="기존 토큰으로 연결", command=do_connect).pack(side="left", padx=(0, 6))
    ttk.Button(btn_row, text="지금 재연결", command=client.reconnect_now).pack(side="left")

    # Options & bottom controls
    opt_row = ttk.Frame(main_frame)
    opt_row.pack(fill="x", pady=(4, 8))
    clip_var = tk.BooleanVar(value=settings.clipboard_sync_enabled)

    def toggle_clip() -> None:
        settings.clipboard_sync_enabled = bool(clip_var.get())
        client.clipboard.enabled = settings.clipboard_sync_enabled
        save_settings(settings)

    ttk.Checkbutton(opt_row, text="양방향 클립보드 동기화 사용", variable=clip_var, command=toggle_clip).pack(
        side="left"
    )

    def reset_pair() -> None:
        client.reset_pairing()
        messagebox.showinfo(APP_NAME, "저장된 페어링 토큰을 삭제했습니다.")

    ttk.Button(opt_row, text="페어링 초기화", command=reset_pair).pack(side="right")

    from shared.win32_tray import TrayMenuItem, Win32TrayIcon

    tray_holder: dict[str, Optional[Win32TrayIcon]] = {"tray": None}
    hidden_notice_shown = {"done": False}

    def show_window() -> None:
        root.deiconify()
        root.lift()
        try:
            root.focus_force()
        except Exception:
            pass

    def hide_to_tray() -> None:
        root.withdraw()
        tr = tray_holder.get("tray")
        if tr is not None and not hidden_notice_shown["done"]:
            hidden_notice_shown["done"] = True
            tr.show_balloon(
                f"{APP_NAME} 클라이언트 백그라운드 실행 중",
                "트레이 아이콘을 클릭하면 창을 다시 열 수 있습니다. 종료는 트레이 우클릭 메뉴를 사용하세요.",
            )

    def quit_completely() -> None:
        tr = tray_holder.get("tray")
        if tr is not None:
            tr.stop()
        client.stop()
        root.destroy()

    bottom_row = ttk.Frame(main_frame)
    bottom_row.pack(fill="x", pady=(4, 0))
    ttk.Button(bottom_row, text="트레이로 숨기기", command=hide_to_tray).pack(side="left")
    ttk.Button(bottom_row, text="완전 종료", command=quit_completely).pack(side="right")

    def pump() -> None:
        while True:
            try:
                ev, payload = ui_queue.get_nowait()
            except queue.Empty:
                break
            if ev == "status":
                state, detail = payload
                status_var.set(f"상태: {detail}")
                color = "#059669" if state in ("connected", "controlling") else ("#D97706" if state != "disconnected" else "#475569")
                status_lbl.config(fg=color)
                tr = tray_holder.get("tray")
                if tr is not None:
                    tray_color = (
                        "#2563EB"
                        if state == "controlling"
                        else ("#10B981" if state == "connected" else ("#F59E0B" if state != "disconnected" else "#64748B"))
                    )
                    tr.update(tooltip=f"{APP_NAME} 클라이언트 - {detail}", color_hex=tray_color)
            elif ev == "pair":
                ip, _name, port, reason = payload
                if ip and not ip_var.get().strip():
                    ip_var.set(ip)
                    port_var.set(str(port))
                status_var.set(f"상태: {reason}")
                show_window()
            elif ev == "show":
                show_window()
            elif ev == "quit":
                quit_completely()
                return
        root.after(200, pump)

    def build_tray_menu() -> list[TrayMenuItem]:
        _st, detail = client.status
        return [
            TrayMenuItem(f"CrossFlow 클라이언트: {detail}", enabled=False),
            TrayMenuItem("", separator=True),
            TrayMenuItem("연결 / PIN 페어링 창 열기", callback=lambda: ui_queue.put(("show", ()))),
            TrayMenuItem("지금 재연결", callback=client.reconnect_now),
            TrayMenuItem("", separator=True),
            TrayMenuItem("CrossFlow 클라이언트 완전 종료", callback=lambda: ui_queue.put(("quit", ()))),
        ]

    tray = Win32TrayIcon(
        tooltip=f"{APP_NAME} 클라이언트 - 시작 중",
        color_hex="#64748B",
        menu_builder=build_tray_menu,
        on_activate=lambda: ui_queue.put(("show", ())),
    )
    if tray.start():
        tray_holder["tray"] = tray
        root.protocol("WM_DELETE_WINDOW", hide_to_tray)
    else:
        root.protocol("WM_DELETE_WINDOW", quit_completely)

    client.start(server_ip=args.server, control_port=args.port)

    # Already paired -> start silently in the system tray!
    if tray_holder["tray"] is not None and bool(cred_store.get().psk):
        root.withdraw()
        tray_holder["tray"].show_balloon(
            f"{APP_NAME} 클라이언트 백그라운드 시작됨",
            "메인 PC에 자동 연결합니다. 설정은 트레이 아이콘을 클릭하세요.",
        )
    else:
        root.after(150, scan_servers)

    root.after(200, pump)
    root.mainloop()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CrossFlow Windows Client")
    parser.add_argument("--server", help="CrossFlow server IP address", default=None)
    parser.add_argument("--port", type=int, help="CrossFlow server TCP control port", default=None)
    parser.add_argument("--pin", help="Optional 6-digit pairing PIN", default=None)
    args = parser.parse_args()
    try:
        import PyQt6.QtWidgets  # noqa: F401
        return _run_gui(args)
    except Exception as exc:
        logger.warning("PyQt6를 불러올 수 없어 내장 Tkinter UI로 자동 전환합니다. (사유: %s)", exc)
        return _run_tk_gui(args)


if __name__ == "__main__":
    raise SystemExit(main())
