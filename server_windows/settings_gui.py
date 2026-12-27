"""PyQt6 Server Settings GUI: Device Registration, Drag-and-Drop Display Topology, and Safety Options."""

from __future__ import annotations

import socket
from typing import Callable, Optional

from PyQt6.QtCore import QPointF, QRectF, Qt, QTimer
from PyQt6.QtGui import QBrush, QColor, QFont, QMouseEvent, QPainter, QPaintEvent, QPen
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSlider,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from client_android.adb_uhid_bridge import (
    adb_connect_wireless,
    adb_get_device_serialno,
    adb_list_devices,
    adb_pair_wireless,
)
from shared.config import APP_NAME, APP_VERSION, AppSettings, save_settings
from shared.crypto_auth import PairingManager
from shared.device_store import (
    SERVER_NODE_ID,
    DeviceRecord,
    DeviceStore,
    MonitorRect,
    TopologyNode,
    TopologyStore,
)


def _get_local_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


class TopologyCanvas(QWidget):
    """Interactive 2D drag-and-drop canvas for positioning remote displays around the Main PC."""

    SNAP_THRESHOLD_WORLD = 90.0

    def __init__(
        self,
        topology_store: TopologyStore,
        get_monitors_fn: Callable[[], list[MonitorRect]],
        get_connected_ids_fn: Callable[[], set[str]],
        on_topology_changed: Callable[[], None],
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.topology_store = topology_store
        self.get_monitors_fn = get_monitors_fn
        self.get_connected_ids_fn = get_connected_ids_fn
        self.on_topology_changed = on_topology_changed

        self.setMinimumSize(640, 380)
        self.setMouseTracking(True)

        self._nodes: list[TopologyNode] = []
        self._monitors: list[MonitorRect] = []
        self._connected_ids: set[str] = set()

        self._scale = 0.12
        self._offset_x = 120.0
        self._offset_y = 120.0

        self._selected_id: Optional[str] = None
        self._dragging_id: Optional[str] = None
        self._drag_start_world = QPointF()
        self._drag_node_origin = QPointF()
        self._active_snap_seam: Optional[tuple[QPointF, QPointF]] = None

        self.reload()

    def reload(self) -> None:
        self._nodes = self.topology_store.list_nodes()
        self._monitors = self.get_monitors_fn()
        self._connected_ids = self.get_connected_ids_fn()
        self._recompute_viewport()
        self.update()

    def _recompute_viewport(self) -> None:
        if not self._nodes:
            self._scale = 0.12
            self._offset_x = self.width() / 2.0
            self._offset_y = self.height() / 2.0
            return

        min_x = min(n.left for n in self._nodes) - 500.0
        min_y = min(n.top for n in self._nodes) - 400.0
        max_x = max(n.right for n in self._nodes) + 500.0
        max_y = max(n.bottom for n in self._nodes) + 400.0

        world_w = max(max_x - min_x, 2400.0)
        world_h = max(max_y - min_y, 1400.0)

        w = max(self.width(), 400)
        h = max(self.height(), 280)
        self._scale = min((w - 40.0) / world_w, (h - 40.0) / world_h)
        cx = (min_x + max_x) / 2.0
        cy = (min_y + max_y) / 2.0
        self._offset_x = w / 2.0 - cx * self._scale
        self._offset_y = h / 2.0 - cy * self._scale

    def resizeEvent(self, event) -> None:  # type: ignore[override]
        super().resizeEvent(event)
        self._recompute_viewport()

    def _world_to_screen(self, wx: float, wy: float) -> QPointF:
        return QPointF(wx * self._scale + self._offset_x, wy * self._scale + self._offset_y)

    def _screen_to_world(self, sx: float, sy: float) -> QPointF:
        return QPointF((sx - self._offset_x) / self._scale, (sy - self._offset_y) / self._scale)

    def _node_screen_rect(self, node: TopologyNode) -> QRectF:
        tl = self._world_to_screen(node.x, node.y)
        return QRectF(tl.x(), tl.y(), node.width * self._scale, node.height * self._scale)

    def _get_server_node(self) -> Optional[TopologyNode]:
        for n in self._nodes:
            if n.node_id == SERVER_NODE_ID:
                return n
        return None

    def _hit_test(self, pos: QPointF) -> Optional[TopologyNode]:
        # Prefer remote nodes on top of server if overlapping
        for node in reversed(self._nodes):
            if node.node_id == SERVER_NODE_ID:
                continue
            if self._node_screen_rect(node).contains(pos):
                return node
        srv = self._get_server_node()
        if srv and self._node_screen_rect(srv).contains(pos):
            return srv
        return None

    def _apply_magnetic_snap(self, node: TopologyNode, cand_x: float, cand_y: float) -> tuple[float, float]:
        """Snap dragged remote node cleanly to the Server node's left/right/top/bottom edges."""
        srv = self._get_server_node()
        self._active_snap_seam = None
        if srv is None:
            return cand_x, cand_y

        tol = self.SNAP_THRESHOLD_WORLD
        x, y = cand_x, cand_y

        # Check horizontal adjacency (Right / Left of server)
        v_overlap = min(y + node.height, srv.bottom) - max(y, srv.top)
        if v_overlap > -tol:
            if abs(x - srv.right) <= tol:
                x = srv.right
                # Optional top/bottom alignment snap
                if abs(y - srv.top) <= tol * 0.6:
                    y = srv.top
                elif abs((y + node.height) - srv.bottom) <= tol * 0.6:
                    y = srv.bottom - node.height
                y1, y2 = max(y, srv.top), min(y + node.height, srv.bottom)
                if y2 > y1:
                    self._active_snap_seam = (QPointF(srv.right, y1), QPointF(srv.right, y2))
                return x, y
            if abs((x + node.width) - srv.left) <= tol:
                x = srv.left - node.width
                if abs(y - srv.top) <= tol * 0.6:
                    y = srv.top
                elif abs((y + node.height) - srv.bottom) <= tol * 0.6:
                    y = srv.bottom - node.height
                y1, y2 = max(y, srv.top), min(y + node.height, srv.bottom)
                if y2 > y1:
                    self._active_snap_seam = (QPointF(srv.left, y1), QPointF(srv.left, y2))
                return x, y

        # Check vertical adjacency (Top / Bottom of server)
        h_overlap = min(x + node.width, srv.right) - max(x, srv.left)
        if h_overlap > -tol:
            if abs((y + node.height) - srv.top) <= tol:
                y = srv.top - node.height
                if abs(x - srv.left) <= tol * 0.6:
                    x = srv.left
                elif abs((x + node.width) - srv.right) <= tol * 0.6:
                    x = srv.right - node.width
                x1, x2 = max(x, srv.left), min(x + node.width, srv.right)
                if x2 > x1:
                    self._active_snap_seam = (QPointF(x1, srv.top), QPointF(x2, srv.top))
                return x, y
            if abs(y - srv.bottom) <= tol:
                y = srv.bottom
                if abs(x - srv.left) <= tol * 0.6:
                    x = srv.left
                elif abs((x + node.width) - srv.right) <= tol * 0.6:
                    x = srv.right - node.width
                x1, x2 = max(x, srv.left), min(x + node.width, srv.right)
                if x2 > x1:
                    self._active_snap_seam = (QPointF(x1, srv.bottom), QPointF(x2, srv.bottom))
                return x, y

        return x, y

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() != Qt.MouseButton.LeftButton:
            return
        hit = self._hit_test(event.position())
        if hit is None:
            self._selected_id = None
            self.update()
            return
        self._selected_id = hit.node_id
        if hit.node_id != SERVER_NODE_ID:
            self._dragging_id = hit.node_id
            self._drag_start_world = self._screen_to_world(event.position().x(), event.position().y())
            self._drag_node_origin = QPointF(hit.x, hit.y)
            self.setCursor(Qt.CursorShape.ClosedHandCursor)
        self.update()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        if self._dragging_id:
            node = next((n for n in self._nodes if n.node_id == self._dragging_id), None)
            if node is not None:
                cur = self._screen_to_world(event.position().x(), event.position().y())
                dx = cur.x() - self._drag_start_world.x()
                dy = cur.y() - self._drag_start_world.y()
                nx, ny = self._apply_magnetic_snap(
                    node, self._drag_node_origin.x() + dx, self._drag_node_origin.y() + dy
                )
                node.x = nx
                node.y = ny
                self.update()
        else:
            hit = self._hit_test(event.position())
            if hit and hit.node_id != SERVER_NODE_ID:
                self.setCursor(Qt.CursorShape.OpenHandCursor)
            else:
                self.setCursor(Qt.CursorShape.ArrowCursor)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if self._dragging_id:
            node = next((n for n in self._nodes if n.node_id == self._dragging_id), None)
            if node is not None:
                self.topology_store.set_node_position(node.node_id, node.x, node.y)
                self.on_topology_changed()
            self._dragging_id = None
            self._active_snap_seam = None
            self.setCursor(Qt.CursorShape.ArrowCursor)
            self._recompute_viewport()
            self.update()

    def describe_adjacencies(self) -> str:
        srv = self._get_server_node()
        if srv is None:
            return "메인 PC 모니터 정보 없음"
        links: list[str] = []
        tol = 52.0
        for n in self._nodes:
            if n.node_id == SERVER_NODE_ID or not n.enabled:
                continue
            if abs(n.left - srv.right) <= tol:
                links.append(f"오른쪽 ↔ {n.label}")
            elif abs(n.right - srv.left) <= tol:
                links.append(f"왼쪽 ↔ {n.label}")
            elif abs(n.bottom - srv.top) <= tol:
                links.append(f"위쪽 ↔ {n.label}")
            elif abs(n.top - srv.bottom) <= tol:
                links.append(f"아래쪽 ↔ {n.label}")
        if not links:
            return "등록된 기기를 메인 PC의 상/하/좌/우 경계에 딱 붙도록 드래그하세요."
        return "활성 경계 매핑: " + "  |  ".join(links)

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        # Dark slate canvas background
        painter.fillRect(self.rect(), QColor("#0F172A"))

        # Subtle grid
        grid_pen = QPen(QColor("#1E293B"), 1)
        painter.setPen(grid_pen)
        step = max(24, int(256 * self._scale))
        for gx in range(0, self.width(), step):
            painter.drawLine(gx, 0, gx, self.height())
        for gy in range(0, self.height(), step):
            painter.drawLine(0, gy, self.width(), gy)

        # Draw server node (with individual physical monitors inside)
        srv = self._get_server_node()
        if srv is not None:
            srect = self._node_screen_rect(srv)
            painter.setBrush(QBrush(QColor("#1E3A5F")))
            painter.setPen(QPen(QColor("#38BDF8"), 2))
            painter.drawRoundedRect(srect, 8, 8)

            # Draw individual monitors of Main PC
            for m in self._monitors:
                mtl = self._world_to_screen(m.x, m.y)
                mrect = QRectF(mtl.x() + 2, mtl.y() + 2, m.width * self._scale - 4, m.height * self._scale - 4)
                painter.setBrush(QBrush(QColor("#1D4ED8" if m.is_primary else "#2563EB")))
                painter.setPen(QPen(QColor("#93C5FD"), 1.5))
                painter.drawRoundedRect(mrect, 6, 6)

                painter.setPen(QColor("#FFFFFF"))
                painter.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
                painter.drawText(
                    mrect,
                    Qt.AlignmentFlag.AlignCenter,
                    f"{m.name}\n{m.width}×{m.height} ({int(m.dpi_scale * 100)}%)",
                )

        # Draw remote device nodes
        for node in self._nodes:
            if node.node_id == SERVER_NODE_ID:
                continue
            rect = self._node_screen_rect(node)
            online = node.node_id in self._connected_ids
            selected = node.node_id == self._selected_id

            if not node.enabled:
                fill = QColor("#451A1A")
                border = QColor("#EF4444")
                badge = "차단됨"
            elif node.node_type == "android":
                fill = QColor("#4C1D95" if online else "#2E1065")
                border = QColor("#A78BFA" if online else "#6D28D9")
                badge = "Android · 온라인" if online else "Android · 오프라인"
            else:
                fill = QColor("#065F46" if online else "#1E293B")
                border = QColor("#34D399" if online else "#64748B")
                badge = "Windows · 온라인" if online else "Windows · 오프라인"

            painter.setBrush(QBrush(fill))
            painter.setPen(QPen(QColor("#FACC15") if selected else border, 2.5 if selected else 1.8))
            painter.drawRoundedRect(rect, 10 if node.node_type == "android" else 6, 10 if node.node_type == "android" else 6)

            painter.setPen(QColor("#F8FAFC"))
            painter.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            info = f"{node.label}\n{node.physical_width}×{node.physical_height}\n{badge}"
            painter.drawText(rect.adjusted(4, 4, -4, -4), Qt.AlignmentFlag.AlignCenter, info)

        # Highlight magnetic snap seam when dragging
        if self._active_snap_seam is not None:
            p1 = self._world_to_screen(self._active_snap_seam[0].x(), self._active_snap_seam[0].y())
            p2 = self._world_to_screen(self._active_snap_seam[1].x(), self._active_snap_seam[1].y())
            painter.setPen(QPen(QColor("#22D3EE"), 5))
            painter.drawLine(p1, p2)

        painter.end()


class SettingsWindow(QMainWindow):
    """Main CrossFlow server configuration window with 3 tabs."""

    def __init__(
        self,
        settings: AppSettings,
        device_store: DeviceStore,
        topology_store: TopologyStore,
        pairing_manager: PairingManager,
        get_monitors_fn: Callable[[], list[MonitorRect]],
        get_connected_ids_fn: Callable[[], set[str]],
        on_refresh_monitors: Callable[[], None],
        on_topology_changed: Callable[[], None],
        on_settings_saved: Callable[[AppSettings], None],
        on_disconnect_device: Callable[[str], None],
        on_connect_android: Callable[[DeviceRecord], tuple[bool, str]],
        on_disconnect_android: Callable[[str], None],
        on_panic_test: Callable[[], None],
    ) -> None:
        super().__init__()
        self.settings = settings
        self.device_store = device_store
        self.topology_store = topology_store
        self.pairing_manager = pairing_manager
        self.get_monitors_fn = get_monitors_fn
        self.get_connected_ids_fn = get_connected_ids_fn
        self.on_refresh_monitors = on_refresh_monitors
        self.on_topology_changed = on_topology_changed
        self.on_settings_saved = on_settings_saved
        self.on_disconnect_device = on_disconnect_device
        self.on_connect_android = on_connect_android
        self.on_disconnect_android = on_disconnect_android
        self.on_panic_test = on_panic_test

        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION} - 메인 PC(서버) 관리")
        self.resize(900, 640)

        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)

        self._build_devices_tab()
        self._build_topology_tab()
        self._build_settings_tab()

        # Refresh PIN countdown & live connection statuses every second
        self._ui_timer = QTimer(self)
        self._ui_timer.timeout.connect(self._tick_ui)
        self._ui_timer.start(1000)

        self.refresh_all()

    # ------------------------------------------------------------------
    # Tab 1: Device Registration & Management
    # ------------------------------------------------------------------
    def _build_devices_tab(self) -> None:
        tab = QWidget()
        root = QVBoxLayout(tab)

        # Windows PIN Pairing box
        pin_box = QGroupBox("1. Windows 서브 PC 등록 (6자리 PIN 페어링)")
        pin_layout = QHBoxLayout(pin_box)

        info_col = QVBoxLayout()
        lan_ip = _get_local_lan_ip()
        info_col.addWidget(QLabel(f"이 메인 PC 주소: <b>{lan_ip}:{self.settings.control_port}</b> (동일 LAN 자동 탐색 지원)"))
        self.pin_display = QLabel("PIN 미생성")
        self.pin_display.setFont(QFont("Consolas", 22, QFont.Weight.Bold))
        self.pin_display.setStyleSheet("color: #2563EB; padding: 4px 0;")
        info_col.addWidget(self.pin_display)
        self.pin_timer_label = QLabel("서브 PC에서 CrossFlow 클라이언트를 실행한 뒤 생성된 6자리 PIN을 입력하세요.")
        self.pin_timer_label.setStyleSheet("color: #475569;")
        info_col.addWidget(self.pin_timer_label)
        pin_layout.addLayout(info_col, stretch=1)

        btn_col = QVBoxLayout()
        self.btn_gen_pin = QPushButton("6자리 PIN 생성")
        self.btn_gen_pin.setMinimumHeight(38)
        self.btn_gen_pin.clicked.connect(self._generate_pin)
        self.btn_cancel_pin = QPushButton("PIN 취소")
        self.btn_cancel_pin.clicked.connect(self._cancel_pin)
        btn_col.addWidget(self.btn_gen_pin)
        btn_col.addWidget(self.btn_cancel_pin)
        btn_col.addStretch()
        pin_layout.addLayout(btn_col)
        root.addWidget(pin_box)

        # Android ADB Wireless + UHID box
        adb_box = QGroupBox("2. Android (갤럭시) 무선 디버깅 + UHID 등록 (별도 앱 설치 불필요)")
        adb_v = QVBoxLayout(adb_box)

        row_pair = QHBoxLayout()
        self.adb_pair_addr = QLineEdit()
        self.adb_pair_addr.setPlaceholderText("페어링 IP:포트 (예: 192.168.0.15:37123)")
        self.adb_pair_code = QLineEdit()
        self.adb_pair_code.setPlaceholderText("무선 페어링 6자리 코드")
        self.adb_pair_code.setMaximumWidth(170)
        btn_adb_pair = QPushButton("ADB 무선 페어링")
        btn_adb_pair.clicked.connect(self._do_adb_pair)
        row_pair.addWidget(self.adb_pair_addr, stretch=2)
        row_pair.addWidget(self.adb_pair_code, stretch=1)
        row_pair.addWidget(btn_adb_pair)
        adb_v.addLayout(row_pair)

        row_conn = QHBoxLayout()
        self.adb_conn_addr = QLineEdit()
        self.adb_conn_addr.setPlaceholderText("연결 IP:포트 (예: 192.168.0.15:41555) 또는 스캔 선택")
        btn_adb_conn = QPushButton("ADB 연결 및 기기 등록")
        btn_adb_conn.clicked.connect(self._do_adb_connect_register)
        btn_adb_scan = QPushButton("연결된 ADB 기기 스캔")
        btn_adb_scan.clicked.connect(self._do_adb_scan)
        row_conn.addWidget(self.adb_conn_addr, stretch=2)
        row_conn.addWidget(btn_adb_conn)
        row_conn.addWidget(btn_adb_scan)
        adb_v.addLayout(row_conn)
        root.addWidget(adb_box)

        # Registered devices table
        list_box = QGroupBox("3. 등록된 기기 목록 (devices.json)")
        list_v = QVBoxLayout(list_box)

        self.device_table = QTableWidget(0, 5)
        self.device_table.setHorizontalHeaderLabels(["기기 이름", "유형", "상태", "IP / ADB 시리얼", "해상도 (DPI)"])
        self.device_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.device_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.device_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.device_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        list_v.addWidget(self.device_table)

        act_row = QHBoxLayout()
        btn_rename = QPushButton("이름 변경")
        btn_rename.clicked.connect(self._rename_selected_device)
        btn_block = QPushButton("차단 / 차단 해제")
        btn_block.clicked.connect(self._toggle_block_selected)
        btn_adb_toggle = QPushButton("Android 연결 / 해제")
        btn_adb_toggle.clicked.connect(self._toggle_android_connection)
        btn_delete = QPushButton("기기 삭제")
        btn_delete.clicked.connect(self._delete_selected_device)
        btn_refresh = QPushButton("새로고침")
        btn_refresh.clicked.connect(self.refresh_all)

        act_row.addWidget(btn_rename)
        act_row.addWidget(btn_block)
        act_row.addWidget(btn_adb_toggle)
        act_row.addWidget(btn_delete)
        act_row.addStretch()
        act_row.addWidget(btn_refresh)
        list_v.addLayout(act_row)

        root.addWidget(list_box, stretch=1)
        self.tabs.addTab(tab, "기기 등록")

    # ------------------------------------------------------------------
    # Tab 2: Drag-and-Drop Display Topology Canvas
    # ------------------------------------------------------------------
    def _build_topology_tab(self) -> None:
        tab = QWidget()
        root = QVBoxLayout(tab)

        hint = QLabel(
            "실제 책상 위 기기 위치에 맞춰 서브 PC·안드로이드 화면을 메인 PC의 상/하/좌/우 경계로 드래그하세요. "
            "(경계에 가까이 가져가면 자석처럼 자동 스냅됩니다.)"
        )
        hint.setWordWrap(True)
        root.addWidget(hint)

        self.canvas = TopologyCanvas(
            topology_store=self.topology_store,
            get_monitors_fn=self.get_monitors_fn,
            get_connected_ids_fn=self.get_connected_ids_fn,
            on_topology_changed=self._handle_canvas_changed,
        )
        root.addWidget(self.canvas, stretch=1)

        self.adjacency_label = QLabel("")
        self.adjacency_label.setStyleSheet("font-weight: bold; color: #0F766E; padding: 4px;")
        root.addWidget(self.adjacency_label)

        bar = QHBoxLayout()
        btn_detect = QPushButton("Windows 멀티 모니터 다시 감지")
        btn_detect.clicked.connect(self._redetect_monitors)
        btn_auto = QPushButton("오른쪽 일렬 자동 정렬")
        btn_auto.clicked.connect(self._auto_align_nodes)
        btn_save_topo = QPushButton("배치 저장 (topology.json)")
        btn_save_topo.clicked.connect(self._save_topology_explicit)
        bar.addWidget(btn_detect)
        bar.addWidget(btn_auto)
        bar.addStretch()
        bar.addWidget(btn_save_topo)
        root.addLayout(bar)

        self.tabs.addTab(tab, "디스플레이 배치")

    # ------------------------------------------------------------------
    # Tab 3: General & Safety Settings
    # ------------------------------------------------------------------
    def _build_settings_tab(self) -> None:
        tab = QWidget()
        root = QVBoxLayout(tab)

        edge_group = QGroupBox("경계 전환 감도 및 오작동 방지")
        edge_form = QFormLayout(edge_group)

        dwell_row = QHBoxLayout()
        self.dwell_slider = QSlider(Qt.Orientation.Horizontal)
        self.dwell_slider.setRange(0, 500)
        self.dwell_slider.setSingleStep(10)
        self.dwell_spin = QSpinBox()
        self.dwell_spin.setRange(0, 500)
        self.dwell_spin.setSuffix(" ms")
        self.dwell_slider.valueChanged.connect(self.dwell_spin.setValue)
        self.dwell_spin.valueChanged.connect(self.dwell_slider.setValue)
        self.dwell_spin.setValue(self.settings.edge_dwell_ms)
        dwell_row.addWidget(self.dwell_slider, stretch=1)
        dwell_row.addWidget(self.dwell_spin)
        edge_form.addRow("경계 전환 대기 시간 (0 = 즉시):", dwell_row)

        self.chk_corner = QCheckBox("화면 모서리 전환 차단 (창 닫기 [X]·작업표시줄 오작동 방지)")
        self.chk_corner.setChecked(self.settings.enable_corner_deadzone)
        edge_form.addRow("", self.chk_corner)

        self.corner_spin = QSpinBox()
        self.corner_spin.setRange(0, 160)
        self.corner_spin.setSuffix(" px")
        self.corner_spin.setValue(self.settings.corner_deadzone_px)
        edge_form.addRow("모서리 차단 반경:", self.corner_spin)

        self.sens_spin = QDoubleSpinBox()
        self.sens_spin.setRange(0.2, 4.0)
        self.sens_spin.setSingleStep(0.1)
        self.sens_spin.setValue(self.settings.mouse_sensitivity)
        edge_form.addRow("원격 마우스 감도 배율:", self.sens_spin)
        root.addWidget(edge_group)

        safety_group = QGroupBox("비상 탈출 (Panic Switch) 및 클립보드")
        safety_form = QFormLayout(safety_group)

        self.panic_combo = QComboBox()
        self.panic_combo.addItems([
            "ScrollLock + Ctrl+Alt+Esc 둘 다 사용 (권장)",
            "ScrollLock만 사용",
            "Ctrl+Alt+Esc만 사용",
        ])
        hk = (self.settings.panic_hotkey or "Both").strip().lower()
        if hk == "scrolllock":
            self.panic_combo.setCurrentIndex(1)
        elif hk == "ctrl+alt+esc":
            self.panic_combo.setCurrentIndex(2)
        else:
            self.panic_combo.setCurrentIndex(0)
        safety_form.addRow("비상 탈출 단축키:", self.panic_combo)

        self.hb_timeout_spin = QDoubleSpinBox()
        self.hb_timeout_spin.setRange(1.0, 10.0)
        self.hb_timeout_spin.setSingleStep(0.5)
        self.hb_timeout_spin.setSuffix(" 초")
        self.hb_timeout_spin.setValue(self.settings.heartbeat_timeout_sec)
        safety_form.addRow("네트워크 끊김 자동 복귀(하트비트 초과):", self.hb_timeout_spin)

        self.chk_clipboard = QCheckBox("양방향 텍스트 클립보드 실시간 동기화 (Ctrl+C / Ctrl+V)")
        self.chk_clipboard.setChecked(self.settings.clipboard_sync_enabled)
        safety_form.addRow("", self.chk_clipboard)

        btn_panic_now = QPushButton("비상 탈출 실행 (로컬 입력 강제 복구)")
        btn_panic_now.clicked.connect(self.on_panic_test)
        safety_form.addRow("", btn_panic_now)
        root.addWidget(safety_group)

        net_group = QGroupBox("네트워크 포트 및 Android ADB 설정")
        net_form = QFormLayout(net_group)
        self.port_disc = QSpinBox()
        self.port_disc.setRange(1024, 65535)
        self.port_disc.setValue(self.settings.discovery_port)
        self.port_ctrl = QSpinBox()
        self.port_ctrl.setRange(1024, 65535)
        self.port_ctrl.setValue(self.settings.control_port)
        self.port_mouse = QSpinBox()
        self.port_mouse.setRange(1024, 65535)
        self.port_mouse.setValue(self.settings.mouse_port)
        self.adb_path_edit = QLineEdit(self.settings.adb_path)

        net_form.addRow("UDP 디스커버리 포트:", self.port_disc)
        net_form.addRow("TCP 제어/키/클립보드 포트:", self.port_ctrl)
        net_form.addRow("UDP 바이너리 마우스 포트:", self.port_mouse)
        net_form.addRow("ADB 실행 파일 경로:", self.adb_path_edit)
        root.addWidget(net_group)

        save_row = QHBoxLayout()
        save_row.addStretch()
        btn_save = QPushButton("설정 저장 및 즉시 적용")
        btn_save.setMinimumHeight(36)
        btn_save.clicked.connect(self._save_settings)
        save_row.addWidget(btn_save)
        root.addLayout(save_row)
        root.addStretch()

        self.tabs.addTab(tab, "설정")

    # ------------------------------------------------------------------
    # Actions & Live Refresh
    # ------------------------------------------------------------------
    def start_quick_pin_pairing(self) -> None:
        self.tabs.setCurrentIndex(0)
        self._generate_pin()
        self.show()
        self.raise_()
        self.activateWindow()

    def _generate_pin(self) -> None:
        state = self.pairing_manager.start_pairing(ttl_seconds=120.0)
        formatted = f"{state.pin[:3]} {state.pin[3:]}"
        self.pin_display.setText(formatted)
        self._tick_ui()

    def _cancel_pin(self) -> None:
        self.pairing_manager.cancel_pairing()
        self.pin_display.setText("PIN 미생성")
        self.pin_timer_label.setText("페어링 세션이 취소되었습니다.")

    def _do_adb_pair(self) -> None:
        addr = self.adb_pair_addr.text().strip()
        code = self.adb_pair_code.text().strip()
        if not addr or not code:
            QMessageBox.warning(self, APP_NAME, "무선 디버깅 페어링 IP:포트와 6자리 코드를 모두 입력하세요.")
            return
        ok, msg = adb_pair_wireless(self.settings.adb_path, addr, code)
        if ok:
            QMessageBox.information(self, APP_NAME, f"ADB 무선 페어링 성공!\n{msg}")
        else:
            QMessageBox.critical(self, APP_NAME, f"ADB 무선 페어링 실패:\n{msg}")

    def _do_adb_connect_register(self) -> None:
        addr = self.adb_conn_addr.text().strip()
        if not addr:
            QMessageBox.warning(self, APP_NAME, "연결할 Android 기기의 IP:포트(또는 시리얼)를 입력하세요.")
            return
        if ":" in addr:
            ok, msg = adb_connect_wireless(self.settings.adb_path, addr)
            if not ok:
                QMessageBox.critical(self, APP_NAME, f"ADB 연결 실패:\n{msg}")
                return

        devices = adb_list_devices(self.settings.adb_path)
        matched = next((d for d in devices if d.serial == addr and d.state == "device"), None)
        model = matched.model if matched else f"Galaxy ({addr})"
        w = matched.width if matched else self.settings.android_default_width
        h = matched.height if matched else self.settings.android_default_height
        dpi = matched.dpi_scale if matched else 2.5
        hw_serial = (matched.hardware_id if matched and matched.hardware_id else adb_get_device_serialno(self.settings.adb_path, addr))

        # Use hardware-stable ro.serialno so wireless port changes don't duplicate devices (#20)
        dev_id = f"android-{hw_serial}"
        existing = self.device_store.get(dev_id)
        rec = DeviceRecord(
            device_id=dev_id,
            name=existing.name if existing else model,
            device_type="android",
            psk="adb",
            last_ip=addr.split(":")[0] if ":" in addr else "",
            adb_serial=addr,
            blocked=existing.blocked if existing else False,
            screen_width=w,
            screen_height=h,
            dpi_scale=dpi,
        )
        self.device_store.add_or_update(rec)
        self.topology_store.ensure_device_node(rec)
        ok, status_msg = self.on_connect_android(rec)
        self.refresh_all()
        if ok:
            QMessageBox.information(self, APP_NAME, f"Android 기기 등록 완료!\n{status_msg}")
        else:
            QMessageBox.warning(self, APP_NAME, f"기기는 등록되었으나 UHID 연결에 실패했습니다:\n{status_msg}")

    def _do_adb_scan(self) -> None:
        devices = adb_list_devices(self.settings.adb_path)
        ready = [d for d in devices if d.state == "device"]
        if not ready:
            QMessageBox.information(
                self,
                APP_NAME,
                "연결된 ADB 기기가 없습니다.\n휴대폰에서 [개발자 옵션 > 무선 디버깅]을 켜고 IP:포트로 먼저 연결하세요.",
            )
            return
        labels = [f"{d.model} ({d.serial}) - {d.width}x{d.height}" for d in ready]
        choice, ok = QInputDialog.getItem(self, "ADB 기기 선택", "등록할 Android 기기를 선택하세요:", labels, 0, False)
        if ok and choice:
            idx = labels.index(choice)
            self.adb_conn_addr.setText(ready[idx].serial)
            self._do_adb_connect_register()

    def _selected_device_id(self) -> Optional[str]:
        row = self.device_table.currentRow()
        if row < 0:
            return None
        item = self.device_table.item(row, 0)
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _rename_selected_device(self) -> None:
        did = self._selected_device_id()
        if not did:
            return
        rec = self.device_store.get(did)
        if not rec:
            return
        new_name, ok = QInputDialog.getText(self, "기기 이름 변경", "새 기기 이름:", text=rec.name)
        if ok and new_name.strip():
            self.device_store.rename(did, new_name.strip())
            updated = self.device_store.get(did)
            if updated:
                self.topology_store.ensure_device_node(updated)
            self.on_topology_changed()
            self.refresh_all()

    def _toggle_block_selected(self) -> None:
        did = self._selected_device_id()
        if not did:
            return
        rec = self.device_store.get(did)
        if not rec:
            return
        new_blocked = not rec.blocked
        self.device_store.set_blocked(did, new_blocked)
        updated = self.device_store.get(did)
        if updated:
            self.topology_store.ensure_device_node(updated)
        if new_blocked:
            self.on_disconnect_device(did)
            if rec.device_type == "android":
                self.on_disconnect_android(did)
        self.on_topology_changed()
        self.refresh_all()

    def _toggle_android_connection(self) -> None:
        did = self._selected_device_id()
        if not did:
            return
        rec = self.device_store.get(did)
        if not rec or rec.device_type != "android":
            QMessageBox.information(self, APP_NAME, "Android 기기를 선택한 후 눌러주세요.")
            return
        if did in self.get_connected_ids_fn():
            self.on_disconnect_android(did)
        else:
            ok, msg = self.on_connect_android(rec)
            if not ok:
                QMessageBox.warning(self, APP_NAME, msg)
        self.refresh_all()

    def _delete_selected_device(self) -> None:
        did = self._selected_device_id()
        if not did:
            return
        rec = self.device_store.get(did)
        if not rec:
            return
        ans = QMessageBox.question(
            self,
            "기기 삭제",
            f"'{rec.name}' 기기를 목록과 디스플레이 배치에서 완전히 삭제하시겠습니까?",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        self.on_disconnect_device(did)
        if rec.device_type == "android":
            self.on_disconnect_android(did)
        self.device_store.remove(did)
        self.topology_store.remove_node(did)
        self.on_topology_changed()
        self.refresh_all()

    def _handle_canvas_changed(self) -> None:
        self.on_topology_changed()
        self.adjacency_label.setText(self.canvas.describe_adjacencies())

    def _redetect_monitors(self) -> None:
        self.on_refresh_monitors()
        self.refresh_all()

    def _auto_align_nodes(self) -> None:
        srv = self.topology_store.get_node(SERVER_NODE_ID)
        if not srv:
            return
        cur_x = srv.right
        for n in self.topology_store.list_nodes():
            if n.node_id == SERVER_NODE_ID:
                continue
            ny = srv.y + (srv.height - n.height) / 2.0
            self.topology_store.set_node_position(n.node_id, cur_x, ny)
            cur_x += n.width
        self.on_topology_changed()
        self.refresh_all()

    def _save_topology_explicit(self) -> None:
        self.topology_store.save()
        self.on_topology_changed()
        QMessageBox.information(self, APP_NAME, f"디스플레이 배치가 저장되었습니다.\n({self.topology_store.path})")

    def _save_settings(self) -> None:
        self.settings.edge_dwell_ms = int(self.dwell_spin.value())
        self.settings.enable_corner_deadzone = self.chk_corner.isChecked()
        self.settings.corner_deadzone_px = int(self.corner_spin.value())
        self.settings.mouse_sensitivity = float(self.sens_spin.value())
        idx = self.panic_combo.currentIndex()
        self.settings.panic_hotkey = "ScrollLock" if idx == 1 else ("Ctrl+Alt+Esc" if idx == 2 else "Both")
        self.settings.heartbeat_timeout_sec = float(self.hb_timeout_spin.value())
        self.settings.clipboard_sync_enabled = self.chk_clipboard.isChecked()
        ports_changed = (
            int(self.port_disc.value()) != self.settings.discovery_port
            or int(self.port_ctrl.value()) != self.settings.control_port
            or int(self.port_mouse.value()) != self.settings.mouse_port
        )
        self.settings.discovery_port = int(self.port_disc.value())
        self.settings.control_port = int(self.port_ctrl.value())
        self.settings.mouse_port = int(self.port_mouse.value())
        self.settings.adb_path = self.adb_path_edit.text().strip() or "adb"

        save_settings(self.settings)
        self.on_settings_saved(self.settings)
        extra = "\n(변경된 네트워크 포트로 서버 소켓을 자동 재시작했습니다.)" if ports_changed else ""
        QMessageBox.information(self, APP_NAME, f"설정이 저장되고 즉시 적용되었습니다.{extra}")

    def _tick_ui(self) -> None:
        state = self.pairing_manager.get_active_state()
        if state is not None:
            rem = int(self.pairing_manager.remaining_seconds())
            self.pin_display.setText(f"{state.pin[:3]} {state.pin[3:]}")
            self.pin_timer_label.setText(f"유효 시간: {rem}초 남음 (남은 시도: {state.attempts_left}회)")
        else:
            if self.pin_display.text() != "PIN 미생성":
                self.pin_display.setText("PIN 미생성")
                self.pin_timer_label.setText("서브 PC에서 새 기기를 연결하려면 [6자리 PIN 생성]을 누르세요.")

    def refresh_all(self) -> None:
        devices = self.device_store.list_all()
        connected = self.get_connected_ids_fn()
        selected = self._selected_device_id()

        self.device_table.setRowCount(len(devices))
        for row, dev in enumerate(devices):
            name_item = QTableWidgetItem(dev.name)
            name_item.setData(Qt.ItemDataRole.UserRole, dev.device_id)
            type_item = QTableWidgetItem("Android (ADB/UHID)" if dev.device_type == "android" else "Windows PC")
            if dev.blocked:
                status_text = "차단됨"
            elif dev.device_id in connected:
                status_text = "● 온라인"
            else:
                status_text = "○ 오프라인"
            status_item = QTableWidgetItem(status_text)
            addr_item = QTableWidgetItem(dev.adb_serial if dev.device_type == "android" else (dev.last_ip or "-"))
            res_item = QTableWidgetItem(f"{dev.screen_width}×{dev.screen_height} ({int(dev.dpi_scale * 100)}%)")

            self.device_table.setItem(row, 0, name_item)
            self.device_table.setItem(row, 1, type_item)
            self.device_table.setItem(row, 2, status_item)
            self.device_table.setItem(row, 3, addr_item)
            self.device_table.setItem(row, 4, res_item)
            if dev.device_id == selected:
                self.device_table.selectRow(row)

        self.canvas.reload()
        self.adjacency_label.setText(self.canvas.describe_adjacencies())
