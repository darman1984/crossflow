"""Built-in Tkinter Server GUI fallback (works under Windows 11 Smart App Control without unsigned Qt DLLs)."""

from __future__ import annotations

import queue
import socket
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from typing import Callable, Optional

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
from shared.win32_tray import TrayMenuItem, Win32TrayIcon


def _get_local_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


class TkTopologyCanvas(tk.Canvas):
    """Interactive 2D drag-and-drop canvas with magnetic edge snapping for remote displays."""

    SNAP_THRESHOLD_WORLD = 90.0

    def __init__(
        self,
        master: tk.Widget,
        topology_store: TopologyStore,
        get_monitors_fn: Callable[[], list[MonitorRect]],
        get_connected_ids_fn: Callable[[], set[str]],
        on_topology_changed: Callable[[], None],
    ) -> None:
        super().__init__(master, bg="#0F172A", highlightthickness=0, width=680, height=380)
        self.topology_store = topology_store
        self.get_monitors_fn = get_monitors_fn
        self.get_connected_ids_fn = get_connected_ids_fn
        self.on_topology_changed = on_topology_changed

        self._nodes: list[TopologyNode] = []
        self._monitors: list[MonitorRect] = []
        self._connected_ids: set[str] = set()

        self._scale = 0.12
        self._offset_x = 120.0
        self._offset_y = 120.0

        self._selected_id: Optional[str] = None
        self._dragging_id: Optional[str] = None
        self._drag_start_world = (0.0, 0.0)
        self._drag_node_origin = (0.0, 0.0)
        self._active_snap_seam: Optional[tuple[tuple[float, float], tuple[float, float]]] = None

        self.bind("<Configure>", lambda _e: (self._recompute_viewport(), self.redraw()))
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<B1-Motion>", self._on_drag)
        self.bind("<ButtonRelease-1>", self._on_release)

        self.reload()

    def reload(self) -> None:
        self._nodes = self.topology_store.list_nodes()
        self._monitors = self.get_monitors_fn()
        self._connected_ids = self.get_connected_ids_fn()
        self._recompute_viewport()
        self.redraw()

    def _recompute_viewport(self) -> None:
        w = max(self.winfo_width(), 640)
        h = max(self.winfo_height(), 360)
        if not self._nodes:
            self._scale = 0.12
            self._offset_x = w / 2.0
            self._offset_y = h / 2.0
            return
        min_x = min(n.left for n in self._nodes) - 500.0
        min_y = min(n.top for n in self._nodes) - 400.0
        max_x = max(n.right for n in self._nodes) + 500.0
        max_y = max(n.bottom for n in self._nodes) + 400.0

        world_w = max(max_x - min_x, 2400.0)
        world_h = max(max_y - min_y, 1400.0)
        self._scale = min((w - 40.0) / world_w, (h - 40.0) / world_h)
        cx = (min_x + max_x) / 2.0
        cy = (min_y + max_y) / 2.0
        self._offset_x = w / 2.0 - cx * self._scale
        self._offset_y = h / 2.0 - cy * self._scale

    def _w2s(self, wx: float, wy: float) -> tuple[float, float]:
        return wx * self._scale + self._offset_x, wy * self._scale + self._offset_y

    def _s2w(self, sx: float, sy: float) -> tuple[float, float]:
        return (sx - self._offset_x) / self._scale, (sy - self._offset_y) / self._scale

    def _node_rect(self, n: TopologyNode) -> tuple[float, float, float, float]:
        x1, y1 = self._w2s(n.x, n.y)
        x2, y2 = self._w2s(n.right, n.bottom)
        return x1, y1, x2, y2

    def _get_server_node(self) -> Optional[TopologyNode]:
        for n in self._nodes:
            if n.node_id == SERVER_NODE_ID:
                return n
        return None

    def _hit_test(self, sx: float, sy: float) -> Optional[TopologyNode]:
        for n in reversed(self._nodes):
            if n.node_id == SERVER_NODE_ID:
                continue
            x1, y1, x2, y2 = self._node_rect(n)
            if x1 <= sx <= x2 and y1 <= sy <= y2:
                return n
        srv = self._get_server_node()
        if srv:
            x1, y1, x2, y2 = self._node_rect(srv)
            if x1 <= sx <= x2 and y1 <= sy <= y2:
                return srv
        return None

    def _apply_snap(self, node: TopologyNode, cand_x: float, cand_y: float) -> tuple[float, float]:
        srv = self._get_server_node()
        self._active_snap_seam = None
        if srv is None:
            return cand_x, cand_y

        tol = self.SNAP_THRESHOLD_WORLD
        x, y = cand_x, cand_y

        v_overlap = min(y + node.height, srv.bottom) - max(y, srv.top)
        if v_overlap > -tol:
            if abs(x - srv.right) <= tol:
                x = srv.right
                if abs(y - srv.top) <= tol * 0.6:
                    y = srv.top
                elif abs((y + node.height) - srv.bottom) <= tol * 0.6:
                    y = srv.bottom - node.height
                y1, y2 = max(y, srv.top), min(y + node.height, srv.bottom)
                if y2 > y1:
                    self._active_snap_seam = ((srv.right, y1), (srv.right, y2))
                return x, y
            if abs((x + node.width) - srv.left) <= tol:
                x = srv.left - node.width
                if abs(y - srv.top) <= tol * 0.6:
                    y = srv.top
                elif abs((y + node.height) - srv.bottom) <= tol * 0.6:
                    y = srv.bottom - node.height
                y1, y2 = max(y, srv.top), min(y + node.height, srv.bottom)
                if y2 > y1:
                    self._active_snap_seam = ((srv.left, y1), (srv.left, y2))
                return x, y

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
                    self._active_snap_seam = ((x1, srv.top), (x2, srv.top))
                return x, y
            if abs(y - srv.bottom) <= tol:
                y = srv.bottom
                if abs(x - srv.left) <= tol * 0.6:
                    x = srv.left
                elif abs((x + node.width) - srv.right) <= tol * 0.6:
                    x = srv.right - node.width
                x1, x2 = max(x, srv.left), min(x + node.width, srv.right)
                if x2 > x1:
                    self._active_snap_seam = ((x1, srv.bottom), (x2, srv.bottom))
                return x, y

        return x, y

    def _on_press(self, event: tk.Event) -> None:
        hit = self._hit_test(float(event.x), float(event.y))
        if hit is None:
            self._selected_id = None
            self.redraw()
            return
        self._selected_id = hit.node_id
        if hit.node_id != SERVER_NODE_ID:
            self._dragging_id = hit.node_id
            self._drag_start_world = self._s2w(float(event.x), float(event.y))
            self._drag_node_origin = (hit.x, hit.y)
        self.redraw()

    def _on_drag(self, event: tk.Event) -> None:
        if not self._dragging_id:
            return
        node = next((n for n in self._nodes if n.node_id == self._dragging_id), None)
        if node is None:
            return
        wx, wy = self._s2w(float(event.x), float(event.y))
        dx = wx - self._drag_start_world[0]
        dy = wy - self._drag_start_world[1]
        nx, ny = self._apply_snap(node, self._drag_node_origin[0] + dx, self._drag_node_origin[1] + dy)
        node.x = nx
        node.y = ny
        self.redraw()

    def _on_release(self, _event: tk.Event) -> None:
        if not self._dragging_id:
            return
        node = next((n for n in self._nodes if n.node_id == self._dragging_id), None)
        if node is not None:
            self.topology_store.set_node_position(node.node_id, node.x, node.y)
            self.on_topology_changed()
        self._dragging_id = None
        self._active_snap_seam = None
        self._recompute_viewport()
        self.redraw()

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

    def redraw(self) -> None:
        self.delete("all")
        w = max(self.winfo_width(), 640)
        h = max(self.winfo_height(), 360)

        # Grid
        step = max(24, int(256 * self._scale))
        for gx in range(0, w, step):
            self.create_line(gx, 0, gx, h, fill="#1E293B")
        for gy in range(0, h, step):
            self.create_line(0, gy, w, gy, fill="#1E293B")

        # Server node + physical monitors
        srv = self._get_server_node()
        if srv is not None:
            x1, y1, x2, y2 = self._node_rect(srv)
            self.create_rectangle(x1, y1, x2, y2, fill="#1E3A5F", outline="#38BDF8", width=2)
            for m in self._monitors:
                mx1, my1 = self._w2s(m.x, m.y)
                mx2, my2 = self._w2s(m.x + m.width, m.y + m.height)
                self.create_rectangle(
                    mx1 + 2,
                    my1 + 2,
                    mx2 - 2,
                    my2 - 2,
                    fill="#1D4ED8" if m.is_primary else "#2563EB",
                    outline="#93C5FD",
                    width=1.5,
                )
                self.create_text(
                    (mx1 + mx2) / 2.0,
                    (my1 + my2) / 2.0,
                    text=f"{m.name}\n{m.width}×{m.height} ({int(m.dpi_scale * 100)}%)",
                    fill="#FFFFFF",
                    font=("Segoe UI", 9, "bold"),
                    justify="center",
                )

        # Remote nodes
        for n in self._nodes:
            if n.node_id == SERVER_NODE_ID:
                continue
            x1, y1, x2, y2 = self._node_rect(n)
            online = n.node_id in self._connected_ids
            selected = n.node_id == self._selected_id
            if not n.enabled:
                fill, border, badge = "#451A1A", "#EF4444", "차단됨"
            elif n.node_type == "android":
                fill = "#4C1D95" if online else "#2E1065"
                border = "#A78BFA" if online else "#6D28D9"
                badge = "Android · 온라인" if online else "Android · 오프라인"
            else:
                fill = "#065F46" if online else "#1E293B"
                border = "#34D399" if online else "#64748B"
                badge = "Windows · 온라인" if online else "Windows · 오프라인"

            self.create_rectangle(
                x1,
                y1,
                x2,
                y2,
                fill=fill,
                outline="#FACC15" if selected else border,
                width=2.5 if selected else 1.8,
            )
            self.create_text(
                (x1 + x2) / 2.0,
                (y1 + y2) / 2.0,
                text=f"{n.label}\n{n.physical_width}×{n.physical_height}\n{badge}",
                fill="#F8FAFC",
                font=("Segoe UI", 9, "bold"),
                justify="center",
            )

        # Snap seam highlight
        if self._active_snap_seam is not None:
            p1 = self._w2s(*self._active_snap_seam[0])
            p2 = self._w2s(*self._active_snap_seam[1])
            self.create_line(p1[0], p1[1], p2[0], p2[1], fill="#22D3EE", width=5)


def run_tk_server_app(controller: object, instance_guard: object) -> int:
    """Launch the full-featured CrossFlow Server GUI using built-in Tkinter."""
    root = tk.Tk()
    root.title(f"{APP_NAME} v{APP_VERSION} - 메인 PC(서버) 관리 (Windows 호환 모드)")
    root.geometry("920x680")
    root.minsize(820, 600)

    settings: AppSettings = controller.settings  # type: ignore[attr-defined]
    device_store: DeviceStore = controller.device_store  # type: ignore[attr-defined]
    topology_store: TopologyStore = controller.topology_store  # type: ignore[attr-defined]
    pairing_manager: PairingManager = controller.pairing_manager  # type: ignore[attr-defined]

    ui_queue: queue.SimpleQueue[tuple[str, tuple]] = queue.SimpleQueue()

    # Status bar at top
    top_bar = ttk.Frame(root, padding=(10, 6))
    top_bar.pack(fill="x")
    status_var = tk.StringVar(value="상태: 로컬 메인 PC 제어 중 (연결 0대)")
    status_lbl = ttk.Label(top_bar, textvariable=status_var, font=("Segoe UI", 10, "bold"))
    status_lbl.pack(side="left")

    tray_holder: dict[str, Optional[Win32TrayIcon]] = {"tray": None}
    hidden_notice_shown = {"done": False}

    def show_window() -> None:
        refresh_all()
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
                f"{APP_NAME} 서버 백그라운드 실행 중",
                "트레이 아이콘을 클릭하면 창을 다시 열 수 있습니다. 종료는 트레이 우클릭 메뉴를 사용하세요.",
            )

    def quit_completely() -> None:
        tr = tray_holder.get("tray")
        if tr is not None:
            tr.stop()
        controller.stop()  # type: ignore[attr-defined]
        instance_guard.release()  # type: ignore[attr-defined]
        root.destroy()

    ttk.Button(top_bar, text="완전 종료", command=quit_completely).pack(side="right", padx=(4, 0))
    ttk.Button(top_bar, text="트레이로 숨기기", command=hide_to_tray).pack(side="right", padx=(4, 0))
    ttk.Button(
        top_bar,
        text="비상 탈출 (메인 PC 복귀)",
        command=lambda: controller.panic_release("상단 버튼 비상 탈출"),  # type: ignore[attr-defined]
    ).pack(side="right")

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    # ==================================================================
    # Tab 1: Device Registration
    # ==================================================================
    tab_dev = ttk.Frame(notebook, padding=10)
    notebook.add(tab_dev, text="기기 등록")

    pin_frame = ttk.LabelFrame(tab_dev, text="1. Windows 서브 PC 등록 (6자리 PIN 페어링)", padding=10)
    pin_frame.pack(fill="x", pady=(0, 8))

    lan_ip = _get_local_lan_ip()
    pin_left = ttk.Frame(pin_frame)
    pin_left.pack(side="left", fill="x", expand=True)
    ttk.Label(
        pin_left,
        text=f"이 메인 PC 주소: {lan_ip}:{settings.control_port}  (동일 LAN 자동 탐색 지원)",
        font=("Segoe UI", 10, "bold"),
    ).pack(anchor="w")

    pin_var = tk.StringVar(value="PIN 미생성")
    tk.Label(pin_left, textvariable=pin_var, font=("Consolas", 22, "bold"), fg="#2563EB").pack(anchor="w", pady=2)
    pin_timer_var = tk.StringVar(value="서브 PC에서 run_client.bat 실행 후 생성된 6자리 PIN을 입력하세요.")
    ttk.Label(pin_left, textvariable=pin_timer_var).pack(anchor="w")

    pin_right = ttk.Frame(pin_frame)
    pin_right.pack(side="right")

    def gen_pin() -> None:
        state = pairing_manager.start_pairing(ttl_seconds=120.0)
        pin_var.set(f"{state.pin[:3]} {state.pin[3:]}")
        tick_pin()

    def cancel_pin() -> None:
        pairing_manager.cancel_pairing()
        pin_var.set("PIN 미생성")
        pin_timer_var.set("페어링 세션이 취소되었습니다.")

    ttk.Button(pin_right, text="6자리 PIN 생성", command=gen_pin, width=18).pack(pady=(0, 4))
    ttk.Button(pin_right, text="PIN 취소", command=cancel_pin, width=18).pack()

    # Android ADB box
    adb_frame = ttk.LabelFrame(tab_dev, text="2. Android (갤럭시) 무선 디버깅 + UHID 등록", padding=8)
    adb_frame.pack(fill="x", pady=(0, 8))

    row1 = ttk.Frame(adb_frame)
    row1.pack(fill="x", pady=(0, 4))
    ttk.Label(row1, text="페어링 IP:포트").pack(side="left")
    adb_pair_addr = ttk.Entry(row1, width=26)
    adb_pair_addr.pack(side="left", padx=4)
    ttk.Label(row1, text="6자리 코드").pack(side="left")
    adb_pair_code = ttk.Entry(row1, width=12)
    adb_pair_code.pack(side="left", padx=4)

    def do_adb_pair() -> None:
        addr = adb_pair_addr.get().strip()
        code = adb_pair_code.get().strip()
        if not addr or not code:
            messagebox.showwarning(APP_NAME, "페어링 IP:포트와 6자리 코드를 모두 입력하세요.")
            return
        ok, msg = adb_pair_wireless(controller.settings.adb_path, addr, code)  # type: ignore[attr-defined]
        (messagebox.showinfo if ok else messagebox.showerror)(APP_NAME, msg)

    ttk.Button(row1, text="ADB 무선 페어링", command=do_adb_pair).pack(side="left", padx=4)

    row2 = ttk.Frame(adb_frame)
    row2.pack(fill="x")
    ttk.Label(row2, text="연결 IP:포트").pack(side="left")
    adb_conn_addr = ttk.Entry(row2, width=28)
    adb_conn_addr.pack(side="left", padx=4)

    def do_adb_connect_register() -> None:
        addr = adb_conn_addr.get().strip()
        if not addr:
            messagebox.showwarning(APP_NAME, "연결할 Android 기기의 IP:포트(또는 시리얼)를 입력하세요.")
            return
        adb_path = controller.settings.adb_path  # type: ignore[attr-defined]
        if ":" in addr:
            ok, msg = adb_connect_wireless(adb_path, addr)
            if not ok:
                messagebox.showerror(APP_NAME, f"ADB 연결 실패:\n{msg}")
                return
        devices = adb_list_devices(adb_path)
        matched = next((d for d in devices if d.serial == addr and d.state == "device"), None)
        model = matched.model if matched else f"Galaxy ({addr})"
        w = matched.width if matched else controller.settings.android_default_width  # type: ignore[attr-defined]
        h = matched.height if matched else controller.settings.android_default_height  # type: ignore[attr-defined]
        dpi = matched.dpi_scale if matched else 2.5
        hw_serial = (
            matched.hardware_id if matched and matched.hardware_id else adb_get_device_serialno(adb_path, addr)
        )
        dev_id = f"android-{hw_serial}"
        existing = device_store.get(dev_id)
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
        device_store.add_or_update(rec)
        topology_store.ensure_device_node(rec)
        ok, status_msg = controller.connect_android_device(rec)  # type: ignore[attr-defined]
        refresh_all()
        if ok:
            messagebox.showinfo(APP_NAME, f"Android 기기 등록 완료!\n{status_msg}")
        else:
            messagebox.showwarning(APP_NAME, f"기기는 등록되었으나 UHID 연결 실패:\n{status_msg}")

    def do_adb_scan() -> None:
        devices = adb_list_devices(controller.settings.adb_path)  # type: ignore[attr-defined]
        ready = [d for d in devices if d.state == "device"]
        if not ready:
            messagebox.showinfo(APP_NAME, "연결된 ADB 기기가 없습니다.\n휴대폰에서 무선 디버깅을 켜고 연결하세요.")
            return
        adb_conn_addr.delete(0, tk.END)
        adb_conn_addr.insert(0, ready[0].serial)
        do_adb_connect_register()

    ttk.Button(row2, text="ADB 연결 및 기기 등록", command=do_adb_connect_register).pack(side="left", padx=4)
    ttk.Button(row2, text="ADB 기기 스캔", command=do_adb_scan).pack(side="left", padx=4)

    # Device list table
    list_frame = ttk.LabelFrame(tab_dev, text="3. 등록된 기기 목록 (devices.json)", padding=8)
    list_frame.pack(fill="both", expand=True)

    cols = ("name", "type", "status", "addr", "res")
    tree = ttk.Treeview(list_frame, columns=cols, show="headings", height=7, selectmode="browse")
    for c, label, width in (
        ("name", "기기 이름", 160),
        ("type", "유형", 140),
        ("status", "상태", 100),
        ("addr", "IP / ADB 시리얼", 170),
        ("res", "해상도 (DPI)", 150),
    ):
        tree.heading(c, text=label)
        tree.column(c, width=width, anchor="center")
    tree.pack(fill="both", expand=True)

    def selected_device_id() -> Optional[str]:
        sel = tree.selection()
        return sel[0] if sel else None

    def rename_device() -> None:
        did = selected_device_id()
        if not did:
            return
        rec = device_store.get(did)
        if not rec:
            return
        new_name = simpledialog.askstring("기기 이름 변경", "새 기기 이름:", initialvalue=rec.name, parent=root)
        if new_name and new_name.strip():
            device_store.rename(did, new_name.strip())
            updated = device_store.get(did)
            if updated:
                topology_store.ensure_device_node(updated)
            controller.reload_topology()  # type: ignore[attr-defined]
            refresh_all()

    def toggle_block() -> None:
        did = selected_device_id()
        if not did:
            return
        rec = device_store.get(did)
        if not rec:
            return
        new_blocked = not rec.blocked
        device_store.set_blocked(did, new_blocked)
        updated = device_store.get(did)
        if updated:
            topology_store.ensure_device_node(updated)
        if new_blocked:
            controller.net_server.disconnect_device(did)  # type: ignore[attr-defined]
            if rec.device_type == "android":
                controller.disconnect_android_device(did)  # type: ignore[attr-defined]
        controller.reload_topology()  # type: ignore[attr-defined]
        refresh_all()

    def toggle_android() -> None:
        did = selected_device_id()
        if not did:
            return
        rec = device_store.get(did)
        if not rec or rec.device_type != "android":
            messagebox.showinfo(APP_NAME, "Android 기기를 선택한 후 눌러주세요.")
            return
        if did in controller.net_server.get_connected_device_ids():  # type: ignore[attr-defined]
            controller.disconnect_android_device(did)  # type: ignore[attr-defined]
        else:
            ok, msg = controller.connect_android_device(rec)  # type: ignore[attr-defined]
            if not ok:
                messagebox.showwarning(APP_NAME, msg)
        refresh_all()

    def delete_device() -> None:
        did = selected_device_id()
        if not did:
            return
        rec = device_store.get(did)
        if not rec:
            return
        if not messagebox.askyesno("기기 삭제", f"'{rec.name}' 기기를 완전히 삭제하시겠습니까?"):
            return
        controller.net_server.disconnect_device(did)  # type: ignore[attr-defined]
        if rec.device_type == "android":
            controller.disconnect_android_device(did)  # type: ignore[attr-defined]
        device_store.remove(did)
        topology_store.remove_node(did)
        controller.reload_topology()  # type: ignore[attr-defined]
        refresh_all()

    btn_bar = ttk.Frame(list_frame)
    btn_bar.pack(fill="x", pady=(6, 0))
    ttk.Button(btn_bar, text="이름 변경", command=rename_device).pack(side="left", padx=2)
    ttk.Button(btn_bar, text="차단 / 해제", command=toggle_block).pack(side="left", padx=2)
    ttk.Button(btn_bar, text="Android 연결 / 해제", command=toggle_android).pack(side="left", padx=2)
    ttk.Button(btn_bar, text="기기 삭제", command=delete_device).pack(side="left", padx=2)
    ttk.Button(btn_bar, text="새로고침", command=lambda: refresh_all()).pack(side="right", padx=2)

    # ==================================================================
    # Tab 2: Display Topology Canvas
    # ==================================================================
    tab_topo = ttk.Frame(notebook, padding=10)
    notebook.add(tab_topo, text="디스플레이 배치")

    ttk.Label(
        tab_topo,
        text="실제 책상 위치에 맞춰 서브 PC·안드로이드 화면을 파란색 메인 PC의 상/하/좌/우 경계로 드래그하세요. (자석 스냅 지원)",
    ).pack(anchor="w", pady=(0, 6))

    adj_var = tk.StringVar(value="")

    def on_canvas_changed() -> None:
        controller.reload_topology()  # type: ignore[attr-defined]
        adj_var.set(canvas.describe_adjacencies())

    canvas = TkTopologyCanvas(
        tab_topo,
        topology_store=topology_store,
        get_monitors_fn=controller.get_monitors,  # type: ignore[attr-defined]
        get_connected_ids_fn=controller.net_server.get_connected_device_ids,  # type: ignore[attr-defined]
        on_topology_changed=on_canvas_changed,
    )
    canvas.pack(fill="both", expand=True)

    tk.Label(tab_topo, textvariable=adj_var, fg="#0F766E", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=4)

    topo_bar = ttk.Frame(tab_topo)
    topo_bar.pack(fill="x")

    def redetect_monitors() -> None:
        controller.refresh_monitors()  # type: ignore[attr-defined]
        refresh_all()

    def auto_align() -> None:
        srv = topology_store.get_node(SERVER_NODE_ID)
        if not srv:
            return
        cur_x = srv.right
        for n in topology_store.list_nodes():
            if n.node_id == SERVER_NODE_ID:
                continue
            ny = srv.y + (srv.height - n.height) / 2.0
            topology_store.set_node_position(n.node_id, cur_x, ny)
            cur_x += n.width
        controller.reload_topology()  # type: ignore[attr-defined]
        refresh_all()

    def save_topo() -> None:
        topology_store.save()
        controller.reload_topology()  # type: ignore[attr-defined]
        messagebox.showinfo(APP_NAME, f"디스플레이 배치가 저장되었습니다.\n({topology_store.path})")

    ttk.Button(topo_bar, text="Windows 멀티 모니터 다시 감지", command=redetect_monitors).pack(side="left", padx=2)
    ttk.Button(topo_bar, text="오른쪽 일렬 자동 정렬", command=auto_align).pack(side="left", padx=2)
    ttk.Button(topo_bar, text="배치 저장 (topology.json)", command=save_topo).pack(side="right", padx=2)

    # ==================================================================
    # Tab 3: Settings & Safety
    # ==================================================================
    tab_set = ttk.Frame(notebook, padding=10)
    notebook.add(tab_set, text="설정")

    s_edge = ttk.LabelFrame(tab_set, text="경계 전환 감도 및 오작동 방지", padding=8)
    s_edge.pack(fill="x", pady=(0, 8))

    dwell_var = tk.IntVar(value=settings.edge_dwell_ms)
    corner_en_var = tk.BooleanVar(value=settings.enable_corner_deadzone)
    corner_px_var = tk.IntVar(value=settings.corner_deadzone_px)
    sens_var = tk.DoubleVar(value=settings.mouse_sensitivity)

    r = ttk.Frame(s_edge)
    r.pack(fill="x", pady=2)
    ttk.Label(r, text="경계 전환 대기 시간 (ms, 0=즉시):", width=30).pack(side="left")
    ttk.Spinbox(r, from_=0, to=500, increment=10, textvariable=dwell_var, width=10).pack(side="left")

    ttk.Checkbutton(
        s_edge,
        text="화면 모서리 전환 차단 (창 닫기 [X]·작업표시줄 오작동 방지)",
        variable=corner_en_var,
    ).pack(anchor="w", pady=2)

    r2 = ttk.Frame(s_edge)
    r2.pack(fill="x", pady=2)
    ttk.Label(r2, text="모서리 차단 반경 (px):", width=30).pack(side="left")
    ttk.Spinbox(r2, from_=0, to=160, increment=4, textvariable=corner_px_var, width=10).pack(side="left")

    r3 = ttk.Frame(s_edge)
    r3.pack(fill="x", pady=2)
    ttk.Label(r3, text="원격 마우스 감도 배율:", width=30).pack(side="left")
    ttk.Spinbox(r3, from_=0.2, to=4.0, increment=0.1, textvariable=sens_var, width=10).pack(side="left")

    s_safe = ttk.LabelFrame(tab_set, text="비상 탈출 (Panic Switch) 및 클립보드", padding=8)
    s_safe.pack(fill="x", pady=(0, 8))

    panic_choices = [
        "ScrollLock + Ctrl+Alt+Esc 둘 다 사용 (권장)",
        "ScrollLock만 사용",
        "Ctrl+Alt+Esc만 사용",
    ]
    hk = (settings.panic_hotkey or "Both").strip().lower()
    panic_var = tk.StringVar(
        value=panic_choices[1] if hk == "scrolllock" else (panic_choices[2] if hk == "ctrl+alt+esc" else panic_choices[0])
    )
    rp = ttk.Frame(s_safe)
    rp.pack(fill="x", pady=2)
    ttk.Label(rp, text="비상 탈출 단축키:", width=30).pack(side="left")
    ttk.Combobox(rp, textvariable=panic_var, values=panic_choices, state="readonly", width=40).pack(side="left")

    hb_var = tk.DoubleVar(value=settings.heartbeat_timeout_sec)
    rh = ttk.Frame(s_safe)
    rh.pack(fill="x", pady=2)
    ttk.Label(rh, text="하트비트 끊김 자동 복귀 (초):", width=30).pack(side="left")
    ttk.Spinbox(rh, from_=1.0, to=10.0, increment=0.5, textvariable=hb_var, width=10).pack(side="left")

    clip_var = tk.BooleanVar(value=settings.clipboard_sync_enabled)
    ttk.Checkbutton(s_safe, text="양방향 텍스트 클립보드 실시간 동기화 (Ctrl+C / Ctrl+V)", variable=clip_var).pack(
        anchor="w", pady=2
    )

    s_net = ttk.LabelFrame(tab_set, text="네트워크 포트 및 Android ADB 설정", padding=8)
    s_net.pack(fill="x", pady=(0, 8))

    disc_port_var = tk.IntVar(value=settings.discovery_port)
    ctrl_port_var = tk.IntVar(value=settings.control_port)
    mouse_port_var = tk.IntVar(value=settings.mouse_port)
    adb_path_var = tk.StringVar(value=settings.adb_path)

    for label, var in (
        ("UDP 디스커버리 포트:", disc_port_var),
        ("TCP 제어/키/클립보드 포트:", ctrl_port_var),
        ("UDP 바이너리 마우스 포트:", mouse_port_var),
    ):
        rn = ttk.Frame(s_net)
        rn.pack(fill="x", pady=2)
        ttk.Label(rn, text=label, width=30).pack(side="left")
        ttk.Spinbox(rn, from_=1024, to=65535, textvariable=var, width=12).pack(side="left")

    ra = ttk.Frame(s_net)
    ra.pack(fill="x", pady=2)
    ttk.Label(ra, text="ADB 실행 파일 경로:", width=30).pack(side="left")
    ttk.Entry(ra, textvariable=adb_path_var, width=42).pack(side="left")

    def save_all_settings() -> None:
        old_ports = (
            controller.settings.discovery_port,  # type: ignore[attr-defined]
            controller.settings.control_port,  # type: ignore[attr-defined]
            controller.settings.mouse_port,  # type: ignore[attr-defined]
        )
        s = controller.settings  # type: ignore[attr-defined]
        s.edge_dwell_ms = int(dwell_var.get())
        s.enable_corner_deadzone = bool(corner_en_var.get())
        s.corner_deadzone_px = int(corner_px_var.get())
        s.mouse_sensitivity = float(sens_var.get())
        pv = panic_var.get()
        s.panic_hotkey = "ScrollLock" if pv == panic_choices[1] else ("Ctrl+Alt+Esc" if pv == panic_choices[2] else "Both")
        s.heartbeat_timeout_sec = float(hb_var.get())
        s.clipboard_sync_enabled = bool(clip_var.get())
        s.discovery_port = int(disc_port_var.get())
        s.control_port = int(ctrl_port_var.get())
        s.mouse_port = int(mouse_port_var.get())
        s.adb_path = adb_path_var.get().strip() or "adb"

        save_settings(s)
        controller.apply_settings(s)  # type: ignore[attr-defined]
        changed = (s.discovery_port, s.control_port, s.mouse_port) != old_ports
        extra = "\n(변경된 네트워크 포트로 서버 소켓을 자동 재시작했습니다.)" if changed else ""
        messagebox.showinfo(APP_NAME, f"설정이 저장되고 즉시 적용되었습니다.{extra}")

    ttk.Button(tab_set, text="설정 저장 및 즉시 적용", command=save_all_settings).pack(anchor="e", pady=6)

    # ==================================================================
    # Refresh & Signal Pump
    # ==================================================================
    def refresh_all() -> None:
        sel = selected_device_id()
        for item in tree.get_children():
            tree.delete(item)
        connected = controller.net_server.get_connected_device_ids()  # type: ignore[attr-defined]
        for dev in device_store.list_all():
            dev_type = "Android (ADB/UHID)" if dev.device_type == "android" else "Windows PC"
            if dev.blocked:
                st = "차단됨"
            elif dev.device_id in connected:
                st = "● 온라인"
            else:
                st = "○ 오프라인"
            addr = dev.adb_serial if dev.device_type == "android" else (dev.last_ip or "-")
            res = f"{dev.screen_width}×{dev.screen_height} ({int(dev.dpi_scale * 100)}%)"
            tree.insert("", "end", iid=dev.device_id, values=(dev.name, dev_type, st, addr, res))
        if sel and tree.exists(sel):
            tree.selection_set(sel)
        canvas.reload()
        adj_var.set(canvas.describe_adjacencies())

    def tick_pin() -> None:
        state = pairing_manager.get_active_state()
        if state is not None:
            rem = int(pairing_manager.remaining_seconds())
            pin_var.set(f"{state.pin[:3]} {state.pin[3:]}")
            pin_timer_var.set(f"유효 시간: {rem}초 남음 (남은 시도: {state.attempts_left}회)")
        else:
            if pin_var.get() != "PIN 미생성":
                pin_var.set("PIN 미생성")
                pin_timer_var.set("서브 PC에서 새 기기를 연결하려면 [6자리 PIN 생성]을 누르세요.")

    def pump_events() -> None:
        while True:
            try:
                ev, args = ui_queue.get_nowait()
            except queue.Empty:
                break
            if ev == "mode":
                mode, detail = args
                cnt = len(controller.net_server.get_connected_device_ids())  # type: ignore[attr-defined]
                text = f"상태: {detail} (연결 {cnt}대)"
                status_var.set(text)
                tr = tray_holder.get("tray")
                if tr is not None:
                    tr.update(
                        tooltip=f"{APP_NAME} 서버 - {detail} (연결 {cnt}대)",
                        color_hex="#10B981" if mode == "remote" else "#2563EB",
                    )
            elif ev == "clients":
                refresh_all()
                cnt = len(controller.net_server.get_connected_device_ids())  # type: ignore[attr-defined]
                is_rem = bool(controller.input_hook.is_remote_mode)  # type: ignore[attr-defined]
                detail = "원격 제어 중" if is_rem else "로컬 메인 PC 제어 중"
                status_var.set(f"상태: {detail} (연결 {cnt}대)")
                tr = tray_holder.get("tray")
                if tr is not None:
                    tr.update(
                        tooltip=f"{APP_NAME} 서버 - {detail} (연결 {cnt}대)",
                        color_hex="#10B981" if is_rem else "#2563EB",
                    )
            elif ev == "toast":
                title, msg = args
                status_var.set(f"알림: {title} - {msg}")
                tr = tray_holder.get("tray")
                if tr is not None:
                    tr.show_balloon(title, msg)
            elif ev == "show":
                show_window()
            elif ev == "quick_pin":
                notebook.select(0)
                gen_pin()
                show_window()
            elif ev == "quit":
                quit_completely()
                return
        tick_pin()
        root.after(250, pump_events)

    controller.signals.mode_changed.connect(lambda m, d: ui_queue.put(("mode", (m, d))))  # type: ignore[attr-defined]
    controller.signals.clients_changed.connect(lambda: ui_queue.put(("clients", ())))  # type: ignore[attr-defined]
    controller.signals.toast_requested.connect(lambda t, m: ui_queue.put(("toast", (t, m))))  # type: ignore[attr-defined]

    def build_tray_menu() -> list[TrayMenuItem]:
        cnt = len(controller.net_server.get_connected_device_ids())  # type: ignore[attr-defined]
        st = "원격 제어 중" if controller.input_hook.is_remote_mode else "로컬 제어 중"  # type: ignore[attr-defined]
        return [
            TrayMenuItem(f"CrossFlow 서버: {st} (연결 {cnt}대)", enabled=False),
            TrayMenuItem("", separator=True),
            TrayMenuItem("설정 및 디스플레이 배치 열기", callback=lambda: ui_queue.put(("show", ()))),
            TrayMenuItem("6자리 PIN 빠른 생성", callback=lambda: ui_queue.put(("quick_pin", ()))),
            TrayMenuItem(
                "비상 탈출 (메인 PC로 복귀)",
                callback=lambda: controller.panic_release("트레이 메뉴 비상 탈출"),  # type: ignore[attr-defined]
            ),
            TrayMenuItem("", separator=True),
            TrayMenuItem("CrossFlow 서버 완전 종료", callback=lambda: ui_queue.put(("quit", ()))),
        ]

    tray = Win32TrayIcon(
        tooltip=f"{APP_NAME} 서버 - 로컬 제어 중",
        color_hex="#2563EB",
        menu_builder=build_tray_menu,
        on_activate=lambda: ui_queue.put(("show", ())),
    )
    if tray.start():
        tray_holder["tray"] = tray
        # Clicking [X] minimizes to system tray instead of exiting!
        root.protocol("WM_DELETE_WINDOW", hide_to_tray)
    else:
        root.protocol("WM_DELETE_WINDOW", quit_completely)

    controller.start()  # type: ignore[attr-defined]
    refresh_all()

    # If devices are already registered, start silently in the system tray!
    if tray_holder["tray"] is not None and len(device_store.list_all()) > 0:
        root.withdraw()
        tray_holder["tray"].show_balloon(
            f"{APP_NAME} 서버 백그라운드 시작됨",
            f"트레이에서 실행 중입니다. 비상 탈출: {controller.settings.panic_hotkey}",  # type: ignore[attr-defined]
        )

    root.after(250, pump_events)
    root.mainloop()
    return 0
