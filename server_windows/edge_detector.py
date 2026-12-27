"""Topology-aware edge collision detection and target device routing."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Iterable, Optional

from shared.device_store import SERVER_NODE_ID, MonitorRect, TopologyNode

OPPOSITE_EDGE = {
    "left": "right",
    "right": "left",
    "top": "bottom",
    "bottom": "top",
}


@dataclass(frozen=True)
class EdgeTransition:
    """Represents a validated cursor crossing from the server to a target device."""

    target_node_id: str
    target_type: str
    server_edge: str      # Edge of server crossed: "left"|"right"|"top"|"bottom"
    target_entry_edge: str  # Opposite edge on target: "right"|"left"|"bottom"|"top"
    norm_pos: float       # Normalized position [0.0, 1.0] along the target's entry edge
    server_x: int
    server_y: int


class EdgeDetector:
    """Determines when the server cursor crosses an outer edge into an adjacent remote node.

    Features:
    - True multi-monitor awareness (internal seams between server monitors never trigger).
    - Drag-and-drop topology matching across left/right/top/bottom edges with snap tolerance.
    - Corner deadzone filtering to avoid accidental triggers on window close buttons / taskbar.
    - Configurable edge dwell timer (ms) to prevent accidental grazing.
    - Bidirectional coordinate mapping (server <-> remote normalized edge position).
    """

    def __init__(
        self,
        monitors: list[MonitorRect],
        nodes: list[TopologyNode],
        edge_margin_px: int = 1,
        enable_corner_deadzone: bool = True,
        corner_deadzone_px: int = 32,
        edge_dwell_ms: int = 0,
        adjacency_tolerance_px: float = 48.0,
    ) -> None:
        self._monitors: list[MonitorRect] = list(monitors)
        self._nodes: dict[str, TopologyNode] = {n.node_id: n for n in nodes}
        self.edge_margin_px = max(0, int(edge_margin_px))
        self.enable_corner_deadzone = bool(enable_corner_deadzone)
        self.corner_deadzone_px = max(0, int(corner_deadzone_px))
        self.edge_dwell_ms = max(0, int(edge_dwell_ms))
        self.adjacency_tolerance_px = float(adjacency_tolerance_px)

        # Dwell tracking state
        self._dwell_key: Optional[tuple[str, str]] = None
        self._dwell_started_at: float = 0.0

    def update_layout(
        self,
        monitors: Optional[list[MonitorRect]] = None,
        nodes: Optional[list[TopologyNode]] = None,
    ) -> None:
        if monitors is not None:
            self._monitors = list(monitors)
        if nodes is not None:
            self._nodes = {n.node_id: n for n in nodes}
        self.reset_dwell()

    def update_options(
        self,
        edge_margin_px: Optional[int] = None,
        enable_corner_deadzone: Optional[bool] = None,
        corner_deadzone_px: Optional[int] = None,
        edge_dwell_ms: Optional[int] = None,
    ) -> None:
        if edge_margin_px is not None:
            self.edge_margin_px = max(0, int(edge_margin_px))
        if enable_corner_deadzone is not None:
            self.enable_corner_deadzone = bool(enable_corner_deadzone)
        if corner_deadzone_px is not None:
            self.corner_deadzone_px = max(0, int(corner_deadzone_px))
        if edge_dwell_ms is not None:
            self.edge_dwell_ms = max(0, int(edge_dwell_ms))

    def reset_dwell(self) -> None:
        self._dwell_key = None
        self._dwell_started_at = 0.0

    def _get_server_node(self) -> TopologyNode:
        node = self._nodes.get(SERVER_NODE_ID)
        if node is not None:
            return node
        if self._monitors:
            min_x = min(m.x for m in self._monitors)
            min_y = min(m.y for m in self._monitors)
            max_x = max(m.x + m.width for m in self._monitors)
            max_y = max(m.y + m.height for m in self._monitors)
            return TopologyNode(
                node_id=SERVER_NODE_ID,
                label="Server",
                node_type="server",
                x=float(min_x),
                y=float(min_y),
                width=float(max_x - min_x),
                height=float(max_y - min_y),
            )
        return TopologyNode(SERVER_NODE_ID, "Server", "server", 0.0, 0.0, 1920.0, 1080.0)

    def _find_monitor_containing(self, x: int, y: int) -> Optional[MonitorRect]:
        for m in self._monitors:
            if m.x <= x < m.x + m.width and m.y <= y < m.y + m.height:
                return m
        # Fallback: nearest monitor by clamped distance (handles exact right/bottom edge)
        if not self._monitors:
            return None
        best = None
        best_dist = float("inf")
        for m in self._monitors:
            cx = min(max(x, m.x), m.x + m.width - 1)
            cy = min(max(y, m.y), m.y + m.height - 1)
            dist = (x - cx) ** 2 + (y - cy) ** 2
            if dist < best_dist:
                best_dist = dist
                best = m
        return best

    def _point_in_any_monitor(self, x: int, y: int) -> bool:
        for m in self._monitors:
            if m.x <= x < m.x + m.width and m.y <= y < m.y + m.height:
                return True
        return False

    def _is_in_corner_deadzone(self, x: int, y: int, edge: str, mon: MonitorRect) -> bool:
        if not self.enable_corner_deadzone or self.corner_deadzone_px <= 0:
            return False
        dz = min(self.corner_deadzone_px, mon.width // 3, mon.height // 3)
        if edge in ("left", "right"):
            return (y - mon.y) < dz or (mon.y + mon.height - 1 - y) < dz
        return (x - mon.x) < dz or (mon.x + mon.width - 1 - x) < dz

    def _detect_outer_edges(self, x: int, y: int, mon: MonitorRect) -> list[str]:
        """Return list of outer monitor edges currently touched by (x, y)."""
        margin = self.edge_margin_px
        probe = margin + 4
        edges: list[str] = []

        if x <= mon.x + margin:
            if not self._point_in_any_monitor(mon.x - probe, y):
                edges.append("left")
        if x >= mon.x + mon.width - 1 - margin:
            if not self._point_in_any_monitor(mon.x + mon.width - 1 + probe, y):
                edges.append("right")
        if y <= mon.y + margin:
            if not self._point_in_any_monitor(x, mon.y - probe):
                edges.append("top")
        if y >= mon.y + mon.height - 1 - margin:
            if not self._point_in_any_monitor(x, mon.y + mon.height - 1 + probe):
                edges.append("bottom")

        return edges

    def _match_target_node(
        self,
        edge: str,
        x: int,
        y: int,
        server_node: TopologyNode,
        connected_ids: Optional[Iterable[str]],
    ) -> Optional[tuple[TopologyNode, float]]:
        """Find the closest enabled (and connected) remote node touching the given server edge."""
        allowed = set(connected_ids) if connected_ids is not None else None
        tol = self.adjacency_tolerance_px
        best: Optional[tuple[float, TopologyNode, float]] = None

        for node in self._nodes.values():
            if node.node_id == SERVER_NODE_ID or not node.enabled:
                continue
            if allowed is not None and node.node_id not in allowed:
                continue

            if edge == "right":
                gap = abs(node.left - server_node.right)
                if gap <= tol and (node.top - tol * 0.25) <= y <= (node.bottom + tol * 0.25):
                    norm = (y - node.top) / max(node.height, 1.0)
                    norm = min(max(norm, 0.0), 1.0)
                    if best is None or gap < best[0]:
                        best = (gap, node, norm)
            elif edge == "left":
                gap = abs(node.right - server_node.left)
                if gap <= tol and (node.top - tol * 0.25) <= y <= (node.bottom + tol * 0.25):
                    norm = (y - node.top) / max(node.height, 1.0)
                    norm = min(max(norm, 0.0), 1.0)
                    if best is None or gap < best[0]:
                        best = (gap, node, norm)
            elif edge == "top":
                gap = abs(node.bottom - server_node.top)
                if gap <= tol and (node.left - tol * 0.25) <= x <= (node.right + tol * 0.25):
                    norm = (x - node.left) / max(node.width, 1.0)
                    norm = min(max(norm, 0.0), 1.0)
                    if best is None or gap < best[0]:
                        best = (gap, node, norm)
            elif edge == "bottom":
                gap = abs(node.top - server_node.bottom)
                if gap <= tol and (node.left - tol * 0.25) <= x <= (node.right + tol * 0.25):
                    norm = (x - node.left) / max(node.width, 1.0)
                    norm = min(max(norm, 0.0), 1.0)
                    if best is None or gap < best[0]:
                        best = (gap, node, norm)

        if best is None:
            return None
        return best[1], best[2]

    def check_cursor(
        self,
        x: int,
        y: int,
        connected_ids: Optional[Iterable[str]] = None,
        now: Optional[float] = None,
    ) -> Optional[EdgeTransition]:
        """Evaluate whether cursor at (x, y) should transition to a remote device."""
        mon = self._find_monitor_containing(x, y)
        if mon is None:
            self.reset_dwell()
            return None

        edges = self._detect_outer_edges(x, y, mon)
        if not edges:
            self.reset_dwell()
            return None

        server_node = self._get_server_node()
        candidate: Optional[EdgeTransition] = None

        for edge in edges:
            if self._is_in_corner_deadzone(x, y, edge, mon):
                continue
            matched = self._match_target_node(edge, x, y, server_node, connected_ids)
            if matched is not None:
                target_node, norm_pos = matched
                candidate = EdgeTransition(
                    target_node_id=target_node.node_id,
                    target_type=target_node.node_type,
                    server_edge=edge,
                    target_entry_edge=OPPOSITE_EDGE[edge],
                    norm_pos=norm_pos,
                    server_x=x,
                    server_y=y,
                )
                break

        if candidate is None:
            self.reset_dwell()
            return None

        # Enforce dwell time if configured
        if self.edge_dwell_ms > 0:
            ts = now if now is not None else time.monotonic()
            key = (candidate.target_node_id, candidate.server_edge)
            if self._dwell_key != key:
                self._dwell_key = key
                self._dwell_started_at = ts
                return None
            elapsed_ms = (ts - self._dwell_started_at) * 1000.0
            if elapsed_ms < self.edge_dwell_ms:
                return None

        self.reset_dwell()
        return candidate

    def map_return_point(
        self,
        target_node_id: str,
        return_edge: str,
        norm_pos: float,
        inset_px: int = 8,
    ) -> tuple[int, int]:
        """Map a cursor returning from target_node_id onto the corresponding server pixel.

        `return_edge` is the edge on the remote device the cursor crossed to come back
        (e.g., 'left' when returning from a right-hand secondary PC).
        """
        server_node = self._get_server_node()
        target_node = self._nodes.get(target_node_id)
        norm = min(max(float(norm_pos), 0.0), 1.0)

        if target_node is None:
            cx = int(server_node.x + server_node.width / 2)
            cy = int(server_node.y + server_node.height / 2)
            return cx, cy

        # server_edge is opposite of target's return_edge
        server_edge = OPPOSITE_EDGE.get(return_edge, "right")
        if server_edge == "right":
            rx = int(server_node.right - inset_px)
            ry = int(target_node.top + norm * target_node.height)
        elif server_edge == "left":
            rx = int(server_node.left + inset_px)
            ry = int(target_node.top + norm * target_node.height)
        elif server_edge == "bottom":
            rx = int(target_node.left + norm * target_node.width)
            ry = int(server_node.bottom - inset_px)
        else:  # top
            rx = int(target_node.left + norm * target_node.width)
            ry = int(server_node.top + inset_px)

        # Clamp strictly into a valid server monitor so cursor never lands in dead space
        mon = self._find_monitor_containing(rx, ry)
        if mon is not None:
            rx = min(max(rx, mon.x + inset_px), mon.x + mon.width - 1 - inset_px)
            ry = min(max(ry, mon.y + inset_px), mon.y + mon.height - 1 - inset_px)
        return rx, ry

    def get_client_edge_to_server(self, target_node_id: str) -> Optional[str]:
        """Return which outer edge of `target_node_id` touches the Server node (for bidirectional control).

        For example, if the client sits to the RIGHT of the server, the client's 'left' edge
        touches the server, so this returns 'left'.
        """
        node = self._nodes.get(target_node_id)
        if node is None or not node.enabled or target_node_id == SERVER_NODE_ID:
            return None
        srv = self._get_server_node()
        tol = self.adjacency_tolerance_px

        candidates: list[tuple[float, str]] = []
        v_overlap = min(node.bottom, srv.bottom) - max(node.top, srv.top)
        if v_overlap > -tol * 0.25:
            gap_right = abs(node.left - srv.right)
            if gap_right <= tol:
                candidates.append((gap_right, "left"))
            gap_left = abs(node.right - srv.left)
            if gap_left <= tol:
                candidates.append((gap_left, "right"))

        h_overlap = min(node.right, srv.right) - max(node.left, srv.left)
        if h_overlap > -tol * 0.25:
            gap_top = abs(node.bottom - srv.top)
            if gap_top <= tol:
                candidates.append((gap_top, "bottom"))
            gap_bottom = abs(node.top - srv.bottom)
            if gap_bottom <= tol:
                candidates.append((gap_bottom, "top"))

        if not candidates:
            return None
        candidates.sort(key=lambda x: x[0])
        return candidates[0][1]
