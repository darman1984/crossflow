"""Persistent JSON storage for registered devices (devices.json) and display layout (topology.json)."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from .config import get_default_data_dir

SERVER_NODE_ID = "server"


@dataclass
class DeviceRecord:
    """Registered client device (Windows PC or Android phone/tablet)."""

    device_id: str
    name: str
    device_type: str = "windows"  # "windows" | "android"
    psk: str = ""
    last_ip: str = ""
    adb_serial: str = ""
    blocked: bool = False
    screen_width: int = 1920
    screen_height: int = 1080
    dpi_scale: float = 1.0
    created_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "DeviceRecord":
        valid = {f.name for f in cls.__dataclass_fields__.values()}
        return cls(**{k: v for k, v in data.items() if k in valid})


@dataclass
class MonitorRect:
    """Physical/logical rectangle of a single display monitor."""

    monitor_id: str
    name: str
    x: int
    y: int
    width: int
    height: int
    dpi_scale: float = 1.0
    is_primary: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "MonitorRect":
        valid = {f.name for f in cls.__dataclass_fields__.values()}
        return cls(**{k: v for k, v in data.items() if k in valid})


@dataclass
class TopologyNode:
    """Display node placed on the virtual 2D topology canvas.

    Coordinates (x, y, width, height) are expressed in unified logical desktop pixels
    matching the server's Win32 virtual screen coordinate space for the server node,
    and DPI-scaled logical size for remote nodes so physical monitor sizes align naturally.
    """

    node_id: str
    label: str
    node_type: str = "windows"  # "server" | "windows" | "android"
    x: float = 0.0
    y: float = 0.0
    width: float = 1920.0
    height: float = 1080.0
    physical_width: int = 1920
    physical_height: int = 1080
    dpi_scale: float = 1.0
    enabled: bool = True

    @property
    def left(self) -> float:
        return self.x

    @property
    def top(self) -> float:
        return self.y

    @property
    def right(self) -> float:
        return self.x + self.width

    @property
    def bottom(self) -> float:
        return self.y + self.height

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "TopologyNode":
        valid = {f.name for f in cls.__dataclass_fields__.values()}
        return cls(**{k: v for k, v in data.items() if k in valid})


def _atomic_write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


class DeviceStore:
    """Thread-safe CRUD store for registered devices backed by devices.json."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = path or (get_default_data_dir() / "devices.json")
        self._lock = threading.RLock()
        self._devices: dict[str, DeviceRecord] = {}
        self.load()

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> None:
        with self._lock:
            self._devices.clear()
            if not self._path.exists():
                return
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
                items = raw.get("devices", []) if isinstance(raw, dict) else []
                for item in items:
                    if isinstance(item, dict) and item.get("device_id"):
                        rec = DeviceRecord.from_dict(item)
                        self._devices[rec.device_id] = rec
            except Exception:
                self._devices.clear()

    def save(self) -> None:
        with self._lock:
            data = {
                "version": 1,
                "devices": [d.to_dict() for d in self._devices.values()],
            }
            _atomic_write_json(self._path, data)

    def list_all(self) -> list[DeviceRecord]:
        with self._lock:
            return [DeviceRecord.from_dict(d.to_dict()) for d in self._devices.values()]

    def get(self, device_id: str) -> Optional[DeviceRecord]:
        with self._lock:
            rec = self._devices.get(device_id)
            return DeviceRecord.from_dict(rec.to_dict()) if rec else None

    def add_or_update(self, record: DeviceRecord) -> DeviceRecord:
        with self._lock:
            existing = self._devices.get(record.device_id)
            if existing is not None:
                record.created_at = existing.created_at
            self._devices[record.device_id] = record
            self.save()
            return DeviceRecord.from_dict(record.to_dict())

    def rename(self, device_id: str, new_name: str) -> bool:
        cleaned = new_name.strip()
        if not cleaned:
            return False
        with self._lock:
            rec = self._devices.get(device_id)
            if rec is None:
                return False
            rec.name = cleaned
            self.save()
            return True

    def set_blocked(self, device_id: str, blocked: bool) -> bool:
        with self._lock:
            rec = self._devices.get(device_id)
            if rec is None:
                return False
            rec.blocked = bool(blocked)
            self.save()
            return True

    def is_blocked(self, device_id: str) -> bool:
        with self._lock:
            rec = self._devices.get(device_id)
            return bool(rec.blocked) if rec else False

    def update_connection_info(
        self,
        device_id: str,
        last_ip: Optional[str] = None,
        screen_width: Optional[int] = None,
        screen_height: Optional[int] = None,
        dpi_scale: Optional[float] = None,
    ) -> Optional[DeviceRecord]:
        with self._lock:
            rec = self._devices.get(device_id)
            if rec is None:
                return None
            if last_ip is not None:
                rec.last_ip = last_ip
            if screen_width and screen_width > 0:
                rec.screen_width = int(screen_width)
            if screen_height and screen_height > 0:
                rec.screen_height = int(screen_height)
            if dpi_scale and dpi_scale > 0:
                rec.dpi_scale = float(dpi_scale)
            rec.last_seen = time.time()
            self.save()
            return DeviceRecord.from_dict(rec.to_dict())

    def remove(self, device_id: str) -> bool:
        with self._lock:
            if device_id in self._devices:
                del self._devices[device_id]
                self.save()
                return True
            return False


class TopologyStore:
    """Thread-safe store for 2D display layout backed by topology.json."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = path or (get_default_data_dir() / "topology.json")
        self._lock = threading.RLock()
        self._nodes: dict[str, TopologyNode] = {}
        self.load()

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> None:
        with self._lock:
            self._nodes.clear()
            if not self._path.exists():
                return
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
                items = raw.get("nodes", []) if isinstance(raw, dict) else []
                for item in items:
                    if isinstance(item, dict) and item.get("node_id"):
                        node = TopologyNode.from_dict(item)
                        self._nodes[node.node_id] = node
            except Exception:
                self._nodes.clear()

    def save(self) -> None:
        with self._lock:
            data = {
                "version": 1,
                "nodes": [n.to_dict() for n in self._nodes.values()],
            }
            _atomic_write_json(self._path, data)

    def list_nodes(self) -> list[TopologyNode]:
        with self._lock:
            return [TopologyNode.from_dict(n.to_dict()) for n in self._nodes.values()]

    def get_node(self, node_id: str) -> Optional[TopologyNode]:
        with self._lock:
            node = self._nodes.get(node_id)
            return TopologyNode.from_dict(node.to_dict()) if node else None

    def upsert_node(self, node: TopologyNode) -> TopologyNode:
        with self._lock:
            self._nodes[node.node_id] = node
            self.save()
            return TopologyNode.from_dict(node.to_dict())

    def update_server_bounds(
        self,
        label: str,
        x: float,
        y: float,
        width: float,
        height: float,
        dpi_scale: float = 1.0,
    ) -> TopologyNode:
        """Synchronize the server node's geometry with live Windows monitor bounds."""
        with self._lock:
            node = TopologyNode(
                node_id=SERVER_NODE_ID,
                label=label,
                node_type="server",
                x=float(x),
                y=float(y),
                width=float(width),
                height=float(height),
                physical_width=int(round(width)),
                physical_height=int(round(height)),
                dpi_scale=float(dpi_scale),
                enabled=True,
            )
            self._nodes[SERVER_NODE_ID] = node
            self.save()
            return TopologyNode.from_dict(node.to_dict())

    def ensure_device_node(self, device: DeviceRecord) -> TopologyNode:
        """Ensure a registered device exists on the topology canvas; auto-place to the right."""
        with self._lock:
            existing = self._nodes.get(device.device_id)
            scale = device.dpi_scale if device.dpi_scale > 0 else 1.0
            # Keep Android displays visually proportional (~0.5x logical height for portrait phones)
            if device.device_type == "android":
                logical_w = max(360.0, float(device.screen_width) / max(scale, 2.0))
                logical_h = max(640.0, float(device.screen_height) / max(scale, 2.0))
            else:
                logical_w = max(640.0, float(device.screen_width) / scale)
                logical_h = max(480.0, float(device.screen_height) / scale)

            if existing is not None:
                existing.label = device.name
                existing.node_type = device.device_type
                existing.physical_width = device.screen_width
                existing.physical_height = device.screen_height
                existing.dpi_scale = scale
                existing.width = logical_w
                existing.height = logical_h
                existing.enabled = not device.blocked
                self.save()
                return TopologyNode.from_dict(existing.to_dict())

            # Place cleanly snapped to the right edge of the rightmost existing node
            if self._nodes:
                rightmost = max(self._nodes.values(), key=lambda n: n.right)
                new_x = rightmost.right
                new_y = rightmost.y + (rightmost.height - logical_h) / 2.0
            else:
                new_x = 1920.0
                new_y = 0.0

            node = TopologyNode(
                node_id=device.device_id,
                label=device.name,
                node_type=device.device_type,
                x=new_x,
                y=new_y,
                width=logical_w,
                height=logical_h,
                physical_width=device.screen_width,
                physical_height=device.screen_height,
                dpi_scale=scale,
                enabled=not device.blocked,
            )
            self._nodes[device.device_id] = node
            self.save()
            return TopologyNode.from_dict(node.to_dict())

    def set_node_position(self, node_id: str, x: float, y: float) -> bool:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is None:
                return False
            node.x = float(x)
            node.y = float(y)
            self.save()
            return True

    def remove_node(self, node_id: str) -> bool:
        if node_id == SERVER_NODE_ID:
            return False
        with self._lock:
            if node_id in self._nodes:
                del self._nodes[node_id]
                self.save()
                return True
            return False
