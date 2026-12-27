"""Global constants and JSON-backed application settings for CrossFlow."""

from __future__ import annotations

import json
import os
import socket
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

APP_NAME = "CrossFlow"
APP_VERSION = "1.0.0"

# Network ports
DISCOVERY_PORT = 45100
CONTROL_PORT = 45101
MOUSE_UDP_PORT = 45102

# Heartbeat & safety timings
HEARTBEAT_INTERVAL_SEC = 0.5
HEARTBEAT_TIMEOUT_SEC = 2.0
SOCKET_CONNECT_TIMEOUT_SEC = 5.0
RECONNECT_BASE_DELAY_SEC = 1.0
RECONNECT_MAX_DELAY_SEC = 8.0

# Protocol limits
MAX_TCP_MESSAGE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_CLIPBOARD_BYTES = 1 * 1024 * 1024  # 1 MiB


def get_default_data_dir() -> Path:
    """Return default persistent data directory inside the project folder."""
    env_dir = os.environ.get("CROSSFLOW_DATA_DIR")
    if env_dir:
        path = Path(env_dir)
    else:
        path = Path(__file__).resolve().parent.parent / "data"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _default_hostname() -> str:
    try:
        return socket.gethostname() or "Windows-PC"
    except Exception:
        return "Windows-PC"


@dataclass
class AppSettings:
    """Persistent user and network configuration."""

    settings_version: int = 2
    device_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    device_name: str = field(default_factory=_default_hostname)
    discovery_port: int = DISCOVERY_PORT
    control_port: int = CONTROL_PORT
    mouse_port: int = MOUSE_UDP_PORT

    # Edge transition & ergonomics
    edge_dwell_ms: int = 0
    edge_trigger_margin_px: int = 1
    enable_corner_deadzone: bool = True
    corner_deadzone_px: int = 32
    mouse_sensitivity: float = 1.0

    # Safety & panic switch
    panic_hotkey: str = "Both"  # "Both", "ScrollLock", or "Ctrl+Alt+Esc"
    heartbeat_timeout_sec: float = HEARTBEAT_TIMEOUT_SEC

    # Clipboard sync
    clipboard_sync_enabled: bool = True
    clipboard_max_bytes: int = MAX_CLIPBOARD_BYTES

    # Client convenience
    last_server_ip: str = ""
    auto_connect: bool = True

    # Android ADB UHID defaults
    adb_path: str = "adb"
    android_default_width: int = 1080
    android_default_height: int = 2340
    android_mouse_scale: float = 1.0

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "AppSettings":
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)


def load_settings(path: Optional[Path] = None) -> AppSettings:
    """Load settings from JSON, migrating legacy defaults and creating defaults if missing."""
    target = path or (get_default_data_dir() / "settings.json")
    if target.exists():
        loaded: Optional[AppSettings] = None
        migrated = False
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                raw_ver = int(raw.get("settings_version", 1))
                loaded = AppSettings.from_dict(raw)
                # Migrate legacy v1 default ("ScrollLock" previously meant ScrollLock + Ctrl+Alt+Esc)
                # so laptops without a ScrollLock key never lose Ctrl+Alt+Esc escape (Issue #1-B).
                if raw_ver < 2:
                    if (loaded.panic_hotkey or "").strip().lower() == "scrolllock":
                        loaded.panic_hotkey = "Both"
                    loaded.settings_version = 2
                    migrated = True
        except Exception:
            loaded = None

        if loaded is not None:
            # Isolate migration save errors so a transient PermissionError never resets
            # the user's device_id or existing settings (Issue #1-L).
            if migrated:
                try:
                    save_settings(loaded, target)
                except Exception:
                    pass
            return loaded

    settings = AppSettings()
    try:
        save_settings(settings, target)
    except Exception:
        pass
    return settings


def save_settings(settings: AppSettings, path: Optional[Path] = None) -> Path:
    """Atomically save settings to JSON."""
    target = path or (get_default_data_dir() / "settings.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_suffix(".json.tmp")
    tmp_path.write_text(
        json.dumps(settings.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    os.replace(tmp_path, target)
    return target
