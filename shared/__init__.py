"""CrossFlow shared package: configuration, protocol, authentication, and storage."""

from .config import (
    APP_NAME,
    APP_VERSION,
    CONTROL_PORT,
    DISCOVERY_PORT,
    HEARTBEAT_INTERVAL_SEC,
    HEARTBEAT_TIMEOUT_SEC,
    MOUSE_UDP_PORT,
    AppSettings,
    get_default_data_dir,
    load_settings,
    save_settings,
)

__all__ = [
    "APP_NAME",
    "APP_VERSION",
    "DISCOVERY_PORT",
    "CONTROL_PORT",
    "MOUSE_UDP_PORT",
    "HEARTBEAT_INTERVAL_SEC",
    "HEARTBEAT_TIMEOUT_SEC",
    "AppSettings",
    "get_default_data_dir",
    "load_settings",
    "save_settings",
]
