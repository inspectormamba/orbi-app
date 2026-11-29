"""Settings stored in %LOCALAPPDATA%\\OrbiControl\\settings.json (secrets DPAPI-encrypted)."""
import json
import os
import threading
from pathlib import Path

from . import dpapi, osdep

DATA_DIR = Path(os.environ.get("ORBI_DATA_DIR") or osdep.default_data_dir())
SETTINGS_FILE = DATA_DIR / "settings.json"

DEFAULTS = {
    "router_host": "192.168.1.1",
    "router_user": "admin",
    "router_password_enc": "",
    "pin_hash": "",  # pbkdf2 hash of the primary app PIN; empty until setup
    "extra_pins": [],  # additional PINs the user added: [{"label": str, "hash": str}]
    "session_secret": "",
    "port": 8470,
    "health_interval": 30,  # seconds between internet/router checks
    "scan_interval": 120,  # seconds between device/satellite scans
    "traffic_interval": 900,
    "speedtest_daily_at": "04:00",  # "" disables the scheduled speed test
    "alert_new_devices": True,
    "alert_admin_login_failures": True,
    "allowed_login_ips": [],  # when not empty, only these addresses or ranges may use the app (this PC always may)
    "phone_https": False,  # the phone link: plain HTTP (default) or HTTPS with a certificate; applies at restart
    "block_pin_attackers": True,  # a program attacking the PIN page gets its device blocked at the router  # when off, failed router admin logins are neither recorded nor notified
    "mute_new_device_macs": [],  # MACs whose new-device joins are still recorded but raise no notification
    "log_interval": 600,  # seconds between router-log reads (each is a short admin login)
    "default_profile_id": None,  # profile followed by devices that aren't in one (incl. brand-new devices)
    "forget_stale_devices_days": 0,  # off by default; when set, a device offline this many days is removed from the list
    "hold_new_devices": False,  # block never-seen devices until a parent approves them
    "protected_macs": [],  # never blocked (this PC is added automatically)
    "check_updates": True,  # look for new versions on GitHub twice a day (installing always needs a click)
    "exposure_watch": False,  # once a day, check every device for SSH, Remote Desktop, VNC and the like
    "vulnscan_watch": False,  # once a day, the device check: unencrypted logins, backdoor ports, firmware vulnerabilities
    "revoked_sessions": {},  # nonce -> expiry of session tokens that were signed out
}

_lock = threading.Lock()
on_save = None  # called with each patch Orbi Control saves itself (tamper.py tells those from outside edits)


def load() -> dict:
    with _lock:
        try:
            data = json.loads(SETTINGS_FILE.read_text("utf-8"))
        except (FileNotFoundError, ValueError):
            data = {}
    return {**DEFAULTS, **data}


def save(patch: dict) -> dict:
    with _lock:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        try:
            current = json.loads(SETTINGS_FILE.read_text("utf-8"))
        except (FileNotFoundError, ValueError):
            current = {}
        current.update(patch)
        tmp = SETTINGS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(current, indent=2), "utf-8")
        os.replace(tmp, SETTINGS_FILE)  # atomic: never leaves a half-written file
        merged = {**DEFAULTS, **current}
    if on_save:
        on_save(merged)
    return merged


def router_password(settings: dict) -> str:
    enc = settings.get("router_password_enc")
    return dpapi.unprotect(enc) if enc else ""


def set_router_password(password: str) -> dict:
    return save({"router_password_enc": dpapi.protect(password)})
