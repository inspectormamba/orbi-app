"""HTTP API + the web app (served to this PC's browser and phones on the home network)."""
import hashlib
import io
import ipaddress
import logging
import os
import re
import secrets
import socket
import threading
import time
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import auth, config, parental, tls, updater
from .guard import KEEP_DAYS as PIN_KEEP_DAYS, PinGuard
from .monitor import Monitor, fmt_duration, network_of as monitor_network_of
from .store import ACTOR
from .router import RouterClient, RouterError, norm_mac

log = logging.getLogger("orbi.web")

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
AUDIT_KEEP_DAYS = 365
AUDIT_SKIP = {"/api/events/seen", "/api/advanced/refresh"}  # bookkeeping, not changes: marking alerts read, re-reading router settings
OPEN_PATHS = {"/api/session", "/api/login", "/api/setup", "/api/tls/cert"}  # cert: loopback only, see tls_cert
INSTANCE = secrets.token_hex(8)  # changes on every start, so the page can tell the app restarted
HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class PinBody(BaseModel):
    pin: str


class SetupBody(BaseModel):
    pin: str
    router_password: str | None = None


class DevicePatch(BaseModel):
    alias: str | None = None
    profile_id: int | None = Field(default=None)
    clear_profile: bool = False


class BlockBody(BaseModel):
    blocked: bool


class ProfileBody(BaseModel):
    name: str
    emoji: str = ""


class MinutesBody(BaseModel):
    minutes: int | None = None  # None = until resumed


class RuleBody(BaseModel):
    label: str = "Bedtime"
    days: str = "0123456"
    start: str
    end: str
    enabled: bool = True


class EnabledBody(BaseModel):
    enabled: bool


class ConfirmBody(BaseModel):
    confirm: bool = False


class RebootBody(ConfirmBody):
    when: str = "now"  # now | tonight


class SettingsPatch(BaseModel):
    health_interval: int | None = None
    scan_interval: int | None = None
    speedtest_daily_at: str | None = None
    alert_new_devices: bool | None = None
    alert_admin_login_failures: bool | None = None
    block_pin_attackers: bool | None = None
    phone_https: bool | None = None
    allowed_login_ips: list[str] | None = None
    mute_new_device_macs: list[str] | None = None
    router_host: str | None = None
    check_updates: bool | None = None
    forget_stale_devices_days: int | None = None  # 0 = off


class PasswordBody(BaseModel):
    password: str


class FamilySettings(BaseModel):
    default_profile_id: int | None = None
    hold_new_devices: bool = False


class AssignBody(BaseModel):
    profile_id: int


class ProviderBody(BaseModel):
    provider: str
    account_ready: bool = False  # the parent ticked "my account is set up" (account services only)


class DnsAccountBody(BaseModel):
    dns: list[str] = []  # NextDNS
    link: str | None = None  # NextDNS; None keeps the saved one
    user: str = ""  # OpenDNS
    password: str | None = None  # OpenDNS; None keeps the saved one
    network: str = ""  # OpenDNS, only needed with more than one network on the account


class PushSetupBody(BaseModel):
    server: str | None = None  # None: ntfy.sh


class HeartbeatBody(BaseModel):
    url: str


class SiteBlockBody(BaseModel):
    mode: str  # never | always | perschedule
    keywords: list[str] = []
    days: str = "0123456"
    start: str = "00:00"
    end: str = "00:00"


class FirewallRuleBody(BaseModel):
    name: str
    protocol: str = "TCP/UDP"
    port_start: int
    port_end: int | None = None
    applies: str = "all"  # all | single | range
    ip: str = ""
    ip_end: str = ""


class FirewallRuleEdit(FirewallRuleBody):
    expected_name: str  # the rule the user was looking at, so a changed list can't make us edit another one


class ModeBody(BaseModel):
    mode: str


class LateBody(BaseModel):
    minutes: int
    profile_ids: list[int] | None = None  # None: every profile with schedules


class ReservationBody(BaseModel):
    ip: str
    mac: str
    name: str = ""


class ReservationEdit(ReservationBody):
    expected_mac: str


class DdnsBody(BaseModel):
    enabled: bool
    provider: str = "No-IP"
    host: str = ""
    user: str = ""
    password: str | None = None  # None or "" keeps the current one


class IotBody(BaseModel):
    enabled: bool
    ssid: str = ""
    band: str = "2.4"  # 2.4 | 5 | both
    security: str = "WPA2-PSK"  # WPA2-PSK | WPA-AUTO-PSK
    password: str | None = None  # None or "" keeps the current one


class PinChange(BaseModel):
    current: str
    new: str


class ExtraPinBody(BaseModel):
    current: str
    new: str
    label: str = ""


ROUTER_UNSAFE = re.compile(r'["\\<>`]')  # characters that could break out of the router's own admin pages


def router_safe(text: str, what: str):
    """Text the app types into the router's pages ends up inside the router's HTML and JavaScript (as in
    var resrv_name = "..."), so refuse characters that could break out of it and plant script there."""
    if ROUTER_UNSAFE.search(text or ""):
        raise HTTPException(400, f"The {what} can't contain \" \\ < > or `")


def ddns_points_to(host: str, router_host: str) -> list[str]:
    """What a Dynamic DNS name resolves to right now (asked through the router, like every device does)."""
    import dns.message
    import dns.query
    try:
        r = dns.query.udp(dns.message.make_query(host, "A"), router_host, timeout=3)
        return [rr.address for rrset in r.answer for rr in rrset if rrset.rdtype == 1]
    except Exception:
        return []


def iso(dt):
    return dt.isoformat(timespec="minutes") if dt else None


def create_app(monitor: Monitor) -> FastAPI:
    store = monitor.store
    throttle = auth.Throttle()
    guard = PinGuard(monitor)
    app = FastAPI(title="Orbi Control", docs_url=None, redoc_url=None)
    app.state.guard = guard

    refused_addresses: dict[str, float] = {}

    def address_allowed(ip: str, allowed: list[str] | None = None) -> bool:
        """True if `ip` may use the app. An empty allowed list means anyone on the network may."""
        allowed = config.load().get("allowed_login_ips") or [] if allowed is None else allowed
        if not allowed or ip in auth.LOCAL_IPS:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in ipaddress.ip_network(n, strict=False) for n in allowed)

    @app.middleware("http")
    async def require_login(request: Request, call_next):
        path = request.url.path
        if guard.banned(client_ip(request)):
            log.info("%s %s by %s -> 403 (banned for attacking the PIN)", request.method, path, who(request))
            return JSONResponse({"detail": "This device tried to break into Orbi Control and is shut out for a day."}, status_code=403)
        if not address_allowed(client_ip(request)):
            ip = client_ip(request)
            now = time.time()
            if now - refused_addresses.get(ip, 0) > 3600:  # one history entry per address per hour
                refused_addresses[ip] = now
                store.event("access_refused", "Refused a device that isn't on the allowed list",
                            detail=f"{who(request)} tried to open {path[:60]}. Only the addresses in settings may use Orbi Control.",
                            severity="warn")
            return JSONResponse({"detail": "This address isn't allowed to use Orbi Control"}, status_code=403)
        if path.startswith("/api/") and path not in OPEN_PATHS:
            if not auth.valid_session(request.cookies.get(auth.COOKIE), touch=True):
                guard.refused(client_ip(request), path, who(request))
                return JSONResponse({"detail": "Sign in required"}, status_code=401)
        token = ACTOR.set(who(request)) if path.startswith("/api/") and request.method != "GET" else None
        try:
            response = await call_next(request)
        finally:
            if token:
                ACTOR.reset(token)
        if token:
            log.info("%s %s by %s -> %s", request.method, path, who(request), response.status_code)
            # Activity record: every sign-in attempt (any outcome) and every change, with the device and the outcome.
            # Only the method, path and status are kept; request bodies (PINs, passwords) are never stored.
            if path not in AUDIT_SKIP:
                store.x("INSERT INTO audit(ts,device,ip,method,path,status) VALUES(?,?,?,?,?,?)",
                        (time.time(), who(request), client_ip(request), request.method, path[:200], response.status_code))
                store.x("DELETE FROM audit WHERE ts < ?", (time.time() - AUDIT_KEEP_DAYS * 86400,))
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        elif path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"  # phones re-check instead of reusing an old copy
        return response

    def router() -> RouterClient:
        if not monitor.router:
            raise HTTPException(409, "Router password not set yet (Settings)")
        return monitor.router

    def set_cookie(resp: Response, request: Request, pin_label: str = ""):
        # Secure: the browser only sends the sign-in back over HTTPS (the phone link). The loopback port is plain HTTP.
        resp.set_cookie(auth.COOKIE, auth.make_session(pin_label), max_age=auth.SESSION_DAYS * 86400, httponly=True,
                        samesite="strict", secure=request.url.scheme == "https")

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    def who(request: Request) -> str:
        ip = client_ip(request)
        if ip in ("127.0.0.1", "::1"):
            return "this PC"
        name = monitor.identify(ip)[0]
        return name if name.endswith(ip) else f"{name} ({ip})"

    def require_pin(pin: str, request: Request, settings: dict, wrong: str = "Wrong PIN") -> str:
        """Every PIN check goes through the lockout, counted before the (slow) hash comparison.
        Returns the label of the PIN used ("" for the main PIN)."""
        ip = client_ip(request)
        agent = request.headers.get("user-agent", "")
        wait = throttle.attempt(ip)
        if wait:
            guard.attempt(ip, "locked", pin, agent, who(request))  # still guessing while locked out
            raise HTTPException(429, f"Too many wrong PINs. Try again in {fmt_duration(wait)}.")
        label = auth.pin_label(pin, settings)
        if label is None:
            throttle.failure(ip)
            guard.attempt(ip, "wrong", pin, agent, who(request))
            raise HTTPException(401, wrong)
        throttle.success(ip)
        guard.attempt(ip, "ok", "", agent, who(request))
        return label

    # ---------- session ----------
    @app.get("/api/session")
    def session(request: Request):
        s = config.load()
        signed_in = auth.valid_session(request.cookies.get(auth.COOKIE))
        out = {"authenticated": signed_in, "pin_set": bool(s["pin_hash"]), "instance": INSTANCE,
               "router_configured": bool(s["router_password_enc"])}
        if signed_in or client_ip(request) in auth.LOCAL_IPS:  # the update helper on this PC checks the version
            out["version"] = updater.RUNNING
        return out

    @app.post("/api/setup")
    def setup(body: SetupBody, request: Request, response: Response):
        if config.load()["pin_hash"]:
            raise HTTPException(409, "Already set up")
        if len(body.pin) < auth.MIN_PIN:
            raise HTTPException(400, f"Use at least {auth.MIN_PIN} digits or characters")
        if body.router_password:
            _save_router_password(body.router_password)
        config.save({"pin_hash": auth.hash_pin(body.pin)})
        set_cookie(response, request)
        return {"ok": True}

    @app.post("/api/login")
    def login(body: PinBody, request: Request, response: Response):
        s = config.load()
        if not s["pin_hash"]:
            raise HTTPException(401, "Wrong PIN")
        label = require_pin(body.pin, request, s)
        set_cookie(response, request, label)
        store.event("action", "Signed in to Orbi Control", detail=f"with the extra PIN \"{label}\"" if label else "")
        return {"ok": True}

    # ---------- break-in attempts ----------
    @app.get("/api/audit")
    def audit(limit: int = 200):
        """Sign-ins (successful and failed) and changes made in the app, newest first, with the device that made them."""
        rows = store.q("SELECT ts,device,ip,method,path,status FROM audit ORDER BY ts DESC LIMIT ?", (max(1, min(limit, 1000)),))
        return rows

    @app.get("/api/security")
    def security():
        bans = [{"ip": ip, **b} for ip, b in guard.bans().items()]
        # The router's own admin page (routerlogin.net) has a separate password; its log says who failed, never what was typed.
        mine = {d["last_ip"] for d in store.q("SELECT last_ip FROM devices WHERE mac IN (%s)" % ",".join("?" * len(monitor.protected)),
                                              tuple(monitor.protected))} if monitor.protected else set()
        router_fails = [{"ts": r["ts"], "ip": r["source"], "device": monitor.device_by_ip(r["source"])}
                        for r in store.q("SELECT ts, source FROM router_log WHERE kind='Admin login failure' AND ts > ? ORDER BY ts DESC LIMIT 40",
                                         (time.time() - PIN_KEEP_DAYS * 86400,)) if r["source"] not in mine]
        return {"attempts": guard.recent(), "router_failures": router_fails, "bans": sorted(bans, key=lambda b: -b["since"]),
                "allowed_login_ips": config.load().get("allowed_login_ips") or [],
                "block_pin_attackers": config.load().get("block_pin_attackers", True)}

    @app.delete("/api/security/attempts")
    def clear_attempts():
        store.x("DELETE FROM pin_attempts")
        store.event("action", "Cleared the record of PIN attempts")
        return {"ok": True}

    @app.delete("/api/security/bans/{ip}")
    def lift_ban(ip: str):
        guard.lift(ip=ip)
        store.event("action", f"Let {ip} use Orbi Control again")
        return {"ok": True}

    @app.post("/api/logout")
    def logout(request: Request, response: Response):
        auth.revoke_session(request.cookies.get(auth.COOKIE))
        response.delete_cookie(auth.COOKIE)
        return {"ok": True}

    # ---------- status ----------
    def uptime(hours: float) -> float | None:
        start = time.time() - hours * 3600
        first = store.one("SELECT MIN(ts) AS t FROM checks")
        if not first or first["t"] is None:
            return None
        start = max(start, first["t"])
        window = time.time() - start
        if window <= 0:
            return None
        down = 0.0
        for e in store.q("SELECT ts, end_ts FROM events WHERE kind='outage' AND (end_ts IS NULL OR end_ts > ?)", (start,)):
            down += min(e["end_ts"] or time.time(), time.time()) - max(e["ts"], start)
        return round(max(0.0, 100 * (1 - down / window)), 3)

    @app.get("/api/status")
    def status():
        st = monitor.state
        s = config.load()
        outage = store.one("SELECT ts, detail FROM events WHERE id=?", (st["outage_id"],)) if st["outage_id"] else None
        pc_offline = store.one("SELECT ts, title, detail FROM events WHERE id=?", (st["pc_offline_id"],)) if st["pc_offline_id"] else None
        last_speed = store.one("SELECT * FROM speedtests ORDER BY ts DESC LIMIT 1")
        traffic = store.one("SELECT ts, data FROM traffic ORDER BY ts DESC LIMIT 1")
        from .filtering import PROVIDERS, provider_for
        dns_key = provider_for(st["wan"].get("dns", []) if st["wan"] else [], s)
        counts = {
            "outages_24h": store.one("SELECT COUNT(*) c FROM events WHERE kind='outage' AND ts > ?", (time.time() - 86400,))["c"],
            "outages_7d": store.one("SELECT COUNT(*) c FROM events WHERE kind='outage' AND ts > ?", (time.time() - 7 * 86400,))["c"],
            "devices_online": store.one("SELECT COUNT(*) c FROM devices WHERE online=1")["c"],
            "unseen_alerts": store.one("SELECT COUNT(*) c FROM events WHERE seen=0 AND severity IN ('warn','error')")["c"],
        }
        return {
            "router_configured": bool(s["router_password_enc"]),
            "internet": st["internet"], "router": st["router"], "latency_ms": st["latency_ms"], "last_check": st["last_check"],
            "outage": outage, "pc_offline": pc_offline, "uptime": {"24h": uptime(24), "7d": uptime(24 * 7), "30d": uptime(24 * 30)},
            "info": st["info"], "wan": st["wan"], "system": st["system"], "satellites": st["satellites"], "router_uptime": st.get("router_uptime"),
            "router_devices": st.get("router_devices"), "last_scan": st["last_scan"], "scan_error": st["scan_error"],
            "speedtest": {**st["speedtest"], "last": last_speed}, "traffic": _traffic_json(traffic),
            "access_control": st["access_control"], "enforce_error": st["enforce_error"],
            "dns_filter": PROVIDERS[dns_key]["name"] if dns_key else None, "router_error": monitor.router.last_error if monitor.router else None,
            **counts,
        }

    # ---------- devices ----------
    def ap_names():
        names = {}
        for sat in monitor.state["satellites"]:
            names[sat["mac"]] = sat["name"]
            if sat.get("parent_mac"):
                names.setdefault(sat["parent_mac"], "Router")
        return names

    @app.get("/api/devices")
    def devices():
        import json
        want = monitor.desired()
        applied = {r["mac"] for r in store.q("SELECT mac FROM applied_blocks")}
        profiles = {p["id"]: p for p in store.q("SELECT id, name, emoji FROM profiles")}
        protected = monitor.protected_macs()
        aps = ap_names()
        default = monitor.default_profile_id()
        names = monitor.wifi_names()
        now = datetime.now()
        out = []
        for d in store.q("SELECT * FROM devices ORDER BY online DESC, COALESCE(NULLIF(alias,''), NULLIF(router_name,''), mac) COLLATE NOCASE"):
            snap = json.loads(d["snapshot"] or "{}")
            prof = profiles.get(d["profile_id"])
            inherited = None
            if not prof and default is not None and parental.effective_profile(d, default, now) == default:
                inherited = profiles.get(default)
            out.append({
                "mac": d["mac"], "name": d["alias"] or d["router_name"] or d["model"] or d["mac"], "alias": d["alias"],
                "router_name": d["router_name"], "model": d["model"], "ip": d["last_ip"], "online": bool(d["online"]),
                "connection": snap.get("connection", ""), "signal": snap.get("signal"), "link_rate": snap.get("link_rate"),
                "ap": aps.get(snap.get("ap_mac"), "Router" if snap.get("connection") == "wired" else ""),
                "ssid": snap.get("ssid", ""), "network": monitor_network_of(snap, names), "profile": prof, "default_profile": inherited, "manual_block": bool(d["manual_block"]),
                "held": bool(d["held"]) and bool(d["manual_block"]), "randomized": parental.is_randomized_mac(d["mac"]),
                "blocked": d["mac"] in applied or bool(snap.get("blocked")), "block_reason": want.get(d["mac"]) or
                ("Blocked on the router" if snap.get("blocked") else ""), "protected": d["mac"] in protected,
                "first_seen": d["first_seen"], "last_seen": d["last_seen"],
                "brand": snap.get("brand", ""), "category": snap.get("category", ""), "name_user_set": bool(snap.get("name_user_set")),
            })
        return out

    @app.patch("/api/devices/{mac}")
    def patch_device(mac: str, body: DevicePatch):
        mac = norm_mac(mac)
        dev = store.one("SELECT * FROM devices WHERE mac=?", (mac,))
        if not dev:
            raise HTTPException(404, "Unknown device")
        name = dev["alias"] or dev["router_name"] or mac
        if body.alias is not None:
            store.x("UPDATE devices SET alias=? WHERE mac=?", (body.alias.strip()[:60], mac))
        if body.clear_profile:
            store.x("UPDATE devices SET profile_id=NULL WHERE mac=?", (mac,))
            store.event("parental", f"{name} moved off any profile")
        elif body.profile_id is not None:
            p = store.one("SELECT name FROM profiles WHERE id=?", (body.profile_id,))
            if not p:
                raise HTTPException(404, "Unknown profile")
            store.x("UPDATE devices SET profile_id=? WHERE mac=?", (body.profile_id, mac))
            store.event("parental", f"{name} moved to {p['name']}")
        monitor.enforce()
        return {"ok": True}

    @app.post("/api/devices/{mac}/block")
    def block_device(mac: str, body: BlockBody):
        mac = norm_mac(mac)
        row = store.one("SELECT * FROM devices WHERE mac=?", (mac,))
        if not row:
            raise HTTPException(404, "Unknown device")
        if body.blocked and mac in monitor.protected_macs():
            raise HTTPException(400, "This device runs Orbi Control (or is protected), so it can't be blocked.")
        store.x("UPDATE devices SET manual_block=?, held=CASE WHEN ? THEN held ELSE 0 END WHERE mac=?", (int(body.blocked), int(body.blocked), mac))
        note = ""
        if not body.blocked:
            guard.lift(mac=mac)  # unblocking a device also lets it use the app again
            applied = store.one("SELECT mac FROM applied_blocks WHERE mac=?", (mac,))
            if not applied:  # blocked outside this app (e.g. in the Orbi app): undo it directly
                try:
                    router().set_blocked(mac, False)
                    monitor.mark_blocked(mac, False)
                except RouterError as e:
                    raise HTTPException(502, str(e))
        try:
            monitor.enforce()
        except RouterError as e:
            raise HTTPException(502, str(e))
        reason = monitor.desired().get(mac)
        if not body.blocked and reason:
            note = f"Still blocked by {reason}. Use Family → Extra time to allow it now."
        return {"ok": True, "note": note, "error": monitor.state["enforce_error"]}

    # ---------- family profiles ----------
    def profile_json(p, rules, devs, now):
        st = parental.profile_state(p, rules, now)
        return {**p, "rules": rules, "devices": devs, "state": {**st, "until": iso(st["until"])}, "late_minutes": (p.get("late") or {}).get("minutes"),
                "paused": p["paused_until"] is not None and (p["paused_until"] == parental.FOREVER or p["paused_until"] > time.time())}

    @app.get("/api/profiles")
    def profiles():
        now = datetime.now()
        out = []
        for p in parental.with_late(store.q("SELECT * FROM profiles ORDER BY name COLLATE NOCASE"), store.get("late_bedtime", {}), now):
            rules = store.q("SELECT * FROM rules WHERE profile_id=? ORDER BY start", (p["id"],))
            devs = store.q("SELECT mac, COALESCE(NULLIF(alias,''), NULLIF(router_name,''), mac) AS name, online FROM devices WHERE profile_id=?", (p["id"],))
            out.append(profile_json(p, rules, devs, now))
        return out

    @app.post("/api/profiles")
    def create_profile(body: ProfileBody):
        name = body.name.strip()[:40]
        if not name:
            raise HTTPException(400, "Name required")
        pid = store.x("INSERT INTO profiles(name, emoji, created) VALUES(?,?,?)", (name, body.emoji[:8], time.time()))
        return {"id": pid}

    @app.patch("/api/profiles/{pid}")
    def update_profile(pid: int, body: ProfileBody):
        _profile_or_404(pid)
        store.x("UPDATE profiles SET name=?, emoji=? WHERE id=?", (body.name.strip()[:40], body.emoji[:8], pid))
        return {"ok": True}

    @app.delete("/api/profiles/{pid}")
    def delete_profile(pid: int):
        _profile_or_404(pid)
        store.x("UPDATE devices SET profile_id=NULL WHERE profile_id=?", (pid,))
        store.x("DELETE FROM profiles WHERE id=?", (pid,))
        if config.load().get("default_profile_id") == pid:
            config.save({"default_profile_id": None})
        monitor.enforce()
        return {"ok": True}

    @app.get("/api/family/settings")
    def family_settings():
        s = config.load()
        unassigned = store.one("SELECT COUNT(*) AS c FROM devices WHERE profile_id IS NULL")["c"]
        return {"default_profile_id": monitor.default_profile_id(), "hold_new_devices": bool(s.get("hold_new_devices")),
                "unassigned": unassigned}

    @app.put("/api/family/settings")
    def set_family_settings(body: FamilySettings):
        if body.default_profile_id is not None:
            _profile_or_404(body.default_profile_id)
        config.save({"default_profile_id": body.default_profile_id, "hold_new_devices": body.hold_new_devices})
        name = store.one("SELECT name FROM profiles WHERE id=?", (body.default_profile_id,))["name"] if body.default_profile_id else None
        store.event("parental", "Default profile changed", detail=f"Devices without a profile follow {name}" if name else "Devices without a profile are unrestricted")
        return {**_apply(), **family_settings()}

    @app.post("/api/family/assign-unassigned")
    def assign_unassigned(body: AssignBody):
        p = _profile_or_404(body.profile_id)
        n = store.one("SELECT COUNT(*) AS c FROM devices WHERE profile_id IS NULL")["c"]
        store.x("UPDATE devices SET profile_id=? WHERE profile_id IS NULL", (body.profile_id,))
        store.event("parental", f"Moved {n} devices into {p['name']}")
        return {**_apply(), "moved": n}

    @app.post("/api/profiles/{pid}/pause")
    def pause(pid: int, body: MinutesBody):
        p = _profile_or_404(pid)
        until = parental.FOREVER if body.minutes is None else time.time() + max(1, body.minutes) * 60
        store.x("UPDATE profiles SET paused_until=?, allow_until=NULL WHERE id=?", (until, pid))
        store.event("parental", f"Paused {p['name']}", detail="until resumed" if body.minutes is None else f"for {fmt_duration(body.minutes * 60)}")
        return _apply()

    @app.post("/api/profiles/{pid}/resume")
    def resume(pid: int):
        p = _profile_or_404(pid)
        store.x("UPDATE profiles SET paused_until=NULL WHERE id=?", (pid,))
        store.event("parental", f"Resumed {p['name']}")
        return _apply()

    @app.post("/api/profiles/{pid}/bonus")
    def bonus(pid: int, body: MinutesBody):
        p = _profile_or_404(pid)
        minutes = body.minutes or 30
        store.x("UPDATE profiles SET allow_until=?, paused_until=NULL WHERE id=?", (time.time() + minutes * 60, pid))
        store.event("parental", f"Gave {p['name']} {fmt_duration(minutes * 60)} extra time")
        return _apply()

    @app.post("/api/profiles/{pid}/bonus/cancel")
    def cancel_bonus(pid: int):
        _profile_or_404(pid)
        store.x("UPDATE profiles SET allow_until=NULL WHERE id=?", (pid,))
        return _apply()

    @app.post("/api/profiles/{pid}/rules")
    def add_rule(pid: int, body: RuleBody):
        p = _profile_or_404(pid)
        _validate_rule(body)
        label = body.label.strip()[:30] or "Schedule"
        rid = store.x("INSERT INTO rules(profile_id,label,days,start,end,enabled) VALUES(?,?,?,?,?,?)",
                      (pid, label, body.days, body.start, body.end, int(body.enabled)))
        store.event("parental", f"{p['name']}: {label} schedule added", detail=f"{body.start}–{body.end}")
        _apply()
        return {"id": rid}

    @app.put("/api/rules/{rid}")
    def update_rule(rid: int, body: RuleBody):
        rule = store.one("SELECT * FROM rules WHERE id=?", (rid,))
        if not rule:
            raise HTTPException(404, "Unknown schedule")
        _validate_rule(body)
        store.x("UPDATE rules SET label=?, days=?, start=?, end=?, enabled=? WHERE id=?",
                (body.label.strip()[:30] or "Schedule", body.days, body.start, body.end, int(body.enabled), rid))
        p = store.one("SELECT name FROM profiles WHERE id=?", (rule["profile_id"],))
        who = p["name"] if p else "A profile's"
        if bool(rule["enabled"]) != body.enabled:
            store.event("parental", f"{who}: {rule['label']} schedule turned " + ("on" if body.enabled else "off"))
        else:
            store.event("parental", f"{who}: {rule['label']} schedule changed", detail=f"{body.start}–{body.end}")
        return _apply()

    @app.delete("/api/rules/{rid}")
    def delete_rule(rid: int):
        rule = store.one("SELECT * FROM rules WHERE id=?", (rid,))
        store.x("DELETE FROM rules WHERE id=?", (rid,))
        if rule:
            p = store.one("SELECT name FROM profiles WHERE id=?", (rule["profile_id"],))
            store.event("parental", f"{(p['name'] if p else 'A profile')}: {rule['label']} schedule removed")
        return _apply()

    def _profile_or_404(pid):
        p = store.one("SELECT * FROM profiles WHERE id=?", (pid,))
        if not p:
            raise HTTPException(404, "Unknown profile")
        return p

    def _validate_rule(body: RuleBody):
        if not HHMM.match(body.start) or not HHMM.match(body.end):
            raise HTTPException(400, "Times must be HH:MM")
        if not body.days or any(c not in "0123456" for c in body.days):
            raise HTTPException(400, "Pick at least one day")
        body.days = "".join(sorted(set(body.days)))

    def _apply():
        try:
            monitor.enforce()
        except RouterError as e:
            raise HTTPException(502, f"Saved, but the router didn't respond: {e}")
        return {"ok": True, "error": monitor.state["enforce_error"]}

    # ---------- history ----------
    @app.get("/api/history")
    def history(hours: int = 24):
        hours = max(1, min(hours, 24 * 30))
        bucket = 900 if hours <= 24 else 3600 if hours <= 24 * 7 else 4 * 3600
        start = time.time() - hours * 3600
        rows = store.q("""SELECT CAST(ts / ? AS INTEGER) * ? AS b, AVG(internet) AS up, AVG(latency_ms) AS lat, COUNT(*) AS n
                          FROM checks WHERE ts > ? GROUP BY b ORDER BY b""", (bucket, bucket, start))
        return {"bucket": bucket, "start": start, "points": rows}

    @app.get("/api/events")
    def events(limit: int = 100, kind: str | None = None):
        if kind:
            rows = store.q("SELECT * FROM events WHERE kind=? ORDER BY ts DESC LIMIT ?", (kind, min(limit, 500)))
        else:
            rows = store.q("SELECT * FROM events ORDER BY ts DESC LIMIT ?", (min(limit, 500),))
        return rows

    @app.post("/api/events/seen")
    def events_seen():
        store.x("UPDATE events SET seen=1 WHERE seen=0")
        return {"ok": True}

    @app.get("/api/speedtests")
    def speedtests(days: int = 30):
        return store.q("SELECT * FROM speedtests WHERE ts > ? ORDER BY ts", (time.time() - days * 86400,))

    @app.post("/api/speedtest")
    def run_speedtest():
        router()
        if not monitor.start_speedtest("manual"):
            raise HTTPException(409, "A speed test is already running")
        return {"ok": True}

    @app.get("/api/traffic")
    def traffic(days: int = 30):
        import json
        out = {}
        for r in store.q("SELECT ts, data FROM traffic WHERE ts > ? ORDER BY ts", (time.time() - days * 86400,)):
            day = datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d")
            d = json.loads(r["data"])
            out[day] = {"day": day, "down": d.get("today_down"), "up": d.get("today_up")}  # last sample of the day wins
        return list(out.values())

    # ---------- router controls ----------
    @app.get("/api/guest")
    def guest():
        try:
            monitor.state["guest"] = {**router().guest_wifi(), "_ts": time.time()}
            return {k: v for k, v in monitor.state["guest"].items() if k != "_ts"}
        except RouterError as e:
            raise HTTPException(502, str(e))

    @app.post("/api/guest")
    def set_guest(body: EnabledBody):
        try:
            before = None if body.enabled else monitor.wifi_snapshot("guest")
            router().set_guest_wifi(body.enabled)
            monitor.state.pop("guest", None)  # re-read below with the new state
            store.event("action", f"Guest Wi-Fi turned {'on' if body.enabled else 'off'}")
            g = router().guest_wifi()
        except RouterError as e:
            raise HTTPException(502, str(e))
        # Guests may stay connected after it's turned off; look again in a couple of minutes.
        checking = bool(before) and monitor.run_job("wifi_check", lambda: monitor.check_wifi_change(before, "off"))
        return g | {"checking": checking}

    @app.get("/api/router/reboot")
    def reboot_info():
        return {"scheduled_at": store.get("restart_at"), "satellites_offline": monitor.offline_satellites(),
                "wifi_check": monitor.state.get("wifi_check")}

    @app.post("/api/router/reboot")
    def reboot(body: RebootBody):
        if not body.confirm:
            raise HTTPException(400, "Confirmation required")
        if body.when not in ("now", "tonight"):
            raise HTTPException(400, "Restart now or tonight")
        router()
        if body.when == "tonight":
            at = monitor.next_restart_time()
            store.put("restart_at", at)
            when = time.strftime("%I:%M %p", time.localtime(at)).lstrip("0")
            store.event("action", f"Router restart scheduled for {when}", detail="Internet will be down for a few minutes then.")
            return {"ok": True, "at": at, "note": f"The router will restart at {when}"}
        try:
            monitor.reboot_router()
        except RouterError as e:
            raise HTTPException(502, str(e))
        store.put("restart_at", None)  # done now instead
        store.event("action", "Router reboot requested", detail="Internet will be down for a few minutes.", severity="warn")
        return {"ok": True, "note": "Rebooting — back in a few minutes"}

    @app.delete("/api/router/reboot")
    def cancel_reboot():
        if store.get("restart_at"):
            store.put("restart_at", None)
            store.event("action", "Scheduled router restart cancelled")
        return {"ok": True}

    @app.get("/api/firmware")
    def firmware():
        router()
        try:
            return monitor.check_firmware()  # recorded as a check, and alerts like the twice-daily one
        except RouterError as e:
            raise HTTPException(502, str(e))

    # ---------- settings ----------
    @app.get("/api/settings")
    def get_settings():
        s = config.load()
        return {k: s[k] for k in ("router_host", "health_interval", "scan_interval", "speedtest_daily_at", "alert_new_devices",
                                   "alert_admin_login_failures", "block_pin_attackers", "mute_new_device_macs", "port", "check_updates",
                                   "phone_https", "allowed_login_ips", "forget_stale_devices_days")} | {
            "router_configured": bool(s["router_password_enc"])}

    @app.patch("/api/settings")
    def patch_settings(body: SettingsPatch, request: Request):
        patch = {k: v for k, v in body.model_dump().items() if v is not None}
        if "forget_stale_devices_days" in patch and not 0 <= patch["forget_stale_devices_days"] <= 3650:
            raise HTTPException(400, "Remove-after days must be 0 (off) to 3650")
        if "allowed_login_ips" in patch:
            nets = []
            for raw in patch["allowed_login_ips"]:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    if "-" in raw:  # a start-end range, stored as the CIDR blocks that cover exactly that span
                        first, last = (ipaddress.ip_address(x.strip()) for x in raw.split("-", 1))
                        if last < first:
                            raise ValueError
                        nets += [str(n) for n in ipaddress.summarize_address_range(first, last)]
                    else:
                        nets.append(str(ipaddress.ip_network(raw, strict=False)))
                except ValueError:
                    raise HTTPException(400, f"{raw} isn't an address or range "
                                             "(like 192.168.1.32, 192.168.1.0/24 or 192.168.1.100-192.168.1.150)")
            if nets and not address_allowed(client_ip(request), nets):
                raise HTTPException(400, "Include this device's own address in the list, or you would lock yourself out")
            patch["allowed_login_ips"] = nets
        if "health_interval" in patch:
            patch["health_interval"] = max(10, min(patch["health_interval"], 600))
        if "scan_interval" in patch:
            patch["scan_interval"] = max(60, min(patch["scan_interval"], 3600))
        if patch.get("speedtest_daily_at") and not HHMM.match(patch["speedtest_daily_at"]):
            raise HTTPException(400, "Speed test time must be HH:MM (or empty to turn it off)")
        if "router_host" in patch:
            # The router admin password is sent to this address, so only accept a private LAN IP.
            try:
                host = ipaddress.ip_address(patch["router_host"].strip())
            except ValueError:
                raise HTTPException(400, "Router address must be an IP address like 192.168.1.1")
            if not host.is_private or host.is_loopback or host.is_link_local or host.is_unspecified:
                raise HTTPException(400, "Router address must be a private address on your home network")
            patch["router_host"] = str(host)
        if patch.get("router_host") and patch["router_host"] != config.load()["router_host"]:
            # Never send the saved password to a new address: it has to be typed in again for that router.
            patch["router_password_enc"] = ""
            store.event("action", "Router address changed", detail=f"to {patch['router_host']}; router password cleared", severity="warn")
        if "phone_https" in patch and bool(patch["phone_https"]) != bool(config.load().get("phone_https", False)):
            store.event("action", "Phone connection " + ("set to HTTPS" if patch["phone_https"] else "set to plain HTTP"),
                        detail="Takes effect when Orbi Control restarts. Each phone has to be set up again.",
                        severity="warn" if not patch["phone_https"] else "info")
        if "mute_new_device_macs" in patch:
            patch["mute_new_device_macs"] = sorted({norm_mac(m) for m in patch["mute_new_device_macs"] if m.strip()})
        config.save(patch)
        if "router_host" in patch:
            monitor.reload_router()
        return get_settings()

    @app.get("/api/settings/router-cert")
    def router_cert():
        from . import routercert
        host = config.load()["router_host"]
        pin = (config.load().get("router_cert_pins") or {}).get(host)
        try:
            now = routercert.presented(host, timeout=4)
        except OSError:
            now = None
        fmt = lambda fp: ":".join(fp[i:i + 2] for i in range(0, 16, 2)).upper() + "…" if fp else None
        return {"pinned": fmt(pin), "presented": fmt(now), "changed": bool(pin and now and pin != now)}

    @app.post("/api/settings/router-cert/trust")
    def trust_router_cert():
        from . import routercert
        host = config.load()["router_host"]
        try:
            fp = routercert.trust_current(host)
        except OSError as e:
            raise HTTPException(502, f"Couldn't reach the router: {e}")
        store.event("action", "Trusted the router's new security certificate", detail=f"{fp[:16]}…", severity="warn")
        monitor.reload_router()
        return {"ok": True}

    @app.post("/api/settings/router-password")
    def router_password(body: PasswordBody):
        _save_router_password(body.password)
        return {"ok": True}

    def _save_router_password(password: str):
        s = config.load()
        try:
            RouterClient(s["router_host"], password, s["router_user"]).info()
        except RouterError:
            raise HTTPException(400, "The router rejected that password")
        config.set_router_password(password)
        monitor.reload_router()

    @app.post("/api/settings/pin")
    def change_pin(body: PinChange, request: Request, response: Response):
        require_pin(body.current, request, config.load(), "Current PIN is wrong")
        if len(body.new) < auth.MIN_PIN:
            raise HTTPException(400, f"Use at least {auth.MIN_PIN} digits or characters")
        removed = len(config.load().get("extra_pins", []))
        config.save({"pin_hash": auth.hash_pin(body.new), "extra_pins": []})  # a new PIN replaces every old one
        auth.rotate_secret()  # sign out every other device
        store.event("action", "App PIN changed", detail=f"{removed} extra PIN(s) removed" if removed else "")
        set_cookie(response, request)
        return {"ok": True}

    @app.get("/api/settings/pins")
    def list_pins():
        return {"extra": [{"label": e.get("label", "")} for e in config.load().get("extra_pins", [])]}

    @app.post("/api/settings/pins")
    def add_pin(body: ExtraPinBody, request: Request):
        s = config.load()
        require_pin(body.current, request, s, "Current PIN is wrong")
        if len(body.new) < auth.MIN_PIN:
            raise HTTPException(400, f"Use at least {auth.MIN_PIN} digits or characters")
        extra = list(s.get("extra_pins", []))
        if any(auth.check_pin(body.new, e["hash"]) for e in extra) or auth.check_pin(body.new, s["pin_hash"] or ""):
            raise HTTPException(409, "That PIN is already accepted")
        extra.append({"label": body.label.strip()[:40] or f"PIN {len(extra) + 2}", "hash": auth.hash_pin(body.new)})
        config.save({"extra_pins": extra})
        store.event("action", "Extra app PIN added", detail=extra[-1]["label"], severity="warn")
        return {"ok": True, "extra": [{"label": e["label"]} for e in extra]}

    @app.delete("/api/settings/pins/{label}")
    def remove_pin(label: str, request: Request):
        s = config.load()
        extra = [e for e in s.get("extra_pins", []) if e.get("label") != label]
        if len(extra) == len(s.get("extra_pins", [])):
            raise HTTPException(404, "No such PIN")
        config.save({"extra_pins": extra})
        auth.revoke_pin_sessions(label)  # devices that signed in with it are signed out too
        store.event("action", f"Extra app PIN removed ({label})")
        return {"ok": True}

    @app.get("/api/access")
    def access():
        s = config.load()
        port = s["port"]
        https = bool(s.get("phone_https", False))
        urls = [f"{'https' if https else 'http'}://{ip}:{port}" for ip in _lan_ips()]
        cert, _ = tls.paths()
        certificate = ({"fingerprint": tls.fingerprint(cert) if cert.exists() else "", "download": "/api/tls/cert"}
                       if https else None)
        return {"https": https, "urls": urls, "qr_svg": _qr_svg(urls[0]) if urls else "", "certificate": certificate}

    @app.get("/api/tls/cert")
    def tls_cert(request: Request):
        """The certificate file a phone needs once. Only this PC can download it (the loopback port), so the trust
        decision starts from the PC rather than from anything on the network."""
        if client_ip(request) not in auth.LOCAL_IPS:
            raise HTTPException(403, "The certificate is only downloaded from this PC")
        cert, _ = tls.paths()
        if not cert.exists():
            raise HTTPException(404, "No certificate yet")
        return FileResponse(cert, media_type="application/x-pem-file", filename="Orbi Control.pem")

    # ---------- advanced ----------
    @app.get("/api/advanced")
    def advanced():
        adv = monitor.advanced
        if adv["data"] is None and not monitor.jobs.get("advanced", {}).get("running"):
            monitor.run_job("advanced", monitor.refresh_advanced)
        st = monitor.state
        return {"data": adv["data"], "ts": adv["ts"], "job": monitor.jobs.get("advanced"), "hold_new_devices": bool(config.load().get("hold_new_devices")),
                "info": st["info"], "system": st["system"], "satellites": st["satellites"], "access_control": st["access_control"]}

    @app.post("/api/advanced/refresh")
    def advanced_refresh():
        router()
        monitor.run_job("advanced", monitor.refresh_advanced)
        return {"ok": True}

    @app.get("/api/routerlog")
    def routerlog(kind: str = "all", q: str = "", limit: int = 300):
        where, args = [], []
        groups = {"dhcp": "kind LIKE 'DHCP IP%'", "blocked": "(kind LIKE 'service blocked%' OR kind LIKE 'site blocked%')",
                  "logins": "kind LIKE 'Admin login%'", "upnp": "kind LIKE 'UPnP%'"}
        if kind in groups:
            where.append(groups[kind])
        if q:
            where.append("text LIKE ?")
            args.append(f"%{q}%")
        sql = "SELECT * FROM router_log" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY ts DESC LIMIT ?"
        rows = store.q(sql, (*args, min(limit, 1000)))
        names = {}
        for r in rows:
            ip = r["source"] or (re.search(r"\(([\d.]+)\)", r["kind"]) or [None, ""])[1]
            mac = (re.search(r"MAC address ([0-9A-Fa-f:]{17})", r["text"]) or [None, ""])[1].upper()
            if mac:
                d = store.one("SELECT COALESCE(NULLIF(alias,''), NULLIF(router_name,''), model) AS n FROM devices WHERE mac=?", (mac,))
                r["device"] = d["n"] if d else ""
            elif ip:
                r["device"] = names.setdefault(ip, monitor.device_by_ip(ip))
        return {"rows": rows, "total": store.one("SELECT COUNT(*) AS c FROM router_log")["c"]}

    @app.get("/api/jobs/{name}")
    def job(name: str):
        return monitor.jobs.get(name) or {"running": False}

    # ---------- content filtering (router DNS) ----------
    @app.get("/api/filtering")
    def filtering_status(check: bool = False):
        from . import filtering
        s = config.load()
        dns = (monitor.state["wan"] or {}).get("dns", [])
        accounts = {  # never the passwords or the NextDNS link: those stay encrypted in settings
            "nextdns": {"connected": bool(s.get("nextdns_link_enc")), "dns": s.get("nextdns_dns") or []},
            "opendns_home": {"connected": bool(s.get("opendns_password_enc")), "user": s.get("opendns_user", ""),
                             "network": s.get("opendns_network", "")},
        }
        for key, last in (store.get("dns_account_last") or {}).items():
            if key in accounts:
                accounts[key]["last"] = last
        out = {"providers": filtering.providers(s), "current": filtering.provider_for(dns, s), "dns": dns, "accounts": accounts,
               "job": monitor.jobs.get("filtering")}
        if check:
            out["check"] = filtering.check(s["router_host"])
        return out

    @app.put("/api/filtering/account/{key}")
    def set_dns_account(key: str, body: DnsAccountBody):
        """Save a NextDNS / OpenDNS Home connection and try it straight away, so a typo shows up here, not later."""
        from . import filtering
        try:
            if key == "nextdns":
                filtering.save_nextdns(body.dns, body.link)
            elif key == "opendns_home":
                filtering.save_opendns(body.user, body.password, body.network)
            else:
                raise HTTPException(404, "Only NextDNS and OpenDNS Home use an account")
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
        res = monitor.refresh_dns_account(key, quiet=True)
        store.event("action", f"{filtering.PROVIDERS[key]['name']} connection saved",
                    detail=res["detail"], severity="info" if res["ok"] else "warn")
        return res

    @app.post("/api/filtering")
    def set_filtering(body: ProviderBody):
        from . import filtering
        if body.provider not in filtering.PROVIDERS:
            raise HTTPException(400, "Unknown provider")
        is_account = filtering.PROVIDERS[body.provider]["kind"] == "account"
        if is_account:
            if not filtering.providers()[body.provider]["dns"]:
                raise HTTPException(400, f"Connect your {filtering.PROVIDERS[body.provider]['name']} first")
            if not body.account_ready:
                raise HTTPException(400, "Confirm your account is set up and you've chosen what it blocks; "
                                         "until then it filters nothing")
        router()
        s = config.load()

        def apply():
            from . import routercert
            if is_account:  # link this home's address first: switching to an account service it doesn't know filters nothing
                linked = monitor.refresh_dns_account(body.provider, quiet=True)
                if not linked["ok"]:
                    raise RuntimeError(f"Router not changed: {linked['detail']}")
            # Saving the router's Internet settings makes it create a new certificate: expect it, so the monitor
            # doesn't raise the alarm while this is under way (and trusts it, if the save here didn't).
            before = (config.load().get("router_cert_pins") or {}).get(s["router_host"])
            monitor.expect_new_cert(routercert.gateway_mac(s["router_host"]), "when Orbi Control changed the content filter")
            try:
                res = filtering.apply_provider(s["router_host"], config.router_password(s), body.provider)
            finally:
                monitor.cert_renewed(before)
            monitor.state["wan"] = monitor.router.wan()
            store.event("action", f"Content filter changed to {filtering.PROVIDERS[body.provider]['name']}",
                        detail="verified" if res.get("confirmed") else "applied; waiting for devices' DNS caches")
            return res
        if not monitor.run_job("filtering", apply):
            raise HTTPException(409, "A filter change is already running")
        return {"ok": True}

    # ---------- phone alerts (ntfy) ----------
    def _push_status():
        from . import push
        s = config.load()
        return {"configured": bool(s.get("push_topic_enc")), "enabled": push.enabled(s), "server": s.get("push_server") or push.DEFAULT_SERVER,
                "last": s.get("push_last")}

    def _push_code():
        from . import push
        url = push.subscribe_url()
        return {"url": url, "topic": push.topic(), "qr_svg": _qr_svg(url)}

    @app.get("/api/push")
    def push_status():
        return _push_status()

    @app.post("/api/push/setup")
    def push_setup(body: PushSetupBody):
        """A new random code. A phone still on the old code is told, so this can't quietly cut a parent off."""
        from . import push
        old = config.load()
        if old.get("push_topic_enc"):
            push.send_now("Phone alerts moved to a new code", f"Set up again on {ACTOR.get() or 'Orbi Control'}. This phone "
                          "won't get alerts any more. If that wasn't you, sign in to Orbi Control and check History.", settings=old)
        try:
            push.new_topic(body.server)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
        test = push.send_now("Orbi Control alerts are on", "Alerts from your home network will show up here.", priority=3)
        store.event("action", "Phone alerts set up", detail=_push_status()["server"])
        return {**_push_status(), **_push_code(), "test": test}

    @app.post("/api/push/show")
    def push_show():
        """The code a phone subscribes with. Whoever has it can read every alert, so each showing is recorded."""
        from . import push
        if not config.load().get("push_topic_enc"):
            raise HTTPException(404, "Phone alerts aren't set up")
        store.event("action", "Phone-alert code shown", severity="warn")
        push.send("Phone-alert code was shown", f"On {ACTOR.get() or 'Orbi Control'}. If that wasn't you, choose New code in "
                  "More → Alerts → Phone alerts and subscribe again.")
        return _push_code()

    @app.post("/api/push/test")
    def push_test():
        from . import push
        return push.send_now("Test from Orbi Control", "If you can read this, phone alerts work.", priority=3)

    # ---------- outside check-in (healthchecks.io) ----------
    def _heartbeat_status():
        from . import heartbeat
        s = config.load()
        return {"configured": heartbeat.configured(s), "last": s.get("heartbeat_last"), "every": heartbeat.EVERY}

    @app.get("/api/heartbeat")
    def heartbeat_status():
        return _heartbeat_status()

    @app.put("/api/heartbeat")
    def heartbeat_set(body: HeartbeatBody):
        """Saved only once a check-in to it works, so a typo can't leave the PC unwatched."""
        from . import dpapi, heartbeat, push
        try:
            url = heartbeat.check_url(body.url)
        except ValueError as e:
            raise HTTPException(400, str(e)) from None
        res = heartbeat.ping(url)
        if not res["ok"]:
            raise HTTPException(400, f"That address didn't work: {res['detail']}")
        replaced = heartbeat.configured()
        config.save({"heartbeat_url_enc": dpapi.protect(url), "heartbeat_last": {**res, "ts": time.time()}})
        store.event("action", "Outside check-in " + ("address changed" if replaced else "set up"), severity="warn" if replaced else "info")
        if replaced:
            push.send("Outside check-in address changed", f"By {ACTOR.get() or 'Orbi Control'}. If that wasn't you, someone may be "
                      "trying to hide this PC going offline: check History.")
        return _heartbeat_status()

    @app.delete("/api/heartbeat")
    def heartbeat_remove():
        from . import heartbeat, push
        if not heartbeat.configured():
            return _heartbeat_status()
        heartbeat.ping(suffix="/fail")  # the service alerts now, rather than after the grace time
        push.send_now("Outside check-in turned off", f"By {ACTOR.get() or 'Orbi Control'}. If the PC goes offline now, nothing "
                      "outside the house will notice.")
        config.save({"heartbeat_url_enc": None, "heartbeat_last": None})
        store.event("action", "Outside check-in turned off", severity="warn")
        return _heartbeat_status()

    @app.put("/api/push")
    def push_enable(body: EnabledBody):
        from . import push
        s = config.load()
        if body.enabled and not s.get("push_topic_enc"):
            raise HTTPException(400, "Set up phone alerts first")
        if not body.enabled and push.enabled(s):  # the phone hears about it before it goes quiet
            push.send_now("Phone alerts turned off", f"By {ACTOR.get() or 'Orbi Control'}. This is the last alert you'll get here "
                          "until they're turned back on.", settings=s)
        config.save({"push_enabled": body.enabled})
        store.event("action", "Phone alerts turned " + ("on" if body.enabled else "off"), severity="info" if body.enabled else "warn")
        return _push_status()

    # ---------- remote-access watch ----------
    @app.get("/api/exposure")
    def exposure_status():
        from . import exposure
        found = store.get("exposure") or {}
        devices = sorted(({**e, "services": [{"port": p, "name": exposure.PORTS.get(p, "port")} for p in e["ports"]]}
                          for e in found.values()), key=lambda e: (not e["ports"], e["name"].lower()))
        return {"enabled": bool(config.load().get("exposure_watch")), "ts": store.get("exposure_ts"), "devices": devices,
                "ports": exposure.PORTS, "job": monitor.jobs.get("exposure")}

    @app.put("/api/exposure")
    def exposure_enable(body: EnabledBody):
        config.save({"exposure_watch": body.enabled})
        store.event("action", "Remote-access check turned " + ("on" if body.enabled else "off"), severity="info" if body.enabled else "warn")
        if body.enabled:
            monitor.run_job("exposure", lambda: len(monitor.check_exposure()))
        return exposure_status()

    @app.post("/api/exposure/scan")
    def exposure_scan():
        if not config.load().get("exposure_watch"):
            raise HTTPException(400, "Turn on the remote-access check first")
        if not monitor.run_job("exposure", lambda: len(monitor.check_exposure())):
            raise HTTPException(409, "A check is already running")
        return {"ok": True}

    # ---------- device check (vulnscan) ----------
    @app.get("/api/vulnscan")
    def vulnscan_status():
        found = store.get("vulnscan") or {}
        order = {"bad": 0, "warn": 1, "info": 2}
        devices = sorted(({"key": k, **v} for k, v in found.items()),
                         key=lambda d: (min((order[f["severity"]] for f in d["findings"]), default=3), d["name"].lower()))
        return {"enabled": bool(config.load().get("vulnscan_watch")), "ts": store.get("vulnscan_ts"), "devices": devices,
                "job": monitor.jobs.get("vulnscan")}

    @app.put("/api/vulnscan")
    def vulnscan_enable(body: EnabledBody):
        config.save({"vulnscan_watch": body.enabled})
        store.event("action", "Device check turned " + ("on" if body.enabled else "off"), severity="info" if body.enabled else "warn")
        if body.enabled:
            monitor.run_job("vulnscan", lambda: len(monitor.check_devices()))
        return vulnscan_status()

    @app.post("/api/vulnscan/scan")
    def vulnscan_scan():
        if not config.load().get("vulnscan_watch"):
            raise HTTPException(400, "Turn on the device check first")
        if not monitor.run_job("vulnscan", lambda: len(monitor.check_devices())):
            raise HTTPException(409, "A check is already running")
        return {"ok": True}

    # ---------- fake router and unusual upload (lanwatch) ----------
    @app.get("/api/lanwatch")
    def lanwatch_status():
        from . import lanwatch
        alert_id = store.get("gateway_alert_id")
        first = store.one("SELECT MIN(ts) AS t FROM traffic")["t"]
        up = monitor.state.get("upload_watch") or {}
        return {
            "gateway": {"expected": store.get("gateway_mac"),
                        "alert": store.one("SELECT title, detail, ts FROM events WHERE id=?", (alert_id,)) if alert_id else None},
            "dhcp": store.get("dhcp_watch"), "dhcp_job": monitor.jobs.get("dhcpwatch"),
            "upload": {"history_days": round((time.time() - first) / 86400, 1) if first else 0, "learning_days": lanwatch.MIN_HISTORY_DAYS,
                       "line": up.get("line"), "rate": up.get("rate"), "ts": up.get("ts"),
                       "open": store.one("SELECT title, ts FROM events WHERE kind='upload_spike' AND end_ts IS NULL ORDER BY ts DESC LIMIT 1")},
            "router_host": config.load()["router_host"],
        }

    @app.post("/api/lanwatch/trust-router")
    def lanwatch_trust_router():
        if not monitor.trust_gateway():
            raise HTTPException(409, "Couldn't read the router's hardware address from this PC")
        return lanwatch_status()

    @app.post("/api/lanwatch/dhcp-check")
    def lanwatch_dhcp_check():
        if not monitor.run_job("dhcpwatch", lambda: len(monitor.check_dhcp()["servers"])):
            raise HTTPException(409, "A check is already running")
        return {"ok": True}

    @app.post("/api/filtering/protect")
    def add_protection_rules():
        """Router rules that stop devices from getting around the filter (their own DNS, DNS-over-TLS, VPNs)."""
        router()
        s = config.load()

        def apply():
            from .routerui import RouterUI
            with RouterUI(s["router_host"], config.router_password(s), s["router_user"]) as ui:
                added = ui.ensure_protection_rules()
                kw_added = ui.ensure_protection_keywords()
            fixed = (["rules: " + ", ".join(added)] if added else []) + (["keywords: " + ", ".join(kw_added)] if kw_added else [])
            store.event("action", "Router protection rules checked", detail="fixed " + "; ".join(fixed) if fixed else "all already in place")
            return {"added": added, "keywords_added": kw_added}
        if not monitor.run_job("protect", apply):
            raise HTTPException(409, "Already running")
        return {"ok": True}

    # ---------- whole-house app & site blocking (router Block Sites) ----------
    @app.get("/api/siteblock")
    def siteblock():
        data = monitor.advanced["data"] or {}
        return {"block_sites": data.get("block_sites"), "schedule": data.get("schedule"), "ts": monitor.advanced["ts"],
                "job": monitor.jobs.get("siteblock")}

    @app.put("/api/siteblock")
    def set_siteblock(body: SiteBlockBody):
        if body.mode not in ("never", "always", "perschedule"):
            raise HTTPException(400, "Mode must be never, always or perschedule")
        keywords = sorted({k.strip().lower() for k in body.keywords if k.strip()})
        bad = [k for k in keywords if not re.fullmatch(r"[a-z0-9.\-]{3,60}", k)]
        if bad:
            raise HTTPException(400, f"Use letters, numbers, dots or dashes (3+ characters): {', '.join(bad)}")
        # The Orbi keeps only a keyword's main name (api.x.ai -> "x") and blocks every address containing it.
        short = [k for k in keywords if len(k.split(".")[-2] if "." in k else k) < 4]
        if short:
            raise HTTPException(400, "The router would block every address containing " + ", ".join(
                f"\"{k.split('.')[-2] if '.' in k else k}\" ({k})" for k in short) + ". Use a longer, more distinctive name")
        if len(keywords) > 255:
            raise HTTPException(400, f"The Orbi holds at most 255 keywords ({len(keywords)} chosen)")
        if body.mode != "never" and not keywords:
            raise HTTPException(400, "Add at least one app or keyword to block")
        if body.mode == "perschedule":
            if not HHMM.match(body.start) or not HHMM.match(body.end) or not body.days or any(c not in "0123456" for c in body.days):
                raise HTTPException(400, "Pick days and HH:MM times for the schedule")
        router()

        def apply():
            with monitor.ui_factory() as ui:
                if body.mode == "perschedule":
                    ui.set_schedule("".join(sorted(set(body.days))), body.start, body.end)
                ui.set_block_sites(body.mode, keywords)
            store.event("action", "Whole-house blocking updated",
                        detail={"never": "off", "always": "always on", "perschedule": "on a schedule"}[body.mode] + (f": {', '.join(keywords)}" if keywords else ""))
            monitor.refresh_advanced()
            return {"ok": True}
        if not monitor.run_job("siteblock", apply):
            raise HTTPException(409, "A blocking change is already running")
        return {"ok": True}

    # ---------- firewall rules (router Block Services) ----------
    def _rule_args(body: FirewallRuleBody) -> tuple:
        name = body.name.strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.\-]{0,29}", name):
            raise HTTPException(400, "Name the rule with letters, numbers, spaces, dots, dashes or underscores (up to 30)")
        if body.protocol not in ("TCP", "UDP", "TCP/UDP"):
            raise HTTPException(400, "Protocol must be TCP, UDP or TCP/UDP")
        end = body.port_end or body.port_start
        if not 1 <= body.port_start <= end <= 65535:
            raise HTTPException(400, "Ports must be 1–65535, with the start no higher than the end")
        lan = ipaddress.ip_network(f"{config.load()['router_host']}/24", strict=False)

        def lan_ip(text):
            try:
                ip = ipaddress.ip_address(text.strip())
            except ValueError:
                raise HTTPException(400, f"{text or 'That'} isn't an IP address")
            if ip not in lan or ip in (lan.network_address, lan.broadcast_address):
                raise HTTPException(400, f"{ip} isn't on your home network ({lan})")
            return ip
        if body.applies == "all":
            applies = {"type": "all"}
        elif body.applies == "single":
            applies = {"type": "single", "ip": str(lan_ip(body.ip))}
        elif body.applies == "range":
            a, b = lan_ip(body.ip), lan_ip(body.ip_end)
            if a > b:
                raise HTTPException(400, "The range must start at the lower address")
            applies = {"type": "range", "start": str(a), "end": str(b)}
        else:
            raise HTTPException(400, "Choose all devices, one address, or a range")
        return name, body.protocol, body.port_start, end, applies

    def _who_text(applies: dict) -> str:
        return {"all": "every device", "single": applies.get("ip"), "range": f"{applies.get('start')} – {applies.get('end')}"}[applies["type"]]

    def _firewall_job(fn, title: str, detail: str, severity: str = "info"):
        router()

        def work():
            with monitor.ui_factory() as ui:
                res = fn(ui)
            store.event("action", title, detail=detail, severity=severity)
            monitor.refresh_advanced()
            return res
        if not monitor.run_job("firewall", work):
            raise HTTPException(409, "A firewall change is already running")
        return {"ok": True}

    @app.post("/api/firewall/rules")
    def fw_add_rule(body: FirewallRuleBody):
        name, proto, start, end, applies = _rule_args(body)
        ports = f"{start}" if start == end else f"{start}–{end}"
        return _firewall_job(lambda ui: ui.add_rule(name, proto, start, end, applies),
                             f"Firewall rule added: {name}", f"{proto} {ports}, blocked for {_who_text(applies)}")

    @app.put("/api/firewall/rules/{index}")
    def fw_edit_rule(index: int, body: FirewallRuleEdit):
        name, proto, start, end, applies = _rule_args(body)
        ports = f"{start}" if start == end else f"{start}–{end}"
        return _firewall_job(lambda ui: ui.edit_rule(index, body.expected_name, name, proto, start, end, applies),
                             f"Firewall rule changed: {body.expected_name}",
                             (f"renamed {name}; " if name != body.expected_name else "") + f"{proto} {ports}, blocked for {_who_text(applies)}")

    @app.delete("/api/firewall/rules/{index}")
    def fw_delete_rule(index: int, name: str):
        return _firewall_job(lambda ui: ui.delete_rule(index, name), f"Firewall rule deleted: {name}", "", "warn")

    @app.put("/api/firewall/mode")
    def fw_rules_mode(body: ModeBody):
        if body.mode not in ("never", "perschedule", "always"):
            raise HTTPException(400, "Mode must be never, perschedule or always")
        label = {"never": "off", "perschedule": "on the blocking schedule", "always": "always on"}[body.mode]
        return _firewall_job(lambda ui: ui.set_rules_mode(body.mode), "Firewall rules turned " + label, "",
                             "warn" if body.mode == "never" else "info")

    # ---------- later bedtime tonight ----------
    @app.get("/api/family/late-bedtime")
    def late_bedtime():
        tonight = parental.late_night_date(datetime.now())
        return {k: v for k, v in (store.get("late_bedtime") or {}).items() if v.get("date") == tonight}

    @app.post("/api/family/late-bedtime")
    def set_late_bedtime(body: LateBody):
        if not 15 <= body.minutes <= 240:
            raise HTTPException(400, "Choose between 15 minutes and 4 hours")
        now = datetime.now()
        rules = store.q("SELECT * FROM rules WHERE enabled=1")
        with_rules = {r["profile_id"] for r in rules}
        ids = [i for i in (body.profile_ids if body.profile_ids is not None else with_rules) if i in with_rules]
        if not ids:
            raise HTTPException(400, "None of those profiles has a schedule")
        tonight = parental.late_night_date(now)
        late = {k: v for k, v in (store.get("late_bedtime") or {}).items() if v.get("date") == tonight}
        late.update({str(i): {"date": tonight, "minutes": body.minutes} for i in ids})
        store.put("late_bedtime", late)
        names = ", ".join(p["name"] for p in store.q("SELECT name FROM profiles WHERE id IN (%s)" % ",".join("?" * len(ids)), tuple(ids)))
        store.event("parental", f"Schedules start {fmt_duration(body.minutes * 60)} later tonight", detail=names, severity="warn")
        monitor.notify("Later bedtime tonight", f"{names}: schedules start {fmt_duration(body.minutes * 60)} later tonight")  # a loosening
        return _apply()

    @app.delete("/api/family/late-bedtime")
    def cancel_late_bedtime():
        store.put("late_bedtime", {})
        store.event("parental", "Later bedtime cancelled", detail="Tonight's schedules are back to normal")
        return _apply()

    # ---------- per-profile report ----------
    @app.get("/api/profiles/{pid}/report")
    def profile_report(pid: int, days: int = 7):
        from . import report
        p = _profile_or_404(pid)
        now = datetime.now()
        default = monitor.default_profile_id()
        devs = store.q("SELECT mac, alias, router_name, model, profile_id, online, last_seen FROM devices")
        mine = {d["mac"]: d for d in devs if parental.effective_profile(d, default, now) == pid}
        rep = report.build(store, set(mine), now.timestamp() - min(max(days, 1), 90) * 86400)
        name = lambda d: d["alias"] or d["router_name"] or d["model"] or d["mac"]
        return {"profile": p["name"], "days": days, "totals": rep["totals"], "summary": report.summary(rep),
                "devices": [{"mac": mac, "name": name(mine[mac]), **data} for mac, data in rep["devices"].items()]}

    # ---------- DHCP address reservations ----------
    def _reservation_args(body: ReservationBody) -> tuple:
        lan = ipaddress.ip_network(f"{config.load()['router_host']}/24", strict=False)
        try:
            ip = ipaddress.ip_address(body.ip.strip())
        except ValueError:
            raise HTTPException(400, f"{body.ip} isn't an IP address")
        if ip not in lan or ip in (lan.network_address, lan.broadcast_address, ipaddress.ip_address(config.load()["router_host"])):
            raise HTTPException(400, f"Choose an address on your home network ({lan}), not the router's")
        mac = norm_mac(body.mac)
        if not re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", mac):
            raise HTTPException(400, "That isn't a MAC address (like AA:BB:CC:11:22:33)")
        name = body.name.strip()[:32]
        if not re.fullmatch(r"[A-Za-z0-9 _.\-']*", name):
            raise HTTPException(400, "Use letters, numbers, spaces, dots or dashes in the name")
        return str(ip), mac, name or mac.replace(":", "")[-6:]

    def _reservation_job(fn, title, detail, severity="info"):
        router()

        def work():
            with monitor.ui_factory() as ui:
                res = fn(ui)
            store.event("action", title, detail=detail, severity=severity)
            monitor.refresh_advanced()
            return res
        if not monitor.run_job("reservation", work):
            raise HTTPException(409, "A reservation change is already running")
        return {"ok": True}

    @app.post("/api/reservations")
    def add_reservation(body: ReservationBody):
        ip, mac, name = _reservation_args(body)
        return _reservation_job(lambda ui: ui.add_reservation(ip, mac, name), f"Address reserved: {name}", f"{ip} for {mac}")

    @app.put("/api/reservations/{index}")
    def edit_reservation(index: int, body: ReservationEdit):
        ip, mac, name = _reservation_args(body)
        return _reservation_job(lambda ui: ui.edit_reservation(index, norm_mac(body.expected_mac), ip, mac, name),
                                f"Address reservation changed: {name}", f"{ip} for {mac}")

    @app.delete("/api/reservations/{index}")
    def delete_reservation(index: int, mac: str):
        m = norm_mac(mac)
        return _reservation_job(lambda ui: ui.delete_reservation(index, m), "Address reservation removed", m, "warn")

    # ---------- UPnP ----------
    @app.put("/api/upnp")
    def set_upnp(body: EnabledBody):
        router()

        def work():
            with monitor.ui_factory() as ui:
                ui.set_upnp(body.enabled)
            if body.enabled:
                monitor.notify("UPnP turned on", "Devices can now open ports to the internet by themselves")
            store.event("action", f"UPnP turned {'on' if body.enabled else 'off'}",
                        detail="Devices can open ports to the internet themselves" if body.enabled
                        else "Devices can no longer open ports by themselves; forwards they opened are closed", severity="warn")
            monitor.refresh_advanced()
            return {"enabled": body.enabled}
        if not monitor.run_job("upnp", work):
            raise HTTPException(409, "A UPnP change is already running")
        return {"ok": True}

    # ---------- router settings backup + firmware ----------
    @app.get("/api/router-backup")
    def router_backup():
        folder = config.DATA_DIR / "router-backups"
        files = sorted(folder.glob("NETGEAR_*.cfg"), reverse=True) if folder.exists() else []
        return {"last": store.get("router_backup"), "folder": str(folder), "job": monitor.jobs.get("backup"),
                "files": [{"name": f.name, "size": f.stat().st_size, "ts": f.stat().st_mtime} for f in files]}

    @app.post("/api/router-backup")
    def backup_now():
        router()
        if not monitor.run_job("backup", monitor.backup_router):
            raise HTTPException(409, "A backup is already running")
        return {"ok": True}

    @app.get("/api/firmware-status")
    def firmware_status():
        return monitor.state.get("firmware") or {}

    # ---------- remote access: Orbi VPN server + Dynamic DNS ----------
    @app.get("/api/remote-access")
    def remote_access():
        """The Orbi's VPN server and Dynamic DNS, as last read from the router (read on first request, ~20 s)."""
        cached = monitor.state.get("remote")
        if not cached and router() and not (monitor.jobs.get("remote_read") or {}).get("running"):
            def read():
                with monitor.ui_factory() as ui:
                    data = {"vpn": ui.read_vpn(), "ddns": ui.read_ddns()}
                monitor.state["remote"] = {"data": data, "ts": time.time()}
                return data
            monitor.run_job("remote_read", read)
        job = monitor.jobs.get("remote_read") or {}
        data = (cached or {}).get("data") or {}
        ddns, check = data.get("ddns"), None
        if ddns and ddns.get("enabled") and ddns.get("host"):
            ips, public = ddns_points_to(ddns["host"], config.load()["router_host"]), (monitor.state.get("wan") or {}).get("ip")
            check = {"resolves_to": ips, "public_ip": public, "current": bool(public and public in ips)}
        return {"vpn": data.get("vpn"), "ddns": ddns, "ddns_check": check, "ts": (cached or {}).get("ts"),
                "reading": bool(job.get("running")), "error": None if cached else job.get("error")}

    @app.get("/api/vpn-log")
    def vpn_log(days: int = 14):
        """Connections to the Orbi's VPN server, from the router log the app has collected."""
        from . import vpnlog
        rows = store.q("SELECT ts, kind, text FROM router_log WHERE kind LIKE 'OpenVPN, connection%' AND ts > ?",
                       (time.time() - min(max(days, 1), 90) * 86400,))
        out = vpnlog.summarize(rows)
        for f in out["failures"]:
            if f["inside"]:
                f["device"] = monitor.device_by_ip(f["ip"])
        return out

    @app.put("/api/ddns")
    def set_ddns(body: DdnsBody):
        host, user = body.host.strip().lower(), body.user.strip()
        if body.enabled:
            if body.provider not in ("No-IP", "Dyn"):
                raise HTTPException(400, "Choose No-IP or Dyn (set up NETGEAR's own service on the router's Dynamic DNS page)")
            if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
                raise HTTPException(400, "Enter the full host name, like myhome.ddns.net")
            if not 1 <= len(user) <= 64 or not user.isprintable():
                raise HTTPException(400, "Enter the account's user name or email")
            if body.password and (len(body.password) > 64 or not body.password.isprintable()):
                raise HTTPException(400, "The password must be up to 64 characters")
            router_safe(user, "user name")
            router_safe(body.password or "", "password")
        router()

        def work():
            with monitor.ui_factory() as ui:
                got = ui.set_ddns(body.enabled, body.provider, host, user, body.password or None)
                vpn = ui.read_vpn()
            monitor.state["remote"] = {"data": {"vpn": vpn, "ddns": got}, "ts": time.time()}
            store.event("action", "Dynamic DNS " + ("updated" if body.enabled else "turned off"),
                        detail=f"{got['provider']} · {got['host']}" + (" · new password" if body.password else "") if body.enabled
                        else "Your home address name stops following your internet address", severity="info" if body.enabled else "warn")
            return got
        if not monitor.run_job("ddns", work):
            raise HTTPException(409, "A Dynamic DNS change is already running")
        return {"ok": True}

    # ---------- IoT Wi-Fi network ----------
    @app.get("/api/iot")
    def get_iot():
        """The IoT network as last read from the router; reads it (about 15 s) if it hasn't been yet."""
        cached = monitor.state.get("iot")
        if not cached and router() and not (monitor.jobs.get("iot_read") or {}).get("running"):
            def read():
                with monitor.ui_factory() as ui:
                    data = ui.read_iot()
                monitor.state["iot"] = {"data": data, "ts": time.time()}
                return data
            monitor.run_job("iot_read", read)
        job = monitor.jobs.get("iot_read") or {}
        return {"iot": (cached or {}).get("data"), "ts": (cached or {}).get("ts"),
                "reading": bool(job.get("running")), "error": None if cached else job.get("error")}

    @app.put("/api/iot")
    def set_iot(body: IotBody):
        from .routerui import RouterUI
        ssid = body.ssid.strip()
        if body.enabled:
            if not 1 <= len(ssid) <= 32 or not ssid.isprintable():
                raise HTTPException(400, "The network name must be 1–32 characters")
            if body.band not in RouterUI.IOT_BANDS:
                raise HTTPException(400, "Band must be 2.4, 5 or both")
            if body.security not in RouterUI.IOT_SECURITY:
                raise HTTPException(400, "Security must be WPA2-PSK or WPA-AUTO-PSK")
            if body.password and not (re.fullmatch(r"[ -~]{8,63}", body.password) or re.fullmatch(r"[0-9A-Fa-f]{64}", body.password)):
                raise HTTPException(400, "The password must be 8–63 characters (or 64 hex digits)")
            router_safe(ssid, "network name")
            router_safe(body.password or "", "password")
        router()
        old_ssid = ((monitor.state.get("iot") or {}).get("data") or {}).get("ssid")
        # The Orbi doesn't always drop devices already connected when the network gets a new name or password
        # or is turned off, so afterwards the app looks for devices that stayed on.
        check = not body.enabled or bool(body.password) or (old_ssid is not None and ssid != old_ssid)

        def work():
            before = monitor.wifi_snapshot("iot", old_ssid) if check else None
            with monitor.ui_factory() as ui:
                got = ui.set_iot(body.enabled, ssid, body.band, body.security, body.password or None)
            band = {"2.4": "2.4 GHz", "5": "5 GHz", "both": "2.4 + 5 GHz"}[got["band"]]
            store.event("action", "IoT Wi-Fi " + ("updated" if body.enabled else "turned off"),
                        detail=(f"{got['ssid']} · {band} · {got['security']}" + (" · new password" if body.password else ""))
                        if body.enabled else "IoT devices are disconnected until it's turned back on",
                        severity="info" if body.enabled else "warn")
            monitor.refresh_advanced()
            checking = bool(before) and monitor.run_job(
                "wifi_check", lambda: monitor.check_wifi_change(before, "credentials" if body.enabled else "off"))
            return got | {"checking": checking}
        if not monitor.run_job("iot", work):
            raise HTTPException(409, "An IoT Wi-Fi change is already running")
        return {"ok": True}

    # ---------- app updates ----------
    def update_status():
        st = dict(monitor.state.get("update") or {"current": updater.current_version(), "git_checkout": updater.is_git_checkout()})
        st.pop("zip", None)
        return st | {"current": updater.RUNNING, "auto_check": config.load()["check_updates"], "job": monitor.jobs.get("update")}

    @app.get("/api/update")
    def get_update():
        return update_status()

    @app.post("/api/update/check")
    def check_update():
        monitor.check_updates(force=True)
        return update_status()

    @app.post("/api/update/apply")
    def apply_update(request: Request):
        s = config.load()
        if not s["check_updates"]:
            raise HTTPException(409, "Updates are turned off (More → App → Updates)")

        def work():
            info = monitor.check_updates(force=True)
            if info.get("error"):
                raise RuntimeError(info["error"])
            if not info.get("available"):
                raise RuntimeError("You're already on the latest version")
            res = updater.apply(info, config.DATA_DIR, s["port"])
            store.event("update", f"Installing Orbi Control {res['to']}", detail=f"from {res['from']}")
            if monitor.tamper:
                monitor.tamper.stopped(f"updating to {res['to']}")
            threading.Timer(3, os._exit, (0,)).start()  # the helper restarts the app on the new code
            return res
        if updater.is_git_checkout():
            raise HTTPException(409, "This copy is a git checkout. Update it with git pull instead.")
        if not monitor.run_job("update", work):
            raise HTTPException(409, "An update is already running")
        return {"ok": True}

    # ---------- web app ----------
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/manifest.webmanifest")
    def manifest():
        return FileResponse(WEB_DIR / "manifest.webmanifest", media_type="application/manifest+json")

    @app.get("/")
    def index():
        # The script and stylesheet are loaded under a fingerprint of their contents, so a phone (especially a
        # home-screen web app) can't keep running an old copy after an update.
        html = (WEB_DIR / "index.html").read_text("utf-8")
        for name in ("app.js", "app.css"):
            digest = hashlib.sha256((WEB_DIR / name).read_bytes()).hexdigest()[:12]
            html = html.replace(f"/static/{name}", f"/static/{name}?v={digest}")
        return HTMLResponse(html, headers={"Cache-Control": "no-cache"})

    return app


def _traffic_json(row):
    import json
    return {"ts": row["ts"], **json.loads(row["data"])} if row else None


def _lan_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((config.load()["router_host"], 80))  # no packet is sent; just picks the LAN interface
        ips.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return ips


def _qr_svg(text):
    import qrcode
    import qrcode.image.svg
    img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode()
