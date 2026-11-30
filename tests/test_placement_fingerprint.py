import json
import time

from orbi import parental, placement


def test_placement_rules():
    assert placement.issue("Amazon", "SMART_SPEAKER", "main")  # a speaker on the main Wi-Fi
    assert placement.issue("", "SMART_PLUG", "main")  # category words count too
    assert placement.issue("Apple", "LAPTOP", "iot")  # a laptop on the IoT Wi-Fi
    assert placement.issue("", "MOBILE", "iot")
    assert placement.issue("Amazon", "SMART_SPEAKER", "iot") is None  # where it belongs
    assert placement.issue("Apple", "LAPTOP", "main") is None  # a laptop on main is fine
    assert placement.issue("Amazon", "SMART_SPEAKER", "guest") is None  # guest is not judged here
    assert placement.issue("Amazon", "SMART_SPEAKER", "wired") is None


def test_fingerprint_matches_exactly_one_offline_device():
    known = [{"profile_id": 3, "online": 0, "brand": "Apple", "model": "iPhone 15 Pro"},
             {"profile_id": 4, "online": 1, "brand": "Apple", "model": "MacBook Air"}]
    new = {"brand": "Apple", "model": "iPhone 15 Pro"}
    assert parental.fingerprint_match_profile(new, known) == 3
    assert parental.fingerprint_match_profile({"brand": "Apple", "model": "MacBook Air"}, known) is None  # online one
    twins = known + [{"profile_id": 5, "online": 0, "brand": "Apple", "model": "iPhone 15 Pro"}]
    assert parental.fingerprint_match_profile(new, twins) is None  # two identical phones: ambiguous
    assert parental.fingerprint_match_profile({"brand": "Apple", "model": "iPhone"}, known) is None  # generic model
    assert parental.fingerprint_match_profile({"brand": "", "model": "iPhone 15 Pro"}, known) is None


def _device(m, mac, snap, online=1, profile_id=None, alias=""):
    m.store.x("INSERT INTO devices(mac,router_name,model,alias,first_seen,last_seen,last_ip,online,profile_id,snapshot) "
              "VALUES(?,?,?,?,?,?,?,?,?,?)",
              (mac, snap.get("name", ""), snap.get("model", ""), alias, time.time(), time.time(), "192.168.1.9",
               online, profile_id, json.dumps(snap)))


def test_placement_watch_alerts_once_per_device(monitor, monkeypatch):
    monkeypatch.setattr(monitor, "wifi_names", lambda: {"iot": "IoT-net", "guest": "Guest-net"})
    _device(monitor, "AA:00:00:00:00:21", {"brand": "Amazon", "category": "SMART_SPEAKER", "connection": "5 GHz",
                                           "ssid": "Home", "name": "Kitchen", "model": "Echo"}, alias="Kitchen Echo")
    _device(monitor, "AA:00:00:00:00:22", {"brand": "Apple", "category": "LAPTOP", "connection": "2.4 GHz",
                                           "ssid": "IoT-net", "name": "Kids-Laptop", "model": "MacBook"})
    _device(monitor, "AA:00:00:00:00:23", {"brand": "Apple", "category": "LAPTOP", "connection": "wired",
                                           "ssid": "", "name": "Desk", "model": "Mac"})
    monitor._watch_placement()
    monitor._watch_placement()  # second pass: nothing new
    ev = monitor.store.q("SELECT * FROM events WHERE kind='placement' ORDER BY mac")
    assert [e["mac"] for e in ev] == ["AA:00:00:00:00:21", "AA:00:00:00:00:22"]
    assert "Kitchen Echo" in ev[0]["title"] and "Smart-home device" in ev[0]["detail"]
    assert "computer or phone on the IoT" in ev[1]["detail"]


def test_randomized_address_matches_offline_fingerprint(monitor):
    monitor.scan()
    pid = monitor.store.x("INSERT INTO profiles(name, created) VALUES('Kid', 0)")
    _device(monitor, "AA:00:00:00:00:31", {"name": "", "model": "iPhone 15 Pro", "brand": "Apple", "category": "MOBILE"},
            online=0, profile_id=pid)
    new = {"mac": "DA:11:22:33:44:55", "name": "", "model": "iPhone 15 Pro", "brand": "Apple", "category": "MOBILE",
           "ip": "192.168.1.200", "connection": "5 GHz", "ssid": "Home"}
    # the scan inserts the device row before it calls the handler, so do the same here
    _device(monitor, new["mac"], dict(new), online=1)
    monitor._handle_new_device(new, True)
    row = monitor.store.one("SELECT profile_id, manual_block, held FROM devices WHERE mac=?", (new["mac"],))
    # held and pre-set to the old phone's profile, not joined as an unknown device
    assert row["profile_id"] == pid and row["held"] == 1 and row["manual_block"] == 1
    ev = monitor.store.q("SELECT title FROM events WHERE mac=? AND kind='new_device'", (new["mac"],))
    assert len(ev) == 1 and "came back with a new address" in ev[0]["title"]
