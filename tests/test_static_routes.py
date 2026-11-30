from orbi import routerui

ROWS = [["1", "Yes", "WARP-ingress-192", "162.159.192.0", "192.168.1.253"],
        ["2", "No", "WARP-doh-46", "162.159.46.1", "192.168.1.253"],
        ["Route Name"], ["Destination IP Address", "..."]]


def test_parse_static_routes_reads_only_route_rows():
    rs = routerui.parse_static_routes(ROWS)
    assert rs == [{"index": 1, "active": True, "name": "WARP-ingress-192", "dest": "162.159.192.0", "gateway": "192.168.1.253"},
                  {"index": 2, "active": False, "name": "WARP-doh-46", "dest": "162.159.46.1", "gateway": "192.168.1.253"}]
    assert routerui.parse_static_routes([]) == []


def _route(name, dest="162.159.192.0", gw="192.168.1.253", active=True):
    return {"index": 1, "active": active, "name": name, "dest": dest, "gateway": gw}


def test_route_watch_alerts_on_change(monitor):
    monitor._watch_static_routes([_route("WARP-a"), _route("WARP-b", "162.159.46.1")])  # baseline
    monitor._watch_static_routes([])  # page didn't load: no change
    monitor._watch_static_routes([_route("WARP-a")])  # WARP-b removed
    ev = monitor.store.q("SELECT * FROM events WHERE kind='routes' ORDER BY id")
    assert len(ev) == 1 and ev[0]["severity"] == "error" and "WARP-b" in ev[0]["detail"] and "removed" in ev[0]["detail"]
    monitor._watch_static_routes([_route("WARP-a", gw="192.168.1.99")])  # re-pointed gateway
    monitor._watch_static_routes([_route("WARP-a", gw="192.168.1.99"), _route("new-one")])  # added: only a warn
    ev = monitor.store.q("SELECT * FROM events WHERE kind='routes' ORDER BY id")
    assert len(ev) == 3 and ev[1]["severity"] == "error" and ev[2]["severity"] == "warn" and "new-one" in ev[2]["detail"]


def test_route_watch_quiet_when_unchanged(monitor):
    rs = [_route("WARP-a")]
    monitor._watch_static_routes(rs)
    monitor._watch_static_routes(rs)
    assert monitor.store.q("SELECT * FROM events WHERE kind='routes'") == []
