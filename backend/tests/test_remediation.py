from identifiarr.security.exposure import PORT_RISKS
from identifiarr.security.remediation import PLATFORMS, R, guide_for, platform_for


def test_platform_detection():
    assert platform_for("Windows 10/11", "desktop", "Dell") == "windows"
    assert platform_for("Linux 5.3", "nas", "Synology") == "nas"
    assert platform_for(None, "router", "Ubiquiti") == "network"
    assert platform_for(None, "camera", "Hikvision") == "iot"
    assert platform_for("macOS", "laptop", "Apple") == "macos"
    assert platform_for("Debian Linux", "server", None) == "linux"
    assert platform_for(None, None, None) == "generic"


def test_every_risky_port_has_guidance():
    for port, (sev, _) in PORT_RISKS.items():
        if sev == "info":
            continue
        g = guide_for({"port": port, "risk": sev, "name": "svc"}, None, None, None)
        assert g and g["guide"]["summary"] and g["guide"]["steps"], port
    for port, guides in R.items():
        for plat, guide in guides.items():
            assert plat in PLATFORMS and guide.summary and guide.steps, (port, plat)


def test_platform_specific_guide():
    g = guide_for({"port": 23, "risk": "high", "name": "telnet"}, "Windows 10/11", "desktop", None)
    assert g["platform"] == "windows" and any("TelnetServer" in c for c in g["guide"]["commands"])
    assert {a["platform"] for a in g["alternatives"]} >= {"linux", "network", "iot", "generic"}
    # NAS falls back to Linux when no NAS-specific guide exists
    g = guide_for({"port": 6379, "risk": "high", "name": "redis"}, None, "nas", "Synology")
    assert g["platform"] == "nas"
    assert guide_for({"port": 8080, "risk": "info"}, None, None, None) is None
    upd = guide_for({"port": 443, "risk": None, "cves": [{"id": "CVE-1"}]}, None, "router", None)
    assert upd["kind"] == "update" and upd["platform"] == "network"
