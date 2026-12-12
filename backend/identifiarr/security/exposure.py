"""Risky open-port rules and a per-device risk score."""
from __future__ import annotations

from typing import Any

SEVERITY_POINTS = {"info": 0, "low": 5, "medium": 15, "high": 35, "critical": 60}
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

PORT_RISKS: dict[int, tuple[str, str]] = {
    23: ("high", "Telnet sends credentials in clear text"),
    21: ("medium", "FTP sends credentials in clear text"),
    69: ("medium", "TFTP has no authentication"),
    111: ("low", "RPC portmapper exposes service information"),
    135: ("low", "Windows RPC endpoint mapper"),
    139: ("medium", "NetBIOS session service (legacy SMB)"),
    445: ("medium", "SMB file sharing — keep patched, disable SMBv1"),
    512: ("high", "rexec is unauthenticated legacy remote execution"),
    513: ("high", "rlogin is insecure legacy remote login"),
    514: ("high", "rsh is insecure legacy remote shell"),
    1433: ("medium", "Microsoft SQL Server exposed"),
    1883: ("medium", "MQTT broker — make sure authentication is required"),
    2375: ("critical", "Docker API without TLS gives full control of the host"),
    2376: ("medium", "Docker API (TLS)"),
    3306: ("medium", "MySQL/MariaDB exposed on the network"),
    3389: ("medium", "Remote Desktop — common brute-force target"),
    4786: ("high", "Cisco Smart Install can be abused to take over switches"),
    5000: ("info", "Web service / UPnP"),
    5432: ("medium", "PostgreSQL exposed on the network"),
    5555: ("high", "Android Debug Bridge (ADB) allows remote control"),
    5900: ("medium", "VNC remote desktop — often weakly protected"),
    5901: ("medium", "VNC remote desktop"),
    6379: ("high", "Redis often runs without authentication"),
    7547: ("high", "TR-069 router management (frequently exploited)"),
    8080: ("info", "Alternate HTTP"),
    9200: ("high", "Elasticsearch often runs without authentication"),
    11211: ("medium", "Memcached (amplification / data exposure)"),
    27017: ("high", "MongoDB often runs without authentication"),
    1900: ("low", "UPnP/SSDP — can open firewall ports automatically"),
    161: ("low", "SNMP — make sure the default 'public' community is disabled"),
    80: ("info", "Unencrypted web interface"),
    10000: ("medium", "Webmin administration panel"),
    32764: ("critical", "Known router backdoor port"),
}

INSECURE_PRODUCTS = [
    ("vsftpd 2.3.4", "critical", "vsftpd 2.3.4 contains a known backdoor"),
    ("openssh 5.", "medium", "Very old OpenSSH release"),
    ("openssh 6.", "low", "Old OpenSSH release"),
    ("samba 3.", "high", "Samba 3.x is end-of-life"),
    ("microsoft iis httpd 6.0", "high", "IIS 6.0 is end-of-life"),
    ("apache httpd 2.2", "medium", "Apache 2.2 is end-of-life"),
]


def assess_service(svc: dict[str, Any]) -> tuple[str | None, str | None]:
    port = int(svc.get("port", 0))
    sev, reason = PORT_RISKS.get(port, (None, None))
    banner = f"{svc.get('product') or ''} {svc.get('version') or ''}".strip().lower()
    for needle, psev, preason in INSECURE_PRODUCTS:
        if needle in banner and (sev is None or SEVERITY_ORDER.index(psev) > SEVERITY_ORDER.index(sev)):
            sev, reason = psev, preason
    return sev, reason


def risk_score(services: list[dict[str, Any]]) -> int:
    score = 0
    for s in services:
        score += SEVERITY_POINTS.get(s.get("risk") or "info", 0)
        for c in s.get("cves") or []:
            cvss = float(c.get("cvss") or 0)
            score += 25 if cvss >= 9 else 12 if cvss >= 7 else 5 if cvss >= 4 else 1
    return min(score, 100)
