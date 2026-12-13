"""Step-by-step instructions for closing or securing risky services, per platform.

`guide_for()` picks the platform from what the fingerprint engine knows about the
device (OS, type, vendor) and returns the matching guide plus alternatives, so
the UI can offer "not Windows? show Linux instructions instead".
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

PLATFORMS: dict[str, str] = {
    "windows": "Windows",
    "macos": "macOS",
    "linux": "Linux",
    "nas": "NAS (Synology / QNAP / Unraid / TrueNAS)",
    "network": "Router / switch / access point",
    "iot": "Smart device / appliance",
    "generic": "Any device",
}


@dataclass
class Guide:
    summary: str
    steps: list[str]
    commands: list[str] = field(default_factory=list)
    verify: str | None = None
    link: str | None = None


def G(summary: str, steps: list[str], commands: list[str] | None = None, verify: str | None = None,
      link: str | None = None) -> Guide:
    return Guide(summary, steps, commands or [], verify, link)


def _win_block(port: int, proto: str = "TCP") -> str:
    return (f'New-NetFirewallRule -DisplayName "Block inbound {proto} {port}" -Direction Inbound '
            f"-Protocol {proto} -LocalPort {port} -Action Block")


def _verify(port: int) -> str:
    return f"Run a Deep scan on this device in Identifiarr: port {port} should no longer be listed."


ISOLATE_IOT = ("If the device has no setting for it, update its firmware, change any default password, and move it "
               "to an isolated IoT VLAN/guest network so it can't be reached from your main devices.")
FIND_LISTENER_WIN = "Get-NetTCPConnection -State Listen -LocalPort {p} | ForEach-Object {{ Get-Process -Id $_.OwningProcess }}"
FIND_LISTENER_NIX = "sudo ss -ltnup | grep ':{p} '"
FIND_LISTENER_MAC = "sudo lsof -nP -iTCP:{p} -sTCP:LISTEN"


def _generic(port: int, name: str) -> Guide:
    return G(
        f"Turn off {name} if you don't use it, or restrict who can reach it.",
        [
            f"Find which program is listening on port {port} on the device.",
            f"If you don't need {name}, disable or uninstall it.",
            "If you do need it, require a strong password, limit access to trusted IP addresses, "
            "and never forward this port from the internet on your router.",
            ISOLATE_IOT,
        ],
        [FIND_LISTENER_NIX.format(p=port), FIND_LISTENER_WIN.format(p=port)],
        _verify(port),
    )


# ---------------------------------------------------------------------------
# Catalog: port -> platform -> guide
# ---------------------------------------------------------------------------
R: dict[int | str, dict[str, Guide]] = {}

R[21] = {
    "windows": G("Stop the IIS FTP service and use SFTP instead.", [
        "FTP sends passwords unencrypted. Use SFTP (OpenSSH) or SMB instead.",
        "Open an elevated PowerShell and stop/disable the FTP service, or remove the IIS FTP feature.",
    ], ["Stop-Service ftpsvc; Set-Service ftpsvc -StartupType Disabled",
        "Disable-WindowsOptionalFeature -Online -FeatureName IIS-FTPServer"], _verify(21)),
    "linux": G("Disable the FTP daemon (vsftpd/proftpd) and use SFTP.", [
        "SSH already provides SFTP, so a separate FTP server is rarely needed.",
        "Stop and disable whichever FTP daemon is installed, then remove it.",
    ], ["sudo systemctl disable --now vsftpd proftpd pure-ftpd 2>/dev/null",
        "sudo apt remove vsftpd proftpd-basic pure-ftpd"], _verify(21)),
    "macos": G("macOS has no built-in FTP server: find the app that opened port 21.", [
        "Find the program listening on port 21 and quit or uninstall it (e.g. a third-party FTP server).",
    ], [FIND_LISTENER_MAC.format(p=21)], _verify(21)),
    "nas": G("Turn off the FTP service in your NAS settings; use SFTP instead.", [
        "Synology: Control Panel → File Services → FTP → untick 'Enable FTP service' (and FTPS if unused).",
        "QNAP: Control Panel → Network & File Services → FTP Service → untick 'Enable FTP Service'.",
        "Unraid: Settings → FTP Server → set 'FTP server' to Disabled.",
        "TrueNAS: System Settings → Services → turn FTP off and untick 'Start Automatically'.",
    ], verify=_verify(21)),
    "network": G("Disable the router's USB/FTP file sharing.", [
        "Open the router's admin page and look for USB Storage, USB Application, Media Sharing or FTP Server.",
        "Turn off the FTP server (and make sure 'access from internet' is off).",
    ], verify=_verify(21)),
    "iot": G("Disable FTP in the device's web interface (often 'scan to FTP' on printers).", [
        "Open the device's web interface → Network/Protocol settings → disable FTP.", ISOLATE_IOT,
    ], verify=_verify(21)),
}

R[23] = {
    "windows": G("Remove the Telnet Server feature and use SSH/RDP instead.", [
        "Telnet sends everything, including passwords, unencrypted.",
        "In an elevated PowerShell, stop the service and remove the feature (older Windows versions).",
    ], ["Stop-Service tlntsvr -ErrorAction SilentlyContinue; Set-Service tlntsvr -StartupType Disabled",
        "Disable-WindowsOptionalFeature -Online -FeatureName TelnetServer",
        _win_block(23)], _verify(23)),
    "linux": G("Disable telnetd/inetd and use SSH.", [
        "Stop and disable the telnet socket and any inetd/xinetd super-server, then remove the package.",
        "Make sure SSH works before removing remote access you rely on.",
    ], ["sudo systemctl disable --now telnet.socket inetd xinetd 2>/dev/null",
        "sudo apt purge telnetd inetutils-telnetd telnetd-ssl"], _verify(23)),
    "macos": G("macOS doesn't ship a Telnet server: find the app listening on port 23.", [
        "Find the program listening on port 23 and quit or uninstall it.",
    ], [FIND_LISTENER_MAC.format(p=23)], _verify(23)),
    "nas": G("Turn off Telnet in the NAS terminal settings (keep SSH if needed).", [
        "Synology: Control Panel → Terminal & SNMP → untick 'Enable Telnet service'.",
        "QNAP: Control Panel → Network & File Services → Telnet / SSH → untick 'Allow Telnet connection'.",
        "Unraid / TrueNAS don't enable Telnet by default: check for a plugin or container publishing port 23.",
    ], verify=_verify(23)),
    "network": G("Disable Telnet management and enable SSH instead.", [
        "In the router/switch admin page find Management / Administration / Remote access and disable Telnet.",
        "MikroTik RouterOS: run the command below in a terminal.",
        "Cisco IOS: restrict VTY lines to SSH (commands below), then 'write memory'.",
        "OpenWrt: Telnet only runs while no root password is set, so set one with 'passwd'.",
    ], ["/ip service disable telnet",
        "line vty 0 15\n transport input ssh",
        "passwd"], _verify(23)),
    "iot": G("Cheap cameras/DVRs often have hidden Telnet: update firmware and isolate the device.", [
        "Check the device's web interface or app for a Telnet/debug option and turn it off.",
        "Update to the latest firmware from the manufacturer.",
        ISOLATE_IOT,
        "If Telnet can't be disabled, consider replacing the device: it's a common way botnets take over cameras.",
    ], verify=_verify(23)),
}

R[69] = {
    "linux": G("Disable the TFTP server unless you use it for PXE boot or switch configs.", [
        "Stop and disable the TFTP daemon.",
    ], ["sudo systemctl disable --now tftpd-hpa atftpd 2>/dev/null", "sudo apt remove tftpd-hpa atftpd"], _verify(69)),
    "windows": G("Find and stop the program serving TFTP (often WDS or a third-party server).", [
        "Identify the process bound to UDP 69, then stop or uninstall it.",
    ], ["Get-NetUDPEndpoint -LocalPort 69 | ForEach-Object { Get-Process -Id $_.OwningProcess }",
        _win_block(69, "UDP")], _verify(69)),
    "network": G("Turn off the TFTP server on the router/switch.", [
        "TFTP is usually enabled for firmware/config transfers: disable it in the admin interface when not in use.",
    ], verify=_verify(69)),
}

R[111] = {
    "linux": G("Disable rpcbind if you don't serve NFS.", [
        "rpcbind is only needed for NFS servers/clients using NFSv3 or NIS.",
    ], ["sudo systemctl disable --now rpcbind rpcbind.socket"], _verify(111)),
    "nas": G("Turn off NFS if no device uses it.", [
        "Synology: Control Panel → File Services → NFS → untick 'Enable NFS service'.",
        "Unraid: Settings → NFS → 'Enable NFS' = No (or set each share's NFS export to No).",
        "QNAP: Control Panel → Network & File Services → Win/Mac/NFS → NFS Service.",
        "TrueNAS: System Settings → Services → NFS off.",
        "If you need NFS, restrict exports to specific client IPs.",
    ], verify=_verify(111)),
}

_SMB_WIN = G("Turn off file & printer sharing if this PC doesn't share folders; disable SMBv1.", [
    "Settings → Network & internet → Advanced network settings → Advanced sharing settings → "
    "turn off 'File and printer sharing' (at least for Public networks).",
    "Always disable the obsolete SMBv1 protocol (WannaCry/EternalBlue).",
    "To stop the PC serving files on all adapters, unbind 'File and Printer Sharing' (second command).",
    "To close port 139, disable NetBIOS over TCP/IP (third command).",
], ["Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
    'Disable-NetAdapterBinding -Name "*" -ComponentID ms_server',
    "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter \"IPEnabled=true\" | "
    "Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=[uint32]2}"],
    "Run a Deep scan on this device in Identifiarr: ports 139/445 should no longer be listed.",
    "https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3")
_SMB = {
    "windows": _SMB_WIN,
    "macos": G("Turn off File Sharing.", [
        "System Settings → General → Sharing → turn off 'File Sharing'.",
        "If you need it, click ⓘ next to File Sharing and share only specific folders with specific users.",
    ], verify=_verify(445)),
    "linux": G("Stop Samba, or restrict it to your LAN and SMB2+.", [
        "If this machine shouldn't share files, stop and disable Samba.",
        "Otherwise edit /etc/samba/smb.conf [global] to set a minimum protocol and allowed hosts, then restart smbd.",
    ], ["sudo systemctl disable --now smbd nmbd",
        "# in /etc/samba/smb.conf [global]:\nserver min protocol = SMB2\nhosts allow = 192.168.0.0/16 127.0.0.1",
        "sudo systemctl restart smbd"], _verify(445)),
    "nas": G("Keep SMB on the LAN only, require SMB2+, and turn it off if unused.", [
        "Synology: Control Panel → File Services → SMB → Advanced Settings → Minimum SMB protocol: SMB2.",
        "Unraid: Settings → SMB → 'Enable SMB' = No if unused; otherwise set shares to Private/Secure "
        "and leave 'Enable NetBIOS' = No.",
        "QNAP: Control Panel → Network & File Services → Win/Mac/NFS → Microsoft Networking → Advanced: "
        "highest/lowest SMB version = SMB 2.",
        "TrueNAS: System Settings → Services → SMB → untick 'Enable SMB1 support'.",
        "Never port-forward 445 from the internet; use a VPN for remote access.",
    ], verify=_verify(445)),
    "network": G("Disable the router's USB file sharing (Samba / 'Network Place').", [
        "Router admin → USB / Storage / File Sharing → turn off 'Samba', 'Network neighborhood' or 'Network place'.",
        "Make sure file sharing is not exposed to the WAN/internet.",
    ], verify=_verify(445)),
    "iot": G("Disable SMB sharing in the device's settings (e.g. scan-to-folder or media sharing).", [
        "Check the printer/TV/media device's web interface for SMB, Windows sharing or network folder settings.",
        ISOLATE_IOT,
    ], verify=_verify(445)),
}
R[139] = _SMB
R[445] = _SMB

R[135] = {
    "windows": G("Don't disable RPC: block port 135 from other devices with Windows Firewall.", [
        "The RPC Endpoint Mapper is part of Windows and must keep running.",
        "Make sure the network profile is 'Public' on untrusted networks (Settings → Network & internet → "
        "your connection → Network profile type).",
        "To block it from other devices, add an inbound firewall rule.",
    ], [_win_block(135)], _verify(135)),
}

_R_SVCS = {
    "linux": G("Remove rsh/rlogin/rexec and use SSH.", [
        "These legacy services have no real authentication. Disable the sockets and remove the packages.",
    ], ["sudo systemctl disable --now rsh.socket rlogin.socket rexec.socket 2>/dev/null",
        "sudo apt purge rsh-server rsh-redone-server"], _verify(513)),
}
for _p in (512, 513, 514):
    R[_p] = _R_SVCS

R[1433] = {
    "windows": G("Stop SQL Server listening on the network, or allow only the hosts that need it.", [
        "SQL Server Configuration Manager → SQL Server Network Configuration → Protocols → TCP/IP → Disabled "
        "(if only local apps use it), then restart the SQL Server service.",
        "Otherwise, allow only specific client IPs with Windows Firewall and use strong passwords (disable 'sa').",
    ], [_win_block(1433)], _verify(1433)),
    "linux": G("Bind SQL Server to localhost or firewall it.", [
        "Set the listening address to localhost if only local apps connect, then restart mssql-server.",
    ], ["sudo /opt/mssql/bin/mssql-conf set network.ipaddress 127.0.0.1",
        "sudo systemctl restart mssql-server", "sudo ufw deny 1433/tcp"], _verify(1433)),
}

_MQTT_CONF = "listener 1883\nallow_anonymous false\npassword_file /mosquitto/config/passwd"
R[1883] = {
    "linux": G("Require a username and password on Mosquitto.", [
        "Create a password file and turn off anonymous access in mosquitto.conf, then restart the broker.",
        "Home Assistant's Mosquitto add-on already requires login: create a user in HA and use it.",
    ], ["sudo mosquitto_passwd -c /etc/mosquitto/passwd myuser",
        _MQTT_CONF.replace("/mosquitto/config/passwd", "/etc/mosquitto/passwd"),
        "sudo systemctl restart mosquitto"], "Connecting without credentials should be refused."),
    "nas": G("Require login on the Mosquitto container.", [
        "Edit mosquitto.conf in the container's appdata folder (e.g. /mnt/user/appdata/mosquitto/config/).",
        "Create a password file from the container console, then restart the container.",
    ], ["mosquitto_passwd -c /mosquitto/config/passwd myuser", _MQTT_CONF],
        "Connecting without credentials should be refused."),
}

R["docker_api"] = {
    "linux": G("Stop exposing the Docker API over TCP: it gives full root access to the host.", [
        "Remove any 'tcp://0.0.0.0:2375' from /etc/docker/daemon.json ('hosts') and from systemd overrides "
        "(/etc/systemd/system/docker.service.d/*.conf).",
        "Reload and restart Docker.",
        "For remote management use SSH instead: DOCKER_HOST=ssh://user@host, or TLS on 2376 with client certificates.",
    ], ["sudo grep -rn 2375 /etc/docker /etc/systemd/system/docker.service.d 2>/dev/null",
        "sudo systemctl daemon-reload && sudo systemctl restart docker"], _verify(2375),
        "https://docs.docker.com/engine/security/protect-access/"),
    "windows": G("Turn off 'Expose daemon on tcp://localhost:2375 without TLS' in Docker Desktop.", [
        "Docker Desktop → Settings → General → untick 'Expose daemon on tcp://localhost:2375 without TLS' → Apply & restart.",
    ], verify=_verify(2375)),
    "nas": G("Find the container or setting exposing the Docker API and remove it.", [
        "Unraid / Synology don't expose the Docker API by default. Look for containers such as "
        "'docker-socket-proxy', Portainer agents or Traefik publishing port 2375.",
        "Remove the port mapping, or bind it to a private Docker network only.",
    ], ["docker ps --format '{{.Names}}\\t{{.Ports}}' | grep 2375"], _verify(2375)),
}
R[2375] = R["docker_api"]
R[2376] = {
    "linux": G("Make sure the TLS Docker API verifies client certificates.", [
        "In /etc/docker/daemon.json set \"tlsverify\": true with tlscacert/tlscert/tlskey, then restart Docker.",
        "If you don't manage Docker remotely, remove the TCP listener entirely (see port 2375 guidance).",
    ], verify="docker -H tcp://<host>:2376 info without certificates should fail."),
}

_MYSQL = {
    "linux": G("Bind MySQL/MariaDB to localhost unless other machines need it.", [
        "Set bind-address to 127.0.0.1 in the server config, then restart.",
        "If remote access is needed, allow only specific client IPs (GRANT … TO 'user'@'192.168.1.20').",
    ], ["sudo sed -i 's/^bind-address.*/bind-address = 127.0.0.1/' /etc/mysql/mariadb.conf.d/50-server.cnf",
        "sudo systemctl restart mariadb mysql 2>/dev/null"], _verify(3306)),
    "nas": G("Don't publish the database port from the container unless needed.", [
        "Unraid: edit the container → remove the 3306 port mapping (other containers can reach it on the Docker network).",
        "Synology MariaDB package: Main menu → MariaDB 10 → untick 'Enable TCP/IP connection'.",
    ], verify=_verify(3306)),
}
R[3306] = _MYSQL
R[5432] = {
    "linux": G("Make PostgreSQL listen on localhost only, or restrict pg_hba.conf.", [
        "In postgresql.conf set listen_addresses = 'localhost'; in pg_hba.conf allow only the subnets that need it.",
        "Restart PostgreSQL.",
    ], ["sudo -u postgres psql -c \"ALTER SYSTEM SET listen_addresses = 'localhost';\"",
        "sudo systemctl restart postgresql"], _verify(5432)),
    "nas": G("Remove the 5432 port mapping from the database container.", [
        "Other containers can still reach Postgres over the Docker network without publishing the port.",
    ], verify=_verify(5432)),
}

R[3389] = {
    "windows": G("Turn off Remote Desktop, or keep it LAN-only with Network Level Authentication.", [
        "Settings → System → Remote Desktop → turn it Off (if you don't use it).",
        "If you use it: keep 'Require devices to use Network Level Authentication' on, use strong passwords, "
        "and never port-forward 3389. Use a VPN (e.g. WireGuard/Tailscale) for remote access.",
    ], ["Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1",
        "Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' "
        "-Name UserAuthentication -Value 1"], _verify(3389)),
    "linux": G("Disable xrdp if you don't use remote desktop.", [
        "Stop and disable the xrdp service.",
    ], ["sudo systemctl disable --now xrdp"], _verify(3389)),
}

R[4786] = {
    "network": G("Disable Cisco Smart Install (vstack): it allows unauthenticated takeover.", [
        "Log in to the switch CLI and disable Smart Install, then save the configuration.",
    ], ["configure terminal\nno vstack\nend\nwrite memory"], _verify(4786),
        "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityResponse/cisco-sr-20170214-smi"),
}

R[5555] = {
    "iot": G("Turn off network (ADB) debugging in the device's Developer options.", [
        "Android phones/tablets: Settings → System → Developer options → turn off 'Wireless debugging' "
        "and 'USB debugging'.",
        "Android/Google TV: Settings → System → Developer options → 'Network debugging' / 'USB debugging' off.",
        "Fire TV: Settings → My Fire TV → Developer options → 'ADB debugging' off.",
        "Cheap Android TV boxes often ship with ADB open: if it can't be turned off, isolate or replace the box.",
    ], verify=_verify(5555)),
    "linux": G("Stop adbd from listening on the network.", [
        "On the device run the command below (or reboot, which resets ADB-over-TCP on most devices).",
    ], ["adb usb"], _verify(5555)),
}
_VNC = {
    "macos": G("Turn off Screen Sharing and Remote Management.", [
        "System Settings → General → Sharing → turn off 'Screen Sharing' and 'Remote Management'.",
    ], verify=_verify(5900)),
    "windows": G("Stop or uninstall the VNC server (RealVNC/TightVNC/UltraVNC).", [
        "If you don't use it, uninstall it from Settings → Apps. Otherwise set a strong VNC password and allow "
        "connections only from your LAN.",
    ], ["Get-Service *vnc* | Stop-Service -PassThru | Set-Service -StartupType Disabled"], _verify(5900)),
    "linux": G("Disable the VNC server.", [
        "Raspberry Pi: sudo raspi-config → Interface Options → VNC → No.",
        "Other distributions: stop the VNC service (x11vnc, tigervnc, vncserver@:1).",
    ], ["sudo systemctl disable --now vncserver-x11-serviced x11vnc 'vncserver@:1' 2>/dev/null"], _verify(5900)),
}
R[5900] = _VNC
R[5901] = _VNC

R[6379] = {
    "linux": G("Bind Redis to localhost and require a password.", [
        "In /etc/redis/redis.conf set the options below, then restart Redis.",
    ], ["bind 127.0.0.1 ::1\nprotected-mode yes\nrequirepass <a-long-random-password>",
        "sudo systemctl restart redis-server"], _verify(6379)),
    "nas": G("Remove the 6379 port mapping from the Redis container.", [
        "Apps in other containers can reach Redis over the Docker network without publishing the port.",
    ], verify=_verify(6379)),
}

R[7547] = {
    "network": G("Disable TR-069/CWMP remote management on the router.", [
        "Router admin → Administration / Management → TR-069 (or CWMP / ACS) → disable.",
        "Update the router firmware: this port has been exploited at scale (e.g. Mirai).",
        "If your ISP controls the router and won't disable it, put the ISP box in bridge mode and use your own router.",
    ], verify=_verify(7547)),
}

R[9200] = {
    "linux": G("Bind Elasticsearch to localhost and enable security.", [
        "In elasticsearch.yml set the options below, then restart Elasticsearch.",
    ], ["network.host: 127.0.0.1\nxpack.security.enabled: true", "sudo systemctl restart elasticsearch"], _verify(9200)),
}
R[11211] = {
    "linux": G("Make memcached listen on localhost and disable UDP.", [
        "In /etc/memcached.conf use the options below, then restart memcached.",
    ], ["-l 127.0.0.1\n-U 0", "sudo systemctl restart memcached"], _verify(11211)),
}
R[27017] = {
    "linux": G("Bind MongoDB to localhost and enable authentication.", [
        "In /etc/mongod.conf set the options below, create an admin user, then restart mongod.",
    ], ["net:\n  bindIp: 127.0.0.1\nsecurity:\n  authorization: enabled", "sudo systemctl restart mongod"], _verify(27017)),
    "nas": G("Remove the 27017 port mapping and enable auth in the container.", [
        "Set MONGO_INITDB_ROOT_USERNAME / MONGO_INITDB_ROOT_PASSWORD and don't publish 27017.",
    ], verify=_verify(27017)),
}

R[1900] = {
    "network": G("Turn off UPnP on the router so devices can't open ports to the internet by themselves.", [
        "Router admin → Advanced / NAT / Firewall → UPnP → disable.",
        "Add manual port forwards only for what you really need. Some games/consoles may then need manual forwards.",
    ], verify=_verify(1900)),
    "windows": G("Disable SSDP Discovery if you don't need network discovery of media devices.", [
        "This also disables some network-discovery features in File Explorer.",
    ], ["Stop-Service SSDPSRV; Set-Service SSDPSRV -StartupType Disabled"], _verify(1900)),
    "nas": G("Turn off DLNA/UPnP media serving if unused.", [
        "Synology: Media Server package → disable DLNA/UPnP, and Control Panel → External Access → Router "
        "Configuration → don't let the NAS create port forwards.",
        "Unraid: disable DLNA in media containers (Plex/Jellyfin settings) if unused.",
    ], verify=_verify(1900)),
    "iot": G("UPnP on TVs/speakers is normal on a LAN: the real fix is disabling UPnP on your router.", [
        "Leave it on if casting works and you want it; make sure your router's UPnP IGD feature is off.",
        ISOLATE_IOT,
    ]),
}

R[161] = {
    "network": G("Change the default 'public' community or switch to SNMPv3 read-only.", [
        "In the admin interface → SNMP: set a long random read-only community (or SNMPv3 with auth+privacy), "
        "remove write communities, and allow only your monitoring host's IP.",
        "Keep SNMP enabled on switches Identifiarr polls: just update the community in Networks → SNMP devices.",
        "MikroTik RouterOS example below.",
    ], ["/snmp community set [find name=public] name=<long-secret> addresses=<identifiarr-ip>/32"],
        "Querying with community 'public' should now time out."),
    "linux": G("Restrict snmpd to a secret community and your monitoring host.", [
        "In /etc/snmp/snmpd.conf replace 'rocommunity public' with the line below, then restart snmpd. "
        "Or disable snmpd if unused.",
    ], ["rocommunity <long-secret> <identifiarr-ip>", "sudo systemctl restart snmpd",
        "sudo systemctl disable --now snmpd"], "Querying with community 'public' should now time out."),
    "nas": G("Disable SNMP or change the community.", [
        "Synology: Control Panel → Terminal & SNMP → SNMP → untick, or set SNMPv3 / a non-default community.",
        "QNAP: Control Panel → Network & File Services → SNMP.",
        "TrueNAS: System Settings → Services → SNMP.",
    ]),
    "iot": G("Printers/UPS cards: change or disable SNMP in the web interface.", [
        "Web interface → Network / Protocols / SNMP → disable SNMPv1/v2c or change the community from 'public'.",
    ]),
}

R[10000] = {
    "linux": G("Disable Webmin, or restrict it to trusted IPs.", [
        "If unused, stop and disable it. Otherwise Webmin → Webmin Configuration → IP Access Control → "
        "'Only allow from listed addresses'.",
        "Keep Webmin updated: old versions have critical remote-code-execution bugs.",
    ], ["sudo systemctl disable --now webmin"], _verify(10000)),
}

R[32764] = {
    "network": G("Known router backdoor: update firmware now or replace the router.", [
        "This port is a documented backdoor in some Linksys/Netgear/Cisco/Diamond routers.",
        "Install the latest firmware from the vendor, then factory reset and reconfigure with new passwords.",
        "If no fixed firmware exists, replace the router.",
    ], verify=_verify(32764),
        link="https://www.kb.cert.org/vuls/id/697177"),
}

R[80] = {
    "generic": G("Prefer the HTTPS version of this web interface.", [
        "Check if the device offers HTTPS (often a setting like 'Enable HTTPS' / 'Force HTTPS') and enable it.",
        "Avoid logging in over plain HTTP on shared or Wi-Fi networks.",
    ]),
}

PRODUCT_GUIDES: list[tuple[str, dict[str, Guide]]] = [
    ("vsftpd 2.3.4", {"generic": G("This FTP server version contains a backdoor: upgrade or remove it now.", [
        "Upgrade vsftpd to a current version (or remove it and use SFTP).",
    ], ["sudo apt update && sudo apt install --only-upgrade vsftpd"])}),
    ("openssh", {"generic": G("Update OpenSSH to a supported version.", [
        "Install system updates: OpenSSH is patched through the OS package manager or firmware updates.",
    ], ["sudo apt update && sudo apt full-upgrade"])}),
    ("samba 3.", {"generic": G("Samba 3 is end-of-life: upgrade the OS/firmware.", [
        "Update to a supported OS or NAS firmware that ships Samba 4.",
    ])}),
    ("iis httpd 6.0", {"generic": G("IIS 6 (Windows Server 2003) is end-of-life: migrate or isolate.", [
        "Move the site to a supported Windows Server version; meanwhile block it from untrusted networks.",
    ])}),
    ("apache httpd 2.2", {"generic": G("Apache 2.2 is end-of-life: upgrade.", [
        "Upgrade to Apache 2.4 via the OS package manager or a newer firmware.",
    ], ["sudo apt update && sudo apt full-upgrade"])}),
]

UPDATE_GUIDES: dict[str, Guide] = {
    "windows": G("Install the latest updates for this software.", [
        "Settings → Windows Update → Check for updates (including optional/driver updates).",
        "Update the affected application from its own updater or the vendor's website.",
    ], ["winget upgrade --all"]),
    "macos": G("Install the latest macOS and app updates.", [
        "System Settings → General → Software Update. Update third-party apps from the App Store or vendor.",
    ], ["softwareupdate -ia"]),
    "linux": G("Install package updates.", [
        "Update the system packages; reboot if the kernel or core libraries were updated.",
    ], ["sudo apt update && sudo apt full-upgrade"]),
    "nas": G("Update the NAS OS and the affected packages/containers.", [
        "Synology: Control Panel → Update & Restore; Package Center → Update all.",
        "QNAP: Control Panel → Firmware Update; App Center → update.",
        "Unraid: Tools → Update OS; Docker tab → Check for updates; Plugins → Check for updates.",
        "TrueNAS: System Settings → Update.",
    ]),
    "network": G("Update the router/switch/AP firmware.", [
        "Admin interface → Firmware / System update, or download the latest firmware from the vendor's support site.",
        "If the device is end-of-life and no longer receives updates, plan to replace it.",
    ]),
    "iot": G("Update the device firmware from the manufacturer's app or website.", [
        "Enable automatic updates if available.", ISOLATE_IOT,
    ]),
    "generic": G("Update the affected software or firmware to the latest version.", [
        "Check the vendor's website or the device's update settings.", ISOLATE_IOT,
    ]),
}


# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------
_RX = {
    "windows": re.compile(r"\bwindows\b", re.I),
    "macos": re.compile(r"mac ?os|os x|darwin", re.I),
    "nas": re.compile(r"synology|qnap|truenas|freenas|unraid|asustor|openmediavault|\bdsm\b|\bqts\b", re.I),
    "network": re.compile(r"routeros|mikrotik|openwrt|dd-wrt|pfsense|opnsense|edgeos|unifi|ubiquiti|"
                          r"cisco|juniper|junos|aruba|netgear|tp-link jetstream|omada|fritz", re.I),
    "linux": re.compile(r"linux|debian|ubuntu|raspbian|raspberry pi os|fedora|centos|red hat|alpine|"
                        r"freebsd|proxmox|home assistant", re.I),
}
NET_TYPES = {"router", "firewall", "switch", "access_point", "modem"}
IOT_TYPES = {"camera", "nvr", "doorbell", "printer", "scanner", "tv", "streaming", "speaker", "smart_speaker",
             "iot", "plug", "light", "thermostat", "hub", "sensor", "lock", "vacuum", "appliance", "energy",
             "ups", "voip", "game_console", "car", "ereader", "watch", "phone", "tablet"}
LINUX_TYPES = {"server", "sbc", "vm", "container", "hypervisor", "media_server"}


def platform_for(os: str | None, device_type: str | None, vendor: str | None) -> str:
    os_s, vendor_s, dtype = os or "", vendor or "", device_type or "unknown"
    if dtype in NET_TYPES or _RX["network"].search(os_s):
        return "network"
    if dtype == "nas" or _RX["nas"].search(os_s) or _RX["nas"].search(vendor_s):
        return "nas"
    if _RX["windows"].search(os_s):
        return "windows"
    if _RX["macos"].search(os_s) or (vendor_s == "Apple" and dtype in ("laptop", "desktop")):
        return "macos"
    if dtype in IOT_TYPES:
        return "iot"
    if _RX["linux"].search(os_s) or dtype in LINUX_TYPES:
        return "linux"
    return "generic"


def _catalog_for(service: dict[str, Any]) -> dict[str, Guide]:
    banner = f"{service.get('product') or ''} {service.get('version') or ''}".lower()
    for needle, guides in PRODUCT_GUIDES:
        if needle in banner and service.get("risk") not in (None, "info", "low"):
            return guides
    port = int(service.get("port") or 0)
    guides = dict(R.get(port, {}))
    if "docker" in (service.get("product") or "").lower() and port not in (2375, 2376):
        guides = dict(R["docker_api"])
    if "generic" not in guides:
        guides["generic"] = _generic(port, service.get("name") or f"the service on port {port}")
    return guides


def _pick(guides: dict[str, Guide], platform: str) -> str:
    if platform in guides:
        return platform
    # sensible fallbacks between close platforms
    for alt in {"nas": ["linux"], "macos": ["linux"], "iot": ["network"], "linux": ["nas"]}.get(platform, []):
        if alt in guides:
            return alt
    return "generic"


def _pack(guides: dict[str, Guide], chosen: str, detected: str) -> dict[str, Any]:
    return {
        "platform": chosen,
        "detected_platform": detected,
        "platform_label": PLATFORMS[chosen],
        "guide": asdict(guides[chosen]),
        "alternatives": [
            {"platform": p, "label": PLATFORMS[p], "guide": asdict(g)}
            for p, g in guides.items() if p != chosen
        ],
    }


def guide_for(service: dict[str, Any], os: str | None, device_type: str | None,
              vendor: str | None) -> dict[str, Any] | None:
    """Remediation for a risky service, or None if the service isn't flagged."""
    risky = service.get("risk") not in (None, "info")
    has_cves = bool(service.get("cves"))
    if not risky and not has_cves:
        return None
    detected = platform_for(os, device_type, vendor)
    if risky:
        guides = _catalog_for(service)
        out = _pack(guides, _pick(guides, detected), detected)
    else:
        out = _pack(UPDATE_GUIDES, detected if detected in UPDATE_GUIDES else "generic", detected)
    out["kind"] = "risk" if risky else "update"
    if risky and has_cves:
        upd = UPDATE_GUIDES.get(detected, UPDATE_GUIDES["generic"])
        out["update"] = asdict(upd)
    return out
