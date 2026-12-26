#!/usr/bin/env python3
"""Generate D1–D5 labeled seed corpora with train/dev/test splits."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "datasets"

USERS = ["admin", "root", "alice", "bob", "ubuntu", "deploy", "guest", "www-data", "jdoe", "operator"]
IPS = [
    "192.168.1.10",
    "10.0.0.8",
    "10.1.1.8",
    "172.16.0.4",
    "192.168.0.22",
    "10.0.0.5",
    "10.2.2.2",
    "203.0.113.10",
    "198.51.100.7",
    "192.0.2.15",
]
PORTS = ["22", "55231", "44112", "54012", "443", "3306", "80", "8080", "2222", "8443"]
PIDS = ["1245", "221", "88", "99", "12", "441", "1024", "77", "3001", "9"]
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct"]


def pick(seq: list, i: int):
    return seq[i % len(seq)]


def split_of(text: str) -> str:
    h = int(hashlib.sha256(text.encode("utf-8")).hexdigest(), 16) % 20
    if h < 3:
        return "test"
    if h < 6:
        return "dev"
    return "train"


def dump(name: str, rows: list[dict]) -> None:
    path = OUT / name
    seen: set[str] = set()
    unique: list[dict] = []
    for row in rows:
        text = row["text"]
        if text in seen:
            continue
        seen.add(text)
        row["split"] = split_of(text)
        unique.append(row)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in unique), encoding="utf-8")
    print(f"{name}: {len(unique)}")


class Line:
    def __init__(self) -> None:
        self.parts: list[tuple[str, str | None]] = []

    def t(self, s: str) -> Line:
        self.parts.append((s, None))
        return self

    def e(self, s: str, typ: str) -> Line:
        self.parts.append((s, typ))
        return self

    def done(self) -> tuple[str, list[dict]]:
        text = ""
        ents: list[dict] = []
        for s, typ in self.parts:
            if typ:
                ents.append({"type": typ, "text": s, "start": len(text), "end": len(text) + len(s)})
            text += s
        return text, ents


def d1() -> list[dict]:
    rows: list[dict] = []
    fail = [
        "sshd[{pid}]: Failed password for {user} from {ip} port {port}",
        "sshd[{pid}]: authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={ip} user={user}",
        "An account failed to log on. Account Name: {user} Source Network Address: {ip}",
        "httpd: authentication failed for user {user}",
        "firewall: invalid credentials from {ip}",
        "Failed login for invalid user {user} from {ip} port {port} ssh2",
        "pam_unix(sshd:auth): authentication failure; user={user}",
        "Login failed: password rejected for {user} from {ip}",
    ]
    success = [
        "sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2",
        "session opened for user {user} by (uid=0)",
        "Successful login for user {user} from {ip}",
        "sshd[{pid}]: Accepted publickey for {user} from {ip} port {port} ssh2",
        "logon success Account Name: {user}",
        "authentication succeeded for {user} from {ip}",
        "password accepted for {user} from {ip} port {port}",
        "{month} 11 13:22 sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2",
    ]
    priv = [
        "sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/bash",
        "sudo: pam_unix(sudo:session): session opened for user root",
        "Possible privilege escalation via setuid binary /usr/bin/sudo",
        "user {user} attempted sudo without a password",
        "pkexec[{pid}]: privilege escalation attempt by {user}",
        "sudoedit extra arguments heap overflow for {user}",
        "sudo: {user} : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/id",
        "setuid helper invoked by {user} for privilege change",
    ]
    proc = [
        "systemd[1]: Started Session {pid} of user {user}",
        "audit: process created pid={pid} cmd=/usr/sbin/sshd",
        "execve(/bin/bash) spawned by uid=0",
        "cmd.exe process created with parent explorer.exe",
        "new process pid={pid} exec=/usr/sbin/nginx user={user}",
        "audit: exec /usr/bin/python3 pid={pid}",
        "systemd[1]: Started vsftpd.service",
        "kernel: process created pid={pid} comm=nginx",
    ]
    net = [
        "sshd[{pid}]: Connection from {ip} port {port} on 192.168.1.20 port 22",
        "kernel: firewall ACCEPT IN=eth0 SRC={ip} DST=10.0.0.2 DST PORT {port}",
        "nginx: accepted connection from {ip}",
        "connect to {ip} port {port} mysql",
        "incoming connection from {ip} port {port}",
        "firewall DROP SRC={ip} DST PORT {port}",
        "sshd[{pid}]: Connection from {ip} port {port}",
        "nginx: accepted connection from {ip} to host web01",
    ]
    err = [
        "httpd[{pid}]: AH00016: Configuration error: couldn't start",
        "kernel: BUG: unable to handle kernel NULL pointer dereference",
        "mysqld: fatal error: table crash",
        "php-fpm: segfault at 0 ip 00007f",
        "named[{pid}]: error: unexpected fatal",
        "nginx: panic worker process {pid}",
        "redis-server: failed to start after config error",
        "kernel: segfault at 0 ip 0000 comm=php-fpm",
    ]
    banner = [
        "Apache/2.4.49 (Unix) OpenSSL/1.1.1 configured -- resuming normal operations",
        "sshd[{pid}]: Server listening on 0.0.0.0 port 22. OpenSSH_7.6",
        "nginx/1.4.0 running on host web01",
        "OpenSSL 1.0.1f server banner detected",
        "httpd: Apache HTTP Server 2.4.49 started",
        "OpenSSH_7.6 Ubuntu-4ubuntu0.3, OpenSSL 1.0.2g",
        "log4j-2.14.1 JNDI ldap://evil.example.com/a",
        "Tomcat/8.0.32 server version banner on {ip}",
        "php-5.4.1 cgi banner",
        "samba smbd 4.6.3 running",
        "redis 6.0.16 running on {ip} port 6379",
        "GNU Bash 4.3 banner in /bin/bash --version",
        "libssh 0.8.3 server banner",
        "WordPress 5.0.0 running",
        "vsftpd 2.3.2 running",
        "BIND 9.10.4 named banner",
        "Python 3.8.6 running",
        "polkit pkexec 0.105",
        "Linux kernel 5.16.10 banner",
        "MySQL 5.5.23 server version",
        "Apache/2.4.50 (Unix) configured -- resuming normal operations",
        "nginx/1.18.0 running on host web02",
        "OpenSSL 1.0.1 server banner detected",
        "OpenSSH_7.7 server listening",
        "httpd: Apache HTTP Server 2.4.50 started",
        "log4j2 2.14.1 detected",
        "Tomcat/9.0.30 server version",
        "php-7.2.23 cgi banner",
        "sudo 1.8.31 version banner",
        "curl 7.68.0 banner",
        "postgresql 13.0 running",
        "openjdk 11.0.11 running",
    ]
    unresolved = [
        "cron[{pid}]: (root) CMD (/usr/lib/sysstat/sa1)",
        "rsyslogd: [origin] rsyslogd is online",
        "DHCPREQUEST on eth0 to 192.168.1.1",
        "CRON[{pid}]: (nobody) CMD (sleep 10)",
        "ntpd[{pid}]: Listen normally on 0 lo 127.0.0.1",
        "anacron[{pid}]: Job `cron.daily' terminated",
        "dbus[{pid}]: [system] Reloaded /etc/dbus-1/system.d",
        "NetworkManager[{pid}]: device (eth0): state change",
        "cron[{pid}]: (root) MAIL (mailed 1 byte of output)",
        "systemd-logind[{pid}]: Watching system buttons",
        "dhclient[{pid}]: DHCPACK of 10.0.0.12 from 10.0.0.1",
        "snapd[{pid}]: daemon.go waiting for socket",
        "chronyd[{pid}]: Selected source 216.239.35.0",
        "irqbalance: Balancing CPU 0",
        "tuned: static tuning from profile",
        "mlocate.cron: rebuilt database",
        "logrotate: rotating logfile",
        "tmpwatch: removing stale files",
        "smartd[{pid}]: Device: /dev/sda, SMART Usage Attribute",
        "lvmetad[{pid}]: monitoring volume groups",
        "accounts-daemon[{pid}]: started message bus",  # started - drop
        "polkitd[{pid}]: registered authentication agent",  # authentication - drop
        "udevd[{pid}]: seq 1234 queued",
        "rpcbind: rpcbind starting up",  # starting
        "avahi-daemon[{pid}]: Registering new address",
        "cups[{pid}]: Scheduler shutting down",
        "atd[{pid}]: queued job 12",
        "mdadm: RebuildStatus idle",
        "quotaon: turning on quotas",
        "sysstat: collecting activity",
        "rpm: transaction completed",
        "yum: metadata expired",
    ]
    unresolved = [
        x for x in unresolved if "started" not in x.lower() and "authentication" not in x.lower()
    ]

    packs = [
        (fail, "AUTHENTICATION_FAILURE"),
        (success, "AUTHENTICATION_SUCCESS"),
        (priv, "PRIVILEGE_ESCALATION"),
        (proc, "PROCESS_CREATION"),
        (net, "NETWORK_CONNECTION"),
        (err, "SERVICE_ERROR"),
        (banner, "SOFTWARE_BANNER"),
        (unresolved, "UNRESOLVED"),
    ]
    n = 0
    while len(rows) < 256:
        for templates, label in packs:
            i = n
            text = pick(templates, i).format(
                user=pick(USERS, i),
                ip=pick(IPS, i),
                port=pick(PORTS, i),
                pid=pick(PIDS, i + n),
                month=pick(MONTHS, i),
            )
            rows.append({"text": text, "event_type": label})
        n += 1
        if n > 80:
            break
    return rows


def d2() -> list[dict]:
    rows: list[dict] = []
    products = [
        ("Apache", "2.4.49", "OpenSSL", "1.1.1"),
        ("Apache", "2.4.50", "OpenSSL", "1.0.1f"),
        ("nginx", "1.4.0", None, None),
        ("nginx", "1.18.0", None, None),
        ("OpenSSH", "7.6", "OpenSSL", "1.0.2g"),
        ("OpenSSH", "7.7", "OpenSSL", "1.0.1f"),
        ("php", "5.4.1", None, None),
        ("php", "7.2.23", None, None),
        ("Tomcat", "8.0.32", None, None),
        ("Tomcat", "9.0.30", None, None),
        ("log4j", "2.14.1", None, None),
        ("redis", "6.0.16", None, None),
        ("MySQL", "5.5.23", None, None),
        ("vsftpd", "2.3.2", None, None),
        ("BIND", "9.10.4", None, None),
        ("Python", "3.8.6", None, None),
        ("libssh", "0.8.3", None, None),
        ("WordPress", "5.0.0", None, None),
        ("sudo", "1.8.31", None, None),
        ("samba", "4.6.3", None, None),
    ]
    for i in range(50):
        user, ip, port = pick(USERS, i), pick(IPS, i), pick(PORTS, i)
        pid = str(1000 + i)
        ts = f"{pick(MONTHS, i)} {(i % 27) + 1:02d} {i % 24:02d}:{(i * 3) % 60:02d}:{(i * 7) % 60:02d}"
        b = (
            Line()
            .e(ts, "timestamp")
            .t(" ")
            .e("sshd", "process")
            .t(f"[{pid}]: Failed password for ")
            .e(user, "username")
            .t(" from ")
            .e(ip, "ip")
            .t(" port ")
            .e(port, "port")
        )
        text, ents = b.done()
        rows.append({"text": text, "entities": ents})

        b = (
            Line()
            .t(f"host{i} Accepted password for ")
            .e(pick(USERS, i + 3), "username")
            .t(" from ")
            .e(pick(IPS, i + 2), "ip")
            .t(" port ")
            .e(pick(PORTS, i + 1), "port")
            .t(" ssh2")
        )
        text, ents = b.done()
        rows.append({"text": text, "entities": ents})

        name, ver, name2, ver2 = products[i % len(products)]
        b = Line().e(name, "software").t("/" if name != "OpenSSH" else "_").e(ver, "version")
        if name2 and ver2:
            b.t(" (").e("Unix" if i % 2 == 0 else "Linux", "os").t(") ").e(name2, "software").t("/").e(ver2, "version")
        b.t(f" on host{i}")
        text, ents = b.done()
        slots = [[name, ver]]
        if name2 and ver2:
            slots.append([name2, ver2])
        rows.append({"text": text, "entities": ents, "product_version": slots})

        b = (
            Line()
            .t("download ")
            .e(f"dropper{i}.exe", "file")
            .t(" from ")
            .e(f"c{i}.malware.example.com", "domain")
        )
        text, ents = b.done()
        rows.append({"text": text, "entities": ents})

        b = (
            Line()
            .e("sshd", "process")
            .t(f"[{pid}]: Connection from ")
            .e(pick(IPS, i + 4), "ip")
            .t(" port ")
            .e(pick(PORTS, i + 4), "port")
        )
        text, ents = b.done()
        rows.append({"text": text, "entities": ents})
    return rows


def d3() -> list[dict]:
    rows = [
        {"text": "Apache/2.4.49 (Unix) configured -- resuming normal operations", "product_id": "apache_http_server", "version": "2.4.49"},
        {"text": "httpd: Apache HTTP Server 2.4.49 started", "product_id": "apache_http_server", "version": "2.4.49"},
        {"text": "OpenSSH_7.6 Ubuntu-4ubuntu0.3", "product_id": "openssh", "version": "7.6"},
        {"text": "sshd[1]: Server listening. OpenSSH_7.6", "product_id": "openssh", "version": "7.6"},
        {"text": "OpenSSL 1.0.1f server banner detected", "product_id": "openssl", "version": "1.0.1f"},
        {"text": "nginx/1.4.0 running on host web01", "product_id": "nginx", "version": "1.4.0"},
        {"text": "sudo: root : COMMAND=/bin/bash version 1.8.31", "product_id": "sudo", "version": "1.8.31"},
        {"text": "log4j-2.14.1 JNDI lookup", "product_id": "log4j", "version": "2.14.1"},
        {"text": "php-5.4.1 cgi started", "product_id": "php", "version": "5.4.1"},
        {"text": "Tomcat/8.0.32 started", "product_id": "tomcat", "version": "8.0.32"},
        {"text": "cron[8]: (root) CMD (/usr/lib/sysstat/sa1)", "product_id": None, "version": None},
        {"text": "rsyslogd: start", "product_id": None, "version": None},
        {"text": "GNU Bash 4.3 --version", "product_id": "bash", "version": "4.3"},
        {"text": "samba smbd 4.6.3 running", "product_id": "samba", "version": "4.6.3"},
        {"text": "redis 6.0.16 running", "product_id": "redis", "version": "6.0.16"},
        {"text": "pkexec 0.105 from polkit", "product_id": "polkit", "version": "0.105"},
        {"text": "libssh 0.8.3 server", "product_id": "libssh", "version": "0.8.3"},
        {"text": "WordPress 5.0.0 running", "product_id": "wordpress", "version": "5.0.0"},
        {"text": "vsftpd 2.3.2 running", "product_id": "vsftpd", "version": "2.3.2"},
        {"text": "named BIND 9.10.4", "product_id": "bind", "version": "9.10.4"},
        {"text": "Python 3.8.6 running", "product_id": "python", "version": "3.8.6"},
        {"text": "Linux kernel 5.16.10", "product_id": "linux_kernel", "version": "5.16.10"},
        {"text": "MySQL 5.5.23 server version", "product_id": "mysql", "version": "5.5.23"},
        {"text": "curl 7.68.0 banner", "product_id": "curl", "version": "7.68.0"},
        {"text": "Apache/2.4.50 configured", "product_id": "apache_http_server", "version": "2.4.50"},
        {"text": "nginx/1.18.0 running", "product_id": "nginx", "version": "1.18.0"},
        {"text": "OpenSSH_7.7", "product_id": "openssh", "version": "7.7"},
        {"text": "Tomcat/9.0.30 Ghostcat", "product_id": "tomcat", "version": "9.0.30"},
        {"text": "php-7.2.23 fpm", "product_id": "php", "version": "7.2.23"},
        {"text": "log4j2-2.14.1", "product_id": "log4j", "version": "2.14.1"},
        {"text": "OpenSSL 1.0.1 heartbeat", "product_id": "openssl", "version": "1.0.1"},
        {"text": "postgresql 13 listening", "product_id": "postgresql", "version": None},
        {"text": "openjdk running", "product_id": "openjdk", "version": None},
        {"text": "anacron: Job cron.daily terminated", "product_id": None, "version": None},
        {"text": "irqbalance: Balancing CPU 0", "product_id": None, "version": None},
        {"text": "dhclient: DHCPACK from 10.0.0.1", "product_id": None, "version": None},
    ]
    extra = []
    versions = {
        "apache_http_server": ["2.4.49", "2.4.50"],
        "openssh": ["7.6", "7.7", "9.2"],
        "openssl": ["1.0.1f", "1.0.1"],
        "nginx": ["1.4.0", "1.18.0"],
        "sudo": ["1.8.31", "1.9.5"],
        "log4j": ["2.14.1"],
        "php": ["5.4.1", "7.2.23"],
        "tomcat": ["8.0.32", "9.0.30"],
        "bash": ["4.3", "4.2"],
        "samba": ["4.6.3"],
        "redis": ["6.0.16"],
        "polkit": ["0.105"],
        "libssh": ["0.8.3"],
        "wordpress": ["5.0.0", "4.9.8"],
        "vsftpd": ["2.3.2"],
        "bind": ["9.10.4"],
        "python": ["3.8.6", "3.9.1"],
        "linux_kernel": ["5.16.10", "4.8.2"],
        "mysql": ["5.5.23"],
    }
    names = {
        "apache_http_server": ["Apache", "httpd", "Apache HTTP Server"],
        "openssh": ["OpenSSH", "sshd"],
        "openssl": ["OpenSSL"],
        "nginx": ["nginx"],
        "sudo": ["sudo"],
        "log4j": ["log4j", "log4j2"],
        "php": ["php", "php-fpm"],
        "tomcat": ["Tomcat"],
        "bash": ["Bash", "GNU Bash"],
        "samba": ["samba", "smbd"],
        "redis": ["redis"],
        "polkit": ["polkit", "pkexec"],
        "libssh": ["libssh"],
        "wordpress": ["WordPress"],
        "vsftpd": ["vsftpd"],
        "bind": ["BIND", "named"],
        "python": ["Python"],
        "linux_kernel": ["Linux kernel"],
        "mysql": ["MySQL", "mysqld"],
    }
    i = 0
    for pid, vers in versions.items():
        for ver in vers:
            for name in names[pid]:
                extra.append(
                    {
                        "text": f"{name} {ver} banner on host web{i % 9}",
                        "product_id": pid,
                        "version": ver,
                    }
                )
                i += 1
    rows.extend(extra)
    for i in range(20):
        rows.append(
            {
                "text": f"cron[{pick(PIDS, i)}]: ({pick(USERS, i)}) CMD (/usr/lib/sysstat/sa{i})",
                "product_id": None,
                "version": None,
            }
        )
    return rows


def d4() -> list[dict]:
    return [
        {"text": "Apache/2.4.49 (Unix) OpenSSL/1.1.1 configured -- resuming normal operations", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-41773", "CVE-2021-42013"]},
        {"text": "httpd: Apache HTTP Server 2.4.49 path traversal in logs", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-41773", "CVE-2021-42013"]},
        {"text": "Apache/2.4.50 (Unix) configured -- resuming normal operations", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-42013"]},
        {"text": "OpenSSH_7.6 Ubuntu-4ubuntu0.3, OpenSSL 1.0.2g", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2018-15473"]},
        {"text": "sshd[1]: Server listening. OpenSSH_7.6", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2018-15473"]},
        {"text": "OpenSSH_7.7 server listening", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2018-15473"]},
        {"text": "OpenSSL 1.0.1f server banner detected heartbeat", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2014-0160"]},
        {"text": "OpenSSL 1.0.1 server banner detected", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2014-0160"]},
        {"text": "nginx/1.4.0 running on host web01", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2013-2028"]},
        {"text": "nginx/1.18.0 running on host web02", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-23017"]},
        {"text": "sudo 1.8.31 heap overflow sudoedit", "event_type": "PRIVILEGE_ESCALATION", "relevant_cves": ["CVE-2021-3156"]},
        {"text": "sudo: bob : COMMAND=/bin/bash version 1.8.31", "event_type": "PRIVILEGE_ESCALATION", "relevant_cves": ["CVE-2021-3156"]},
        {"text": "log4j-2.14.1 JNDI ldap lookup", "event_type": "SERVICE_ERROR", "relevant_cves": ["CVE-2021-44228"]},
        {"text": "log4j2 2.14.1 detected", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-44228"]},
        {"text": "php-5.4.1 cgi query string", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2012-1823"]},
        {"text": "php-7.2.23 cgi query string", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2019-11043"]},
        {"text": "Tomcat/8.0.32 init script", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2016-1240"]},
        {"text": "Tomcat/9.0.30 AJP Ghostcat", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2020-1938"]},
        {"text": "GNU Bash 4.3 environment function", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2014-6271"]},
        {"text": "bash 4.2 shellshock", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2014-6271"]},
        {"text": "samba smbd 4.6.3 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2017-7494"]},
        {"text": "samba 4.6.3 is running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2017-7494"]},
        {"text": "redis 6.0.16 Lua sandbox", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2022-0543"]},
        {"text": "redis-server 6.0.16 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2022-0543"]},
        {"text": "pkexec 0.105 polkit privilege", "event_type": "PRIVILEGE_ESCALATION", "relevant_cves": ["CVE-2021-4034"]},
        {"text": "polkit 0.105 pkexec", "event_type": "PRIVILEGE_ESCALATION", "relevant_cves": ["CVE-2021-4034"]},
        {"text": "Linux kernel 5.16.10 dirty pipe", "event_type": "PRIVILEGE_ESCALATION", "relevant_cves": ["CVE-2022-0847"]},
        {"text": "Linux kernel 4.8.2 dirty cow", "event_type": "PRIVILEGE_ESCALATION", "relevant_cves": ["CVE-2016-5195"]},
        {"text": "MySQL 5.5.23 server version", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2012-2122"]},
        {"text": "mysqld 5.5.23 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2012-2122"]},
        {"text": "BIND 9.10.4 named banner", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2016-2776"]},
        {"text": "named BIND 9.10.4", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2016-2776"]},
        {"text": "libssh 0.8.3 server banner", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2018-10933"]},
        {"text": "libssh 0.7.5 authentication", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2018-10933"]},
        {"text": "WordPress 5.0.0 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2019-8942"]},
        {"text": "WordPress 4.9.8 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2019-8942"]},
        {"text": "Python 3.8.6 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-3177"]},
        {"text": "Python 3.9.1 ctypes", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-3177"]},
        {"text": "vsftpd 2.3.2 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2011-0762"]},
        {"text": "vsftpd 2.2.2 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2011-0762"]},
        {"text": "httpd: Apache HTTP Server 2.4.49 started", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-41773", "CVE-2021-42013"]},
        {"text": "OpenSSH_7.6 Ubuntu-4ubuntu0.3", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2018-15473"]},
        {"text": "nginx/1.3.9 running on host edge01", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2013-2028"]},
        {"text": "sudo 1.9.5 sudoedit", "event_type": "PRIVILEGE_ESCALATION", "relevant_cves": ["CVE-2021-3156"]},
        {"text": "log4j-2.14.1 JNDI ldap://evil.example.com/a", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-44228"]},
        {"text": "php-5.4.1 cgi started", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2012-1823"]},
        {"text": "Tomcat/8.0.32 started", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2016-1240"]},
        {"text": "OpenSSL 1.0.1f heartbeat TLS", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2014-0160"]},
        {"text": "Apache/2.4.49 configured", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-41773", "CVE-2021-42013"]},
        {"text": "nginx/1.4.0 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2013-2028"]},
        {"text": "bash 4.3 GNU Bash", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2014-6271"]},
        {"text": "redis 5.0.14 running", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2022-0543"]},
        {"text": "Linux kernel 5.10.102", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2022-0847"]},
        {"text": "MySQL 5.1.61 server version", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2012-2122"]},
        {"text": "WordPress 5.0.0 crop-image", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2019-8942"]},
        {"text": "libssh 0.8.3 SSH2_MSG_USERAUTH_SUCCESS", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2018-10933"]},
        {"text": "polkit pkexec 0.117", "event_type": "PRIVILEGE_ESCALATION", "relevant_cves": ["CVE-2021-4034"]},
        {"text": "samba 4.5.9 smbd", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2017-7494"]},
        {"text": "Python 3.8.6 ctypes overflow", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2021-3177"]},
        {"text": "vsftpd 2.3.2 ftp banner", "event_type": "SOFTWARE_BANNER", "relevant_cves": ["CVE-2011-0762"]},
    ]


def d5() -> list[dict]:
    rows = []
    for row in d4()[:40]:
        rows.append(
            {
                "text": row["text"],
                "event_type": row["event_type"],
                "relevant_cves": row["relevant_cves"],
            }
        )
    return rows


def main() -> None:
    import argparse
    import subprocess
    import sys

    parser = argparse.ArgumentParser(description="Generate D1–D5 template seed corpora")
    parser.add_argument("--validate-real", action="store_true", help="Validate real/ corpora offsets")
    args = parser.parse_args()

    if args.validate_real:
        script = ROOT / "scripts" / "build_real_validation.py"
        rc = subprocess.call([sys.executable, str(script), "--validate-real"])
        raise SystemExit(rc)

    OUT.mkdir(parents=True, exist_ok=True)
    dump("d1_normalization.jsonl", d1())
    dump("d2_ner.jsonl", d2())
    dump("d3_linking.jsonl", d3())
    dump("d4_ranking.jsonl", d4())
    dump("d5_faithfulness.jsonl", d5())


if __name__ == "__main__":
    main()
