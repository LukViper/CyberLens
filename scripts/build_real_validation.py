#!/usr/bin/env python3
"""Build and validate real-log validation corpora under data/datasets/real/."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "data" / "datasets" / "real"
META = {"source": "real", "split": "validation"}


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


def _row(**kwargs) -> dict:
    return {**META, **kwargs}


def build_d1() -> list[dict]:
    rows = [
        _row(text="Aug 11 13:21 sshd[1245]: Failed password for admin from 192.168.1.10 port 55231", event_type="AUTHENTICATION_FAILURE"),
        _row(text="Feb  3 09:14:02 host sshd[8821]: Failed password for invalid user scanner from 203.0.113.44 port 42111 ssh2", event_type="AUTHENTICATION_FAILURE"),
        _row(text="pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.0.0.8 user=root", event_type="AUTHENTICATION_FAILURE"),
        _row(text="An account failed to log on. Account Name: guest Source Network Address: 10.1.1.8", event_type="AUTHENTICATION_FAILURE"),
        _row(text="firewall: invalid credentials from 172.16.0.4", event_type="AUTHENTICATION_FAILURE"),
        _row(text="Failed login for invalid user test from 192.168.0.22 port 22 ssh2", event_type="AUTHENTICATION_FAILURE"),
        _row(text="sshd[221]: authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=10.0.0.8 user=root", event_type="AUTHENTICATION_FAILURE"),
        _row(text="Login failed: password rejected for deploy from 198.51.100.7 port 2222", event_type="AUTHENTICATION_FAILURE"),
        _row(text="Aug 11 13:22 sshd[1245]: Accepted password for admin from 192.168.1.10 port 55231 ssh2", event_type="AUTHENTICATION_SUCCESS"),
        _row(text="session opened for user ubuntu by (uid=0)", event_type="AUTHENTICATION_SUCCESS"),
        _row(text="Successful login for user alice from 10.0.0.5", event_type="AUTHENTICATION_SUCCESS"),
        _row(text="sshd[88]: Accepted publickey for deploy from 10.2.2.2 port 44112 ssh2", event_type="AUTHENTICATION_SUCCESS"),
        _row(text="logon success Account Name: jdoe", event_type="AUTHENTICATION_SUCCESS"),
        _row(text="authentication succeeded for operator from 192.0.2.15 port 22", event_type="AUTHENTICATION_SUCCESS"),
        _row(text="sudo: root : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/bash", event_type="PRIVILEGE_ESCALATION"),
        _row(text="sudo: pam_unix(sudo:session): session opened for user root", event_type="PRIVILEGE_ESCALATION"),
        _row(text="Possible privilege escalation via setuid binary /usr/bin/sudo", event_type="PRIVILEGE_ESCALATION"),
        _row(text="pkexec[4100]: privilege escalation attempt by alice", event_type="PRIVILEGE_ESCALATION"),
        _row(text="user bob attempted sudo without a password", event_type="PRIVILEGE_ESCALATION"),
        _row(text="sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/id", event_type="PRIVILEGE_ESCALATION"),
        _row(text="systemd[1]: Started Session 12 of user www-data", event_type="PROCESS_CREATION"),
        _row(text="audit: process created pid=441 cmd=/usr/sbin/sshd", event_type="PROCESS_CREATION"),
        _row(text="execve(/bin/bash) spawned by uid=0", event_type="PROCESS_CREATION"),
        _row(text="new process pid=882 cmd=/usr/sbin/nginx user=www-data", event_type="PROCESS_CREATION"),
        _row(text="sshd[99]: Connection from 203.0.113.10 port 54012 on 192.168.1.20 port 22", event_type="NETWORK_CONNECTION"),
        _row(text="kernel: firewall ACCEPT IN=eth0 SRC=10.0.0.9 DST=10.0.0.2 DST PORT 443", event_type="NETWORK_CONNECTION"),
        _row(text="nginx: accepted connection from 198.51.100.7", event_type="NETWORK_CONNECTION"),
        _row(text="connect to 192.0.2.15 port 3306 mysql", event_type="NETWORK_CONNECTION"),
        _row(text="incoming connection from 10.8.0.3 port 8443", event_type="NETWORK_CONNECTION"),
        _row(text="httpd[12]: AH00016: Configuration error: couldn't start", event_type="SERVICE_ERROR"),
        _row(text="kernel: BUG: unable to handle kernel NULL pointer dereference", event_type="SERVICE_ERROR"),
        _row(text="mysqld: fatal error: table crash", event_type="SERVICE_ERROR"),
        _row(text="php-fpm: segfault at 0 ip 00007f", event_type="SERVICE_ERROR"),
        _row(text="Apache/2.4.49 (Unix) OpenSSL/1.1.1 configured -- resuming normal operations", event_type="SOFTWARE_BANNER"),
        _row(text="sshd[1]: Server listening on 0.0.0.0 port 22. OpenSSH_7.6", event_type="SOFTWARE_BANNER"),
        _row(text="nginx/1.4.0 running on host web01", event_type="SOFTWARE_BANNER"),
        _row(text="OpenSSL 1.0.1f server banner detected", event_type="SOFTWARE_BANNER"),
        _row(text="httpd: Apache HTTP Server 2.4.49 started", event_type="SOFTWARE_BANNER"),
        _row(text="log4j-2.14.1 JNDI ldap://evil.example.com/a", event_type="SOFTWARE_BANNER"),
        _row(text="cron[8]: (root) CMD (/usr/lib/sysstat/sa1)", event_type="UNRESOLVED"),
        _row(text="rsyslogd: [origin] rsyslogd is online", event_type="UNRESOLVED"),
        _row(text="DHCPREQUEST on eth0 to 192.168.1.1", event_type="UNRESOLVED"),
        _row(text="dbus[1]: [system] Reloaded /etc/dbus-1/system.d", event_type="UNRESOLVED"),
    ]
    return rows


def build_d2() -> list[dict]:
    specs = [
        (Line().e("Aug 11 13:21", "timestamp").t(" sshd[").t("1245").t("]: Failed password for ").e("admin", "username").t(" from ").e("192.168.1.10", "ip").t(" port ").e("55231", "port"), None),
        (Line().t("Accepted password for ").e("ubuntu", "username").t(" from ").e("10.0.0.8", "ip").t(" port ").e("22", "port").t(" ssh2"), None),
        (Line().e("Apache", "software").t("/").e("2.4.49", "version").t(" (").e("Unix", "os").t(") ").e("OpenSSL", "software").t("/").e("1.1.1", "version").t(" configured"), [["Apache", "2.4.49"], ["OpenSSL", "1.1.1"]]),
        (Line().e("nginx", "software").t("/").e("1.4.0", "version").t(" running on host web01"), [["nginx", "1.4.0"]]),
        (Line().e("OpenSSH", "software").t("_").e("7.6", "version").t(" ").e("Ubuntu", "os").t("-4ubuntu0.3, ").e("OpenSSL", "software").t(" ").e("1.0.2g", "version"), [["OpenSSH", "7.6"], ["OpenSSL", "1.0.2g"]]),
        (Line().t("sudo: ").e("bob", "username").t(" : TTY=pts/0 ; USER=").e("root", "username").t(" ; COMMAND=").e("/bin/bash", "file"), None),
        (Line().t("download ").e("payload.exe", "file").t(" from ").e("cdn.malware.example.com", "domain"), None),
        (Line().e("sshd", "process").t("[99]: Connection from ").e("203.0.113.10", "ip").t(" port ").e("54012", "port"), None),
        (Line().e("php", "software").t("-").e("5.4.1", "version").t(" cgi query from ").e("10.1.1.1", "ip"), [["php", "5.4.1"]]),
        (Line().e("log4j", "software").t("-").e("2.14.1", "version").t(" detected in /opt/app/lib/log4j-core.jar"), [["log4j", "2.14.1"]]),
        (Line().e("Tomcat", "software").t("/").e("9.0.30", "version").t(" AJP connector enabled"), [["Tomcat", "9.0.30"]]),
        (Line().e("redis", "software").t(" ").e("6.0.16", "version").t(" running"), [["redis", "6.0.16"]]),
        (Line().e("GNU Bash", "software").t(" ").e("4.3", "version").t(" environment function"), [["GNU Bash", "4.3"]]),
        (Line().e("Linux kernel", "software").t(" ").e("5.16.10", "version"), [["Linux kernel", "5.16.10"]]),
        (Line().e("samba", "software").t(" smbd ").e("4.6.3", "version").t(" running"), [["samba", "4.6.3"]]),
        (Line().t("Mar  5 08:02:11 web01 ").e("httpd", "process").t("[4421]: server reached MaxRequestWorkers"), None),
        (Line().t("connect to ").e("192.0.2.15", "ip").t(" port ").e("3306", "port").t(" mysql"), None),
        (Line().e("OpenSSL", "software").t(" ").e("1.0.1f", "version").t(" server banner detected"), [["OpenSSL", "1.0.1f"]]),
        (Line().t("pkexec[").t("4100").t("]: privilege escalation attempt by ").e("alice", "username"), None),
        (Line().e("MySQL", "software").t(" ").e("5.5.23", "version").t(" server version"), [["MySQL", "5.5.23"]]),
        (Line().e("WordPress", "software").t(" ").e("5.0.0", "version").t(" running"), [["WordPress", "5.0.0"]]),
        (Line().e("libssh", "software").t(" ").e("0.8.3", "version").t(" server banner"), [["libssh", "0.8.3"]]),
        (Line().e("polkit", "software").t(" pkexec ").e("0.105", "version"), [["polkit", "0.105"]]),
        (Line().e("BIND", "software").t(" ").e("9.10.4", "version").t(" named banner"), [["BIND", "9.10.4"]]),
        (Line().e("Python", "software").t(" ").e("3.8.6", "version").t(" ctypes overflow"), [["Python", "3.8.6"]]),
        (Line().e("vsftpd", "software").t(" ").e("2.3.2", "version").t(" ftp banner"), [["vsftpd", "2.3.2"]]),
        (Line().e("Apache", "software").t("/").e("2.4.50", "version").t(" (").e("Linux", "os").t(") configured"), [["Apache", "2.4.50"]]),
        (Line().e("nginx", "software").t("/").e("1.18.0", "version").t(" on ").e("192.0.2.10", "ip"), [["nginx", "1.18.0"]]),
        (Line().e("OpenSSH", "software").t("_").e("7.7", "version").t(" server listening"), [["OpenSSH", "7.7"]]),
        (Line().e("sudo", "software").t(" ").e("1.8.31", "version").t(" heap overflow sudoedit"), [["sudo", "1.8.31"]]),
        (Line().t("Feb 14 22:01:03 host ").e("sshd", "process").t("[5512]: Accepted publickey for ").e("deploy", "username").t(" from ").e("10.2.2.2", "ip"), None),
        (Line().t("kernel: firewall ACCEPT IN=eth0 SRC=").e("10.0.0.9", "ip").t(" DST=10.0.0.2 DST PORT ").e("443", "port"), None),
        (Line().e("php", "software").t("-").e("7.2.23", "version").t(" fpm query"), [["php", "7.2.23"]]),
        (Line().e("Tomcat", "software").t("/").e("8.0.32", "version").t(" init script"), [["Tomcat", "8.0.32"]]),
        (Line().t("2024-06-01T14:22:11 host sshd[991]: Failed password for ").e("root", "username").t(" from ").e("10.9.9.9", "ip"), None),
        (Line().e("log4j2", "software").t(" ").e("2.14.1", "version").t(" JNDI lookup"), [["log4j2", "2.14.1"]]),
        (Line().t("httpd: ").e("Apache", "software").t(" HTTP Server ").e("2.4.49", "version").t(" started"), [["Apache", "2.4.49"]]),
        (Line().e("samba", "software").t(" ").e("4.5.9", "version").t(" smbd"), [["samba", "4.5.9"]]),
        (Line().t("mysqld: fatal error on host db01 from ").e("10.3.3.3", "ip"), None),
        (Line().e("curl", "software").t(" ").e("7.68.0", "version").t(" banner"), [["curl", "7.68.0"]]),
    ]
    rows = []
    for spec, pv in specs:
        text, ents = spec.done()
        row = _row(text=text, entities=ents)
        if pv:
            row["product_version"] = pv
        rows.append(row)
    return rows


def build_d3() -> list[dict]:
    rows = [
        _row(text="Apache/2.4.49 (Unix) configured -- resuming normal operations", product_id="apache_http_server", version="2.4.49"),
        _row(text="httpd: Apache HTTP Server 2.4.49 started", product_id="apache_http_server", version="2.4.49"),
        _row(text="Apache/2.4.50 (Linux) configured", product_id="apache_http_server", version="2.4.50"),
        _row(text="OpenSSH_7.6 Ubuntu-4ubuntu0.3", product_id="openssh", version="7.6"),
        _row(text="sshd[1]: Server listening. OpenSSH_7.6", product_id="openssh", version="7.6"),
        _row(text="OpenSSH_7.7 server listening", product_id="openssh", version="7.7"),
        _row(text="OpenSSL 1.0.1f server banner detected", product_id="openssl", version="1.0.1f"),
        _row(text="OpenSSL 1.0.1 server banner detected", product_id="openssl", version="1.0.1"),
        _row(text="nginx/1.4.0 running on host web01", product_id="nginx", version="1.4.0"),
        _row(text="nginx/1.18.0 on 192.0.2.10", product_id="nginx", version="1.18.0"),
        _row(text="sudo: root : COMMAND=/bin/bash version 1.8.31", product_id="sudo", version="1.8.31"),
        _row(text="sudo 1.8.31 heap overflow sudoedit", product_id="sudo", version="1.8.31"),
        _row(text="log4j-2.14.1 JNDI lookup", product_id="log4j", version="2.14.1"),
        _row(text="log4j2 2.14.1 JNDI lookup", product_id="log4j", version="2.14.1"),
        _row(text="php-5.4.1 cgi started", product_id="php", version="5.4.1"),
        _row(text="php-7.2.23 fpm query", product_id="php", version="7.2.23"),
        _row(text="Tomcat/8.0.32 started", product_id="tomcat", version="8.0.32"),
        _row(text="Tomcat/9.0.30 AJP connector enabled", product_id="tomcat", version="9.0.30"),
        _row(text="GNU Bash 4.3 environment function", product_id="bash", version="4.3"),
        _row(text="samba smbd 4.6.3 running", product_id="samba", version="4.6.3"),
        _row(text="redis 6.0.16 running", product_id="redis", version="6.0.16"),
        _row(text="pkexec 0.105 polkit privilege", product_id="polkit", version="0.105"),
        _row(text="libssh 0.8.3 server banner", product_id="libssh", version="0.8.3"),
        _row(text="WordPress 5.0.0 running", product_id="wordpress", version="5.0.0"),
        _row(text="Linux kernel 5.16.10", product_id="linux_kernel", version="5.16.10"),
        _row(text="cron[8]: (root) CMD (/usr/lib/sysstat/sa1)", product_id=None, version=None),
        _row(text="rsyslogd: [origin] rsyslogd is online", product_id=None, version=None),
        _row(text="DHCPREQUEST on eth0 to 192.168.1.1", product_id=None, version=None),
    ]
    return rows


def build_d4() -> list[dict]:
    rows = [
        _row(text="Apache/2.4.49 (Unix) OpenSSL/1.1.1 configured -- resuming normal operations", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2021-41773", "CVE-2021-42013"]),
        _row(text="httpd: Apache HTTP Server 2.4.49 path traversal in logs", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2021-41773", "CVE-2021-42013"]),
        _row(text="Apache/2.4.50 (Linux) configured", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2021-42013"]),
        _row(text="OpenSSH_7.6 Ubuntu-4ubuntu0.3", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2018-15473"]),
        _row(text="OpenSSH_7.7 server listening", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2018-15473"]),
        _row(text="OpenSSL 1.0.1f server banner detected heartbeat", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2014-0160"]),
        _row(text="nginx/1.4.0 running on host web01", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2013-2028"]),
        _row(text="nginx/1.18.0 on 192.0.2.10", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2021-23017"]),
        _row(text="sudo 1.8.31 heap overflow sudoedit", event_type="PRIVILEGE_ESCALATION", relevant_cves=["CVE-2021-3156"]),
        _row(text="log4j-2.14.1 JNDI ldap lookup", event_type="SERVICE_ERROR", relevant_cves=["CVE-2021-44228"]),
        _row(text="php-5.4.1 cgi query string", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2012-1823"]),
        _row(text="php-7.2.23 fpm query", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2019-11043"]),
        _row(text="Tomcat/8.0.32 init script", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2016-1240"]),
        _row(text="Tomcat/9.0.30 AJP Ghostcat", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2020-1938"]),
        _row(text="GNU Bash 4.3 environment function", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2014-6271"]),
        _row(text="samba smbd 4.6.3 running", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2017-7494"]),
        _row(text="redis 6.0.16 running", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2022-0543"]),
        _row(text="pkexec 0.105 polkit privilege", event_type="PRIVILEGE_ESCALATION", relevant_cves=["CVE-2021-4034"]),
        _row(text="Linux kernel 5.16.10 dirty pipe", event_type="PRIVILEGE_ESCALATION", relevant_cves=["CVE-2022-0847"]),
        _row(text="MySQL 5.5.23 server version", event_type="SOFTWARE_BANNER", relevant_cves=["CVE-2012-2122"]),
    ]
    return rows


def build_d5() -> list[dict]:
    rows = []
    for r in build_d4():
        rows.append(
            _row(
                text=r["text"],
                event_type=r["event_type"],
                relevant_cves=r["relevant_cves"],
                faithful=True,
                unsupported=[],
            )
        )
    # Adversarial faithfulness cases (explanation must not cite these if not ranked)
    rows.append(
        _row(
            text="cron[8]: (root) CMD (/usr/lib/sysstat/sa1)",
            event_type="UNRESOLVED",
            relevant_cves=[],
            faithful=True,
            unsupported=["CVE-2021-44228"],
        )
    )
    return rows


def dump(name: str, rows: list[dict]) -> None:
    REAL.mkdir(parents=True, exist_ok=True)
    path = REAL / name
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    print(f"wrote {path.name}: {len(rows)}")


def validate_real(data_dir: Path | None = None) -> list[str]:
    root = data_dir or ROOT / "data"
    errors: list[str] = []
    products = {p["product_id"] for p in json.loads((root / "products.json").read_text())}
    cves = {c["cve_id"] for c in json.loads((root / "cve_store.json").read_text())}
    event_types = {
        "AUTHENTICATION_FAILURE", "AUTHENTICATION_SUCCESS", "PRIVILEGE_ESCALATION",
        "PROCESS_CREATION", "NETWORK_CONNECTION", "SERVICE_ERROR", "SOFTWARE_BANNER", "UNRESOLVED",
    }
    real_dir = root / "datasets" / "real"
    if not real_dir.exists():
        return ["missing data/datasets/real/"]
    for path in sorted(real_dir.glob("*.jsonl")):
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("source") != "real":
                errors.append(f"{path.name}:{i} missing source=real")
            if row.get("split") != "validation":
                errors.append(f"{path.name}:{i} split must be validation")
            text = row.get("text", "")
            for ent in row.get("entities", []):
                sl = text[ent["start"] : ent["end"]]
                if sl != ent["text"]:
                    errors.append(f"{path.name}:{i} offset mismatch {ent!r} got {sl!r}")
            if "event_type" in row and row["event_type"] not in event_types:
                errors.append(f"{path.name}:{i} bad event_type")
            pid = row.get("product_id")
            if pid is not None and pid not in products:
                errors.append(f"{path.name}:{i} unknown product_id {pid}")
            for cid in row.get("relevant_cves", []):
                if cid not in cves:
                    errors.append(f"{path.name}:{i} unknown cve {cid}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-real", action="store_true")
    parser.add_argument("--validate-real", action="store_true")
    args = parser.parse_args()
    if args.build_real:
        dump("d1_normalization.jsonl", build_d1())
        dump("d2_ner.jsonl", build_d2())
        dump("d3_linking.jsonl", build_d3())
        dump("d4_ranking.jsonl", build_d4())
        dump("d5_faithfulness.jsonl", build_d5())
    if args.validate_real or args.build_real:
        errs = validate_real()
        if errs:
            for e in errs:
                print("ERROR:", e, file=sys.stderr)
            return 1
        print("validation OK")
    if not args.build_real and not args.validate_real:
        parser.print_help()
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
