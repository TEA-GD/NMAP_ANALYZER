"""Weekly Windows TCP and HTTP inventory from targets.csv beside this script."""

import argparse
import csv
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import xml.etree.ElementTree as ET
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent
SCAN_ARGS = ["-n", "-Pn", "-sT", "-p-", "-sV", "--reason", "--max-rate", "50"]
SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, started_utc TEXT NOT NULL, finished_utc TEXT,
    scanner TEXT NOT NULL, nmap_args TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_scans (
    run_id INTEGER, ip TEXT, xml_file TEXT, coverage_json TEXT, error TEXT,
    PRIMARY KEY (run_id, ip)
);
CREATE TABLE IF NOT EXISTS ports (
    run_id INTEGER, ip TEXT, protocol TEXT, port INTEGER, state TEXT,
    reason TEXT, service TEXT, product TEXT, version TEXT, detection TEXT,
    PRIMARY KEY (run_id, ip, protocol, port)
);
CREATE TABLE IF NOT EXISTS urls (
    run_id INTEGER, url TEXT, hostname TEXT, requested_ip TEXT,
    connected_ip TEXT, connected_port INTEGER, http_status INTEGER,
    server_header TEXT, nginx_version TEXT, error TEXT,
    PRIMARY KEY (run_id, url, requested_ip)
);
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_targets(path):
    ips = {}
    urls = {}
    resolved = {}
    encoding = "utf-8-sig"
    with path.open("rb") as raw:
        if raw.read(2) in (b"\xff\xfe", b"\xfe\xff"):
            encoding = "utf-16"
    with path.open(encoding=encoding, newline="") as source:
        first = source.readline()
        source.seek(0)
        headerless = first.lstrip().lstrip('"').lower().startswith(("http://", "https://"))
        delimiter = ";" if ";" in first and not headerless else ","
        reader = csv.reader(source, delimiter=delimiter)
        fields = next(reader, [])
        headers = [field.strip().lower() for field in fields]
        if headerless:
            source.seek(0)
            reader = csv.reader(source)
            headers = ["url"]
        if not {"ip", "url"}.intersection(headers):
            raise ValueError("targets.csv needs a url or ip header")
        for row in reader:
            if not any(field.strip() for field in row):
                continue
            if len(row) > len(headers):
                raise ValueError(f"Too many CSV fields on line {reader.line_num}; quote URLs containing the delimiter")
            data = dict(zip(headers, row))
            ip = data.get("ip", "").strip()
            url = data.get("url", "").strip()
            try:
                if ip:
                    ip = str(ipaddress.ip_address(ip))
                    ips[ip] = None
                if not url:
                    continue
                parsed = urlsplit(url)
                if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                        or parsed.username is not None or parsed.port == 0):
                    raise ValueError("Expected a full HTTP(S) URL without embedded credentials")
                hostname = parsed.hostname
                hostname.encode("idna")
                if ip:
                    try:
                        literal = ipaddress.ip_address(hostname)
                    except ValueError:
                        literal = None
                    if literal is not None and str(literal) != ip:
                        raise ValueError("The IP column differs from the IP in the URL")
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except ValueError as exc:
                raise ValueError(f"CSV line {reader.line_num}: {exc}") from exc

            if ip:
                urls[url, ip] = (hostname, port, None)
                continue
            if hostname not in resolved:
                try:
                    addresses = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
                    resolved[hostname] = (
                        dict.fromkeys(str(ipaddress.ip_address(item[4][0])) for item in addresses),
                        None,
                    )
                except socket.gaierror as exc:
                    resolved[hostname] = ({}, f"DNS lookup failed: {exc}")
            addresses, error = resolved[hostname]
            if not addresses:
                urls[url, ""] = (hostname, port, error or "DNS returned no addresses")
            for address in addresses:
                ips[address] = None
                urls[url, address] = (hostname, port, None)

    if not ips and not urls:
        raise ValueError("targets.csv contains no targets")
    return ips, urls


def scan_ip(db, run_id, folder, ip, nmap):
    xml_file = folder / (ip.replace(":", "_").replace("%", "_") + ".xml")
    family = ["-6"] if ipaddress.ip_address(ip).version == 6 else []
    records = []
    coverage = error = None
    try:
        result = subprocess.run(
            [nmap, *family, *SCAN_ARGS, "-oX", str(xml_file), ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            text=True, errors="replace", timeout=4 * 60 * 60,
        )
        if result.returncode:
            raise ValueError(result.stderr.strip() or f"Nmap exited {result.returncode}")
        root = ET.parse(xml_file).getroot()
        finished = root.find("./runstats/finished")
        host = root.find("host")
        if finished is None or finished.get("exit") != "success" or host is None:
            raise ValueError("Nmap XML contains no completed host scan")
        coverage = json.dumps([
            {**entry.attrib, "reasons": [reason.attrib for reason in entry]}
            for entry in host.findall("./ports/extraports")
        ])
        for entry in host.findall("./ports/port"):
            state = entry.find("state")
            service = entry.find("service")
            details = service.attrib if service is not None else {}
            records.append((
                run_id, ip, entry.get("protocol"), int(entry.attrib["portid"]),
                state.get("state") if state is not None else None,
                state.get("reason") if state is not None else None,
                details.get("name"), details.get("product"),
                details.get("version"), details.get("method"),
            ))
    except (OSError, subprocess.SubprocessError, ET.ParseError, ValueError, KeyError) as exc:
        error = str(exc)

    with db:
        db.execute("INSERT INTO host_scans VALUES (?, ?, ?, ?, ?)",
                   (run_id, ip, str(xml_file), coverage, error))
        if error is None:
            db.executemany("INSERT INTO ports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", records)
    return error


def check_url(db, run_id, url, ip, hostname, port, error, curl):
    header = ""
    metadata = {}
    if error is None:
        args = [
            curl, "--disable", "--silent", "--show-error", "--globoff",
            "--noproxy", "*", "--connect-timeout", "8", "--max-time", "25",
            "--output", os.devnull, "--write-out", "%{json}\n%header{server}",
        ]
        # Literal IP URLs already specify their destination.
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            address = f"[{ip}]" if ":" in ip else ip
            args.extend(["--resolve", f"{hostname.encode('idna').decode()}:{port}:{address}"])
        try:
            result = subprocess.run(
                [*args, "--", url], capture_output=True,
                text=True, encoding="utf-8", errors="replace", timeout=35,
            )
            data, _, header = result.stdout.partition("\n")
            if result.returncode or result.stderr.strip():
                error = result.stderr.strip() or f"curl exited {result.returncode}"
            if data:
                metadata = json.loads(data)
            elif error is None:
                error = "curl produced no response metadata"
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            error = error or str(exc)

    header = header.strip()
    nginx = re.search(r"\bnginx/([^\s,;]+)", header, re.IGNORECASE)
    with db:
        db.execute("INSERT INTO urls VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
            run_id, url, hostname, ip, metadata.get("remote_ip") or None,
            metadata.get("remote_port") or None, metadata.get("http_code") or None,
            header or None, nginx.group(1) if nginx else None, error,
        ))
    return error


def executable(name, override, locations):
    for candidate in [override] if override else [shutil.which(name), *locations]:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())
    raise ValueError(f"Could not find {name}. Install it or pass its full path as a command-line option.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", type=Path, default=BASE / "targets.csv")
    parser.add_argument("--nmap", help="Full path to nmap.exe")
    parser.add_argument("--curl", help="Full path to curl.exe (7.84 or later)")
    parser.add_argument("--check-targets", action="store_true",
                        help="Read the CSV and resolve DNS without scanning ports or sending HTTP requests")
    options = parser.parse_args()

    ips, urls = load_targets(options.targets)
    dns_errors = [hostname for hostname, _, error in urls.values() if error]
    print(f"{len(ips)} IPs for Nmap, {len(urls)} URL checks, {len(dns_errors)} DNS failures", flush=True)
    if options.check_targets:
        for hostname in sorted(set(dns_errors)):
            print(f"DNS lookup failed: {hostname}")
        return int(bool(dns_errors))

    nmap = executable("nmap.exe", options.nmap, [
        Path(os.environ[key]) / "Nmap" / "nmap.exe"
        for key in ("ProgramFiles(x86)", "ProgramFiles") if key in os.environ
    ]) if ips else None
    curl = executable("curl.exe", options.curl, [
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "curl.exe",
    ]) if len(urls) > len(dns_errors) else None

    with closing(sqlite3.connect(BASE / "inventory.db")) as db:
        db.executescript(SCHEMA)
        with db:
            run_id = db.execute(
                "INSERT INTO runs (started_utc, scanner, nmap_args) VALUES (?, ?, ?)",
                (utc_now(), socket.gethostname(), json.dumps(SCAN_ARGS)),
            ).lastrowid
        folder = BASE / "scans" / str(run_id)
        folder.mkdir(parents=True, exist_ok=True)
        failures = 0

        for index, ((url, ip), (hostname, port, error)) in enumerate(urls.items(), 1):
            print(f"HTTP {index}/{len(urls)}: {hostname}:{port} ({ip or 'unresolved'})", flush=True)
            error = check_url(db, run_id, url, ip, hostname, port, error, curl)
            if error:
                failures += 1
                print(error, flush=True)
        for index, ip in enumerate(ips, 1):
            print(f"Nmap {index}/{len(ips)}: {ip}", flush=True)
            error = scan_ip(db, run_id, folder, ip, nmap)
            if error:
                failures += 1
                print(error, flush=True)
        with db:
            db.execute("UPDATE runs SET finished_utc = ? WHERE id = ?", (utc_now(), run_id))
    print(f"Run {run_id} finished with {failures} failures", flush=True)
    return int(bool(failures))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, sqlite3.Error) as error:
        raise SystemExit(str(error))
