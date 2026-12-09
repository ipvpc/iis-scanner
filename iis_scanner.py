#!/usr/bin/env python3
"""IIS Version Scanner — checks HTTP/HTTPS endpoints for Microsoft IIS versions and saves results."""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime
import http.client
import json
import re
import socket
import ssl
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

IIS_VERSION_REGEX = re.compile(r"Microsoft-IIS(?:/([\d.]+))?", re.IGNORECASE)

IIS_OS_MAP: dict[str, str] = {
    "10.0": "Windows Server 2016/2019/2022/2025 or Windows 10/11",
    "8.5": "Windows Server 2012 R2 or Windows 8.1",
    "8.0": "Windows Server 2012 or Windows 8",
    "7.5": "Windows Server 2008 R2 or Windows 7",
    "7.0": "Windows Server 2008 or Windows Vista",
    "6.0": "Windows Server 2003 or Windows XP Pro x64",
    "5.1": "Windows XP",
    "5.0": "Windows 2000",
    "4.0": "Windows NT 4.0",
}

DEFAULT_PORTS = [80, 443]
HTTPS_PORTS = {443, 8443, 4443, 9443}


@dataclass
class ScanResult:
    timestamp: str
    target: str
    host: str
    resolved_ip: str
    scheme: str
    port: int
    status_code: int | None
    is_iis: bool
    iis_version: str
    os_hint: str
    server_header: str
    x_powered_by: str
    x_aspnet_version: str
    error: str

    @property
    def endpoint(self) -> str:
        host_fmt = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host_fmt}:{self.port}"


def resolve_host(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


def parse_target(raw: str, ports: list[int]) -> list[tuple[str, str, int, str]]:
    """Return a list of (host, scheme, port, path) tuples to probe for a raw target."""
    raw = raw.strip()
    if not raw:
        return []

    if "://" in raw:
        parsed = urlparse(raw)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        if not host:
            return []
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        return [(host, scheme, port, path)]

    # Handle host:port (avoid splitting bare IPv6 addresses unless bracketed)
    if raw.startswith("[") and "]:" in raw:
        host_part, port_str = raw.rsplit(":", 1)
        host = host_part.strip("[]")
        port = int(port_str)
        scheme = "https" if port in HTTPS_PORTS else "http"
        return [(host, scheme, port, "/")]

    if raw.count(":") == 1 and not raw.startswith("["):
        host, port_str = raw.split(":", 1)
        if port_str.isdigit():
            port = int(port_str)
            scheme = "https" if port in HTTPS_PORTS else "http"
            return [(host, scheme, port, "/")]

    host = raw.strip("[]")
    probes: list[tuple[str, str, int, str]] = []
    for port in ports:
        scheme = "https" if port in HTTPS_PORTS else "http"
        probes.append((host, scheme, port, "/"))
    return probes


def _make_request(
    host: str,
    scheme: str,
    port: int,
    path: str,
    method: str,
    timeout: float,
    verify_ssl: bool,
) -> tuple[int, dict[str, str]]:
    conn: http.client.HTTPConnection
    if scheme == "https":
        context = ssl.create_default_context()
        if not verify_ssl:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    try:
        headers = {
            "Host": host if port in (80, 443) else f"{host}:{port}",
            "User-Agent": "IIS-Version-Scanner/1.0",
            "Accept": "*/*",
            "Connection": "close",
        }
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        resp.read(4096)
        resp_headers = {k.lower(): v.strip() for k, v in resp.getheaders()}
        return resp.status, resp_headers
    finally:
        conn.close()


def scan_endpoint(
    target: str,
    host: str,
    scheme: str,
    port: int,
    path: str,
    timeout: float,
    verify_ssl: bool,
) -> ScanResult:
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    resolved_ip = resolve_host(host)

    try:
        status, headers = _make_request(host, scheme, port, path, "HEAD", timeout, verify_ssl)
        if status in (405, 501) or "server" not in headers:
            try:
                status, headers = _make_request(host, scheme, port, path, "GET", timeout, verify_ssl)
            except Exception:
                pass
    except Exception as exc:
        return ScanResult(
            timestamp=timestamp,
            target=target,
            host=host,
            resolved_ip=resolved_ip,
            scheme=scheme,
            port=port,
            status_code=None,
            is_iis=False,
            iis_version="",
            os_hint="",
            server_header="",
            x_powered_by="",
            x_aspnet_version="",
            error=f"{type(exc).__name__}: {exc}",
        )

    server_header = headers.get("server", "")
    x_powered_by = headers.get("x-powered-by", "")
    x_aspnet_version = headers.get("x-aspnet-version", "")

    match = IIS_VERSION_REGEX.search(server_header)
    is_iis = match is not None
    iis_version = (match.group(1) or "unknown") if match else ""
    os_hint = IIS_OS_MAP.get(iis_version, "") if is_iis else ""

    return ScanResult(
        timestamp=timestamp,
        target=target,
        host=host,
        resolved_ip=resolved_ip,
        scheme=scheme,
        port=port,
        status_code=status,
        is_iis=is_iis,
        iis_version=iis_version,
        os_hint=os_hint,
        server_header=server_header,
        x_powered_by=x_powered_by,
        x_aspnet_version=x_aspnet_version,
        error="",
    )


def load_targets_from_file(path: Path) -> list[str]:
    targets: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        cleaned = line.strip()
        if cleaned and not cleaned.startswith("#"):
            targets.append(cleaned)
    return targets


def save_results(results: list[ScanResult], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    suffix = output_path.suffix.lower()

    if suffix == ".json":
        data = [asdict(r) for r in results]
        output_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    elif suffix == ".txt":
        lines: list[str] = []
        for r in results:
            endpoint = r.endpoint
            if r.error:
                lines.append(f"{endpoint} | IP: {r.resolved_ip or 'N/A'} | ERROR: {r.error}")
            elif r.is_iis:
                os_part = f" ({r.os_hint})" if r.os_hint else ""
                extra = f" | X-Powered-By: {r.x_powered_by}" if r.x_powered_by else ""
                lines.append(
                    f"{endpoint} | IP: {r.resolved_ip or 'N/A'} | HTTP {r.status_code} | "
                    f"IIS {r.iis_version}{os_part} | Server: {r.server_header}{extra}"
                )
            else:
                srv = r.server_header or "<hidden/none>"
                lines.append(
                    f"{endpoint} | IP: {r.resolved_ip or 'N/A'} | HTTP {r.status_code} | "
                    f"Not IIS | Server: {srv}"
                )
        output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    else:
        fieldnames = list(ScanResult.__dataclass_fields__.keys())
        with output_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for r in results:
                writer.writerow(asdict(r))


def print_summary(results: Iterable[ScanResult]) -> None:
    rows = list(results)
    if not rows:
        print("No targets scanned.")
        return

    print(f"\n{'Endpoint':<35} {'IP':<16} {'Status':<7} {'IIS Version':<12} {'Server / Error'}")
    print("-" * 100)
    for r in rows:
        endpoint = r.endpoint
        status = str(r.status_code) if r.status_code is not None else "ERR"
        iis = r.iis_version if r.is_iis else "-"
        detail = r.error if r.error else (r.server_header or "<no Server header>")
        if r.os_hint:
            detail = f"{detail} ({r.os_hint})"
        print(f"{endpoint:<35} {(r.resolved_ip or '-'):<16} {status:<7} {iis:<12} {detail}")


def parse_ports(port_str: str) -> list[int]:
    ports: list[int] = []
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue
        port = int(part)
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError(f"Invalid port: {port}")
        ports.append(port)
    return ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan IP addresses or hostnames for Microsoft IIS versions and save results to a file."
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="One or more IPs, hostnames, host:port, or URLs (e.g., 192.168.1.10 example.com)",
    )
    parser.add_argument(
        "-f",
        "--file",
        type=Path,
        help="Path to a text file with one IP/hostname per line",
    )
    parser.add_argument(
        "-p",
        "--ports",
        type=parse_ports,
        default=DEFAULT_PORTS,
        help="Comma-separated ports to scan when not specified on target (default: 80,443)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("iis_scan_results.csv"),
        help="Output file path (.csv, .json, or .txt; default: iis_scan_results.csv)",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds (default: 5.0)",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=10,
        help="Number of concurrent workers (default: 10)",
    )
    parser.add_argument(
        "--verify-ssl",
        action="store_true",
        help="Verify TLS certificates (disabled by default for internal/self-signed servers)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    raw_targets: list[str] = list(args.targets)
    if args.file:
        if not args.file.is_file():
            print(f"Error: target file not found: {args.file}", file=sys.stderr)
            return 1
        raw_targets.extend(load_targets_from_file(args.file))

    if not raw_targets:
        try:
            user_input = input("Enter IP address or hostname (comma or space separated): ").strip()
        except EOFError:
            user_input = ""
        if not user_input:
            print("No targets provided.", file=sys.stderr)
            return 1
        raw_targets = [t for t in re.split(r"[\s,]+", user_input) if t]

    jobs: list[tuple[str, str, str, int, str]] = []
    for raw in raw_targets:
        for host, scheme, port, path in parse_target(raw, args.ports):
            jobs.append((raw, host, scheme, port, path))

    if not jobs:
        print("No valid targets to scan.", file=sys.stderr)
        return 1

    results: list[ScanResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        future_map = {
            pool.submit(
                scan_endpoint, raw, host, scheme, port, path, args.timeout, args.verify_ssl
            ): idx
            for idx, (raw, host, scheme, port, path) in enumerate(jobs)
        }
        ordered: list[ScanResult | None] = [None] * len(jobs)
        for future in concurrent.futures.as_completed(future_map):
            ordered[future_map[future]] = future.result()
        results = [r for r in ordered if r is not None]

    print_summary(results)
    save_results(results, args.output)
    print(f"\nResults saved to: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
