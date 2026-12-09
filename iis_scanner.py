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
HTTPAPI_REGEX = re.compile(r"Microsoft-HTTPAPI(?:/([\d.]+))?", re.IGNORECASE)
H3_ALTSVC_REGEX = re.compile(r"\bh3(?:-\d+)?=", re.IGNORECASE)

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
    http2_enabled: bool
    http3_advertised: bool
    iis2bleed_status: str
    iis2bleed_note: str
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


def _probe_http2_alpn(host: str, port: int, timeout: float, verify_ssl: bool) -> bool:
    """Passively check whether an HTTPS endpoint negotiates HTTP/2 (h2) via TLS ALPN."""
    context = ssl.create_default_context()
    if not verify_ssl:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2", "http/1.1"])
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.selected_alpn_protocol() == "h2"
    except Exception:
        return False


def assess_iis2bleed(
    is_iis: bool,
    uses_httpsys: bool,
    server_header: str,
    x_powered_by: str,
    x_aspnet_version: str,
    scheme: str,
    http2_enabled: bool,
    http3_advertised: bool,
) -> tuple[str, str]:
    """Passive exposure assessment for CVE-2026-145705 (IIS2Bleed) without triggering the flaw."""
    aspnet_detected = bool(x_aspnet_version) or ("asp.net" in x_powered_by.lower())
    h2_or_h3 = http2_enabled or http3_advertised

    if uses_httpsys:
        if h2_or_h3:
            protos = "/".join(
                p for p, enabled in (("HTTP/2", http2_enabled), ("HTTP/3", http3_advertised)) if enabled
            )
            aspnet_note = "; ASP.NET detected (elevated RCE risk if unpatched)" if aspnet_detected else ""
            return (
                "POTENTIALLY_EXPOSED",
                f"IIS/HTTP.sys with {protos} enabled{aspnet_note}; verify Dec 2026 Windows update "
                f"(CVE-2026-145705) is installed or disable HTTP/2 & HTTP/3",
            )
        if scheme == "http":
            return (
                "MITIGATED_HTTP1_ONLY",
                "HTTP/1.1 only on this port; check HTTPS port for HTTP/2/3 and verify Dec 2026 patch (CVE-2026-145705)",
            )
        return (
            "MITIGATED_HTTP1_ONLY",
            "HTTP/2 and HTTP/3 not offered on this endpoint; still verify Dec 2026 patch (CVE-2026-145705)",
        )

    if not server_header and h2_or_h3:
        return (
            "UNKNOWN_SERVER_HEADER",
            "HTTP/2 or HTTP/3 enabled but Server header is hidden; verify on host if running IIS/HTTP.sys",
        )

    return ("NOT_APPLICABLE", "Not identified as IIS/HTTP.sys")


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
            http2_enabled=False,
            http3_advertised=False,
            iis2bleed_status="",
            iis2bleed_note="",
            error=f"{type(exc).__name__}: {exc}",
        )

    server_header = headers.get("server", "")
    x_powered_by = headers.get("x-powered-by", "")
    x_aspnet_version = headers.get("x-aspnet-version", "")
    alt_svc = headers.get("alt-svc", "")

    match = IIS_VERSION_REGEX.search(server_header)
    is_iis = match is not None
    uses_httpsys = is_iis or (HTTPAPI_REGEX.search(server_header) is not None)
    iis_version = (match.group(1) or "unknown") if match else ""
    os_hint = IIS_OS_MAP.get(iis_version, "") if is_iis else ""

    http2_enabled = _probe_http2_alpn(host, port, timeout, verify_ssl) if scheme == "https" else False
    http3_advertised = H3_ALTSVC_REGEX.search(alt_svc) is not None
    iis2bleed_status, iis2bleed_note = assess_iis2bleed(
        is_iis=is_iis,
        uses_httpsys=uses_httpsys,
        server_header=server_header,
        x_powered_by=x_powered_by,
        x_aspnet_version=x_aspnet_version,
        scheme=scheme,
        http2_enabled=http2_enabled,
        http3_advertised=http3_advertised,
    )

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
        http2_enabled=http2_enabled,
        http3_advertised=http3_advertised,
        iis2bleed_status=iis2bleed_status,
        iis2bleed_note=iis2bleed_note,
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
                    f"IIS {r.iis_version}{os_part} | Server: {r.server_header}{extra} | "
                    f"H2:{r.http2_enabled} H3:{r.http3_advertised} | "
                    f"IIS2Bleed: {r.iis2bleed_status} ({r.iis2bleed_note})"
                )
            else:
                srv = r.server_header or "<hidden/none>"
                lines.append(
                    f"{endpoint} | IP: {r.resolved_ip or 'N/A'} | HTTP {r.status_code} | "
                    f"Not IIS | Server: {srv} | H2:{r.http2_enabled} H3:{r.http3_advertised} | "
                    f"IIS2Bleed: {r.iis2bleed_status}"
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

    print(
        f"\n{'Endpoint':<30} {'IP':<16} {'Status':<7} {'IIS':<8} "
        f"{'H2/H3':<7} {'IIS2Bleed (CVE-2026-145705)':<28} {'Server / Error'}"
    )
    print("-" * 130)
    for r in rows:
        endpoint = r.endpoint
        status = str(r.status_code) if r.status_code is not None else "ERR"
        iis = r.iis_version if r.is_iis else "-"
        protos = ",".join(
            p for p, on in (("H2", r.http2_enabled), ("H3", r.http3_advertised)) if on
        ) or "H1"
        bleed = r.iis2bleed_status or "-"
        detail = r.error if r.error else (r.server_header or "<no Server header>")
        if r.os_hint:
            detail = f"{detail} ({r.os_hint})"
        print(
            f"{endpoint:<30} {(r.resolved_ip or '-'):<16} {status:<7} {iis:<8} "
            f"{protos:<7} {bleed:<28} {detail}"
        )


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
