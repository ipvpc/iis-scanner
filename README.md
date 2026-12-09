# IIS Version Scanner

A lightweight, zero-dependency Python 3 CLI tool that scans one or more IP addresses, hostnames, or URLs to detect Microsoft IIS versions and saves the results to a file (`.csv`, `.json`, or `.txt`).

## Features

- **Zero external dependencies** — uses only the Python 3 standard library.
- **Flexible target input** — pass targets as CLI arguments, from a text file (`-f`), or via interactive prompt.
- **HTTP & HTTPS probing** — scans ports `80` and `443` by default (or custom ports via `-p`), using `HEAD` with automatic fallback to `GET`.
- **Version & OS mapping** — parses `Microsoft-IIS/<version>` from the `Server` header, maps it to the corresponding Windows Server / Windows OS release, and captures `X-Powered-By` and `X-AspNet-Version` headers.
- **IIS2Bleed (CVE-2026-145705) passive exposure check** — checks for IIS / `HTTP.sys` (`Microsoft-IIS` or `Microsoft-HTTPAPI`), probes TLS ALPN for HTTP/2 (`h2`) and `Alt-Svc` for HTTP/3 (`h3`), and flags ASP.NET presence without sending any exploit or crash payload.
- **Multiple output formats** — saves to `.csv`, `.json`, or `.txt` based on the output filename extension.
- **Concurrent scanning** — configurable worker pool (`-w`) and timeout (`-t`).

## Requirements

- Python 3.8 or higher

## Usage

```bash
# Scan a single IP or hostname (ports 80 and 443, saves to iis_scan_results.csv)
python3 iis_scanner.py 192.168.1.10

# Scan multiple targets on custom ports and save as JSON
python3 iis_scanner.py example.com 10.0.0.5 -p 80,443,8080,8443 -o results.json

# Scan targets from a file (one IP/hostname/URL per line; # comments ignored)
python3 iis_scanner.py -f targets.txt -o results.txt

# Interactive mode (prompts for IP or hostname)
python3 iis_scanner.py
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `targets` | One or more IPs, hostnames, `host:port`, or URLs | Prompt if omitted |
| `-f`, `--file` | Path to a text file with one target per line | None |
| `-p`, `--ports` | Comma-separated ports to scan when not specified on target | `80,443` |
| `-o`, `--output` | Output file path (`.csv`, `.json`, or `.txt`) | `iis_scan_results.csv` |
| `-t`, `--timeout` | Connection timeout in seconds | `5.0` |
| `-w`, `--workers` | Number of concurrent worker threads | `10` |
| `--verify-ssl` | Enforce TLS certificate verification | Disabled |

## Output Fields

CSV and JSON outputs include:

- `timestamp` (UTC ISO-8601)
- `target`, `host`, `resolved_ip`, `scheme`, `port`
- `status_code`
- `is_iis`, `iis_version`, `os_hint`
- `server_header`, `x_powered_by`, `x_aspnet_version`
- `http2_enabled`, `http3_advertised`
- `iis2bleed_status`, `iis2bleed_note`
- `error`

## IIS2Bleed (CVE-2026-145705) Exposure Check

CVE-2026-145705 (IIS2Bleed) is a Windows `HTTP.sys` flaw affecting servers with HTTP/2 or HTTP/3 enabled, fixed in Microsoft's December 2026 security updates.

This scanner performs a **safe, passive check** (it never sends malformed range requests that leak memory or crash `HTTP.sys`). Because IIS reports the same `Server` header before and after OS patching, remote checks identify **exposure conditions**, not Windows KB patch level:

| Status | Meaning |
|--------|---------|
| `POTENTIALLY_EXPOSED` | IIS / `HTTP.sys` detected with HTTP/2 (via TLS ALPN) or HTTP/3 (via `Alt-Svc`) enabled. Verify the December 2026 Windows update is installed, or disable HTTP/2 and HTTP/3 in `HTTP.sys` and reboot. Notes if ASP.NET is also detected. |
| `MITIGATED_HTTP1_ONLY` | IIS / `HTTP.sys` detected, but neither HTTP/2 nor HTTP/3 is offered on this port. Still verify the December 2026 patch on the host (and scan port 443 if only HTTP was checked). |
| `UNKNOWN_SERVER_HEADER` | HTTP/2 or HTTP/3 is enabled, but the `Server` header is suppressed—cannot rule out IIS / `HTTP.sys` remotely. |
| `NOT_APPLICABLE` | Endpoint is not identified as IIS / `HTTP.sys`. |
