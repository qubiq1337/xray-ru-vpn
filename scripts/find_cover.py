#!/usr/bin/env python3
"""Scan the server's co-located /24 (expanding to /22 if needed) for healthy
TLS 1.3 + ALPN h2 Reality cover domains with valid non-expiring CA certificates.

Outputs a single JSON object on stdout:
  {
    "primary": "example.net",
    "fallbacks": ["spare1.net", "spare2.net"],
    "candidates": [{"domain": "...", "ip": "...", "days_left": 65.2}, ...]
  }
"""
import argparse
import concurrent.futures
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
import time

BANNED_DOMAINS = [
    "microsoft.com",
    "apple.com",
    "icloud.com",
    "cloudflare.com",
    "google.com",
    "vk.com",
    "ozon.ru",
    "yandex.ru",
    "yandex.com",
    "yandex.net",
    "ya.ru",
    "sberbank.ru",
    "gosuslugi.ru",
    "mail.ru",
    "wildberries.ru",
    "avito.ru",
    "wikipedia.org",
    "amazonaws.com",
    "googleusercontent.com",
    "akamaiedge.net",
    "fastly.net",
]


def is_banned(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    if not d or "." not in d or "*" in d:
        return True
    if re.match(r"^(.+\.)?yandex\.", d):
        return True
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", d):
        return True
    for b in BANNED_DOMAINS:
        if d == b or d.endswith("." + b):
            return True
    return False


def resolve_ipv4(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        return sorted({info[4][0] for info in infos})
    except OSError:
        return []


def check_cover(host: str, expected_ip: str | None = None, min_days: float = 14.0, timeout: float = 4.5) -> dict | None:
    dl = host.strip().lower().rstrip(".")
    if is_banned(dl):
        return None
    ips = resolve_ipv4(dl)
    if not ips:
        return None
    if expected_ip and expected_ip not in ips:
        return None
    ip = expected_ip or ips[0]

    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])

    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=dl) as ssock:
                if ssock.version() != "TLSv1.3":
                    return None
                if ssock.selected_alpn_protocol() != "h2":
                    return None
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not not_after:
                    return None
                days_left = (ssl.cert_time_to_seconds(not_after) - time.time()) / 86400.0
                if days_left < min_days:
                    return None
                return {
                    "domain": dl,
                    "ip": ip,
                    "days_left": round(days_left, 1),
                }
    except Exception:
        return None


def probe_ip_cert_domains(ip: str, timeout: float = 2.0) -> tuple[str, list[str]]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with ctx.wrap_socket(sock) as ssock:
                der = ssock.getpeercert(binary_form=True)
    except Exception:
        return ip, []

    if not der:
        return ip, []

    try:
        out = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-ext", "subjectAltName", "-subject"],
            input=der,
            capture_output=True,
            timeout=3,
            check=True,
        ).stdout.decode("utf-8", errors="ignore")
    except Exception:
        return ip, []

    domains: list[str] = []
    for m in re.findall(r"DNS:([A-Za-z0-9._*-]+)", out):
        d = m.strip().lower().rstrip(".")
        if d and "*" not in d and "." in d and d not in domains:
            domains.append(d)
    for m in re.findall(r"CN\s*=\s*([A-Za-z0-9._*-]+)", out):
        d = m.strip().lower().rstrip(".")
        if d and "*" not in d and "." in d and d not in domains:
            domains.append(d)
    return ip, domains


def scan_subnet(network: ipaddress.IPv4Network, skip_ips: set[str], min_days: float) -> list[dict]:
    scan_ips = [str(ip) for ip in network.hosts() if str(ip) not in skip_ips]
    discovered: list[tuple[str, str]] = []
    seen_domains: set[str] = set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
        for ip, doms in pool.map(probe_ip_cert_domains, scan_ips):
            for d in doms:
                if d not in seen_domains and not is_banned(d):
                    seen_domains.add(d)
                    discovered.append((ip, d))

    valid: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        futs = [pool.submit(check_cover, d, ip, min_days) for ip, d in discovered]
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            if res and res["ip"] not in skip_ips:
                valid[res["domain"]] = res

    return sorted(valid.values(), key=lambda c: c["days_left"], reverse=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Find co-located Reality TLS 1.3 + h2 cover domains")
    parser.add_argument("--ip", required=True, help="Server public IPv4 address")
    parser.add_argument("--min-days", type=float, default=14.0, help="Minimum remaining cert validity in days")
    parser.add_argument("--override", default="", help="Optional manual cover domain to validate instead of scanning")
    args = parser.parse_args()

    self_ip = args.ip.strip()
    if args.override.strip():
        res = check_cover(args.override.strip(), expected_ip=None, min_days=args.min_days)
        if not res:
            print(f"Manual cover domain '{args.override}' failed TLS 1.3 + h2 + valid CA check or is banned.", file=sys.stderr)
            return 1
        print(json.dumps({"primary": res["domain"], "fallbacks": [], "candidates": [res]}))
        return 0

    skip_ips = {self_ip}
    net24 = ipaddress.IPv4Network(f"{self_ip}/24", strict=False)
    candidates = scan_subnet(net24, skip_ips, args.min_days)

    # If the /24 has fewer than 2 candidates, expand to neighboring /24s inside the same /22 (same hosting block).
    if len(candidates) < 2:
        net22 = ipaddress.IPv4Network(f"{self_ip}/22", strict=False)
        existing = {c["domain"] for c in candidates}
        for sub in net22.subnets(new_prefix=24):
            if sub == net24:
                continue
            extra = scan_subnet(sub, skip_ips, args.min_days)
            for c in extra:
                if c["domain"] not in existing:
                    candidates.append(c)
                    existing.add(c["domain"])
            if len(candidates) >= 3:
                break

    if not candidates:
        print(
            f"No healthy TLS 1.3 + h2 co-located cover domains found in {net24} or its /22 block. "
            "Set EGRESS_COVER / RELAY_COVER env var to a verified domain and re-run.",
            file=sys.stderr,
        )
        return 1

    # Prefer distinct IPs for fallbacks so a single neighbor going down does not wipe out backups.
    primary = candidates[0]
    fallbacks: list[str] = []
    used_ips = {primary["ip"]}
    for c in candidates[1:]:
        if c["ip"] not in used_ips:
            fallbacks.append(c["domain"])
            used_ips.add(c["ip"])
        if len(fallbacks) >= 2:
            break

    print(
        json.dumps(
            {
                "primary": primary["domain"],
                "fallbacks": fallbacks,
                "candidates": candidates[:10],
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
