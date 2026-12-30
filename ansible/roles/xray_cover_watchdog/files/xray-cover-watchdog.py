#!/usr/bin/env python3
"""Xray Reality cover-domain health watchdog and automatic /24 failover.

Checks the active Reality inbound dest (:443) for TLS 1.3 + ALPN h2 + valid CA
certificate with sufficient remaining lifetime. After consecutive confirmed
failures, selects a healthy co-located replacement (preferring curated fallbacks
and candidates that accept the legacy SNI without a TLS alert so existing clients
and relay->egress transit continue working with zero downtime), validates via
`xray -test`, atomically swaps config.json with rollback safety, re-renders Caddy
subscription on relays, and optionally sends a Telegram alert.
"""
import argparse
import concurrent.futures
import fcntl
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

CONFIG_PATH = "/etc/xray-cover-watchdog/config.json"
XRAY_CONFIG = "/usr/local/etc/xray/config.json"
XRAY_BIN = shutil.which("xray") or "/usr/local/bin/xray"
LOCK_FILE = "/var/lib/xray-cover-watchdog/watchdog.lock"


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    print(f"[{ts}] {msg}", flush=True)


def load_json(path: str, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default if default is not None else {}


def save_json_atomic(path: str, data: dict, mode: int = 0o644) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(p) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def is_banned(domain: str, banned: list[str]) -> bool:
    d = domain.strip().lower().rstrip(".")
    if not d or "." not in d or "*" in d:
        return True
    if re.match(r"^(.+\.)?yandex\.", d):
        return True
    for b in banned:
        bl = b.strip().lower()
        if d == bl or d.endswith("." + bl):
            return True
    return False


def resolve_ipv4(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        return sorted({info[4][0] for info in infos})
    except OSError:
        return []


def check_cover(host: str, port: int = 443, min_days: float = 3.0, timeout: float = 5.0):
    """Verify host:port supports TLS 1.3 + ALPN h2 with a trusted, non-expiring cert."""
    ips = resolve_ipv4(host)
    if not ips:
        return False, "DNS A resolution failed", "", -1.0

    ip = ips[0]
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])

    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                proto = ssock.version()
                alpn = ssock.selected_alpn_protocol()
                if proto != "TLSv1.3":
                    return False, f"TLS version is {proto}, need TLSv1.3", ip, -1.0
                if alpn != "h2":
                    return False, f"ALPN is {alpn}, need h2", ip, -1.0
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not not_after:
                    return False, "missing notAfter in cert", ip, -1.0
                exp_ts = ssl.cert_time_to_seconds(not_after)
                days_left = (exp_ts - time.time()) / 86400.0
                if days_left < min_days:
                    return False, f"cert expires in {days_left:.1f}d (< {min_days}d)", ip, days_left
                return True, f"OK (TLSv1.3/h2, {days_left:.1f}d left, {ip})", ip, days_left
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}", ip, -1.0


def accepts_legacy_sni(target_ip: str, legacy_sni: str, port: int = 443, timeout: float = 4.0) -> bool:
    """Return True if target_ip completes a TLS 1.3 handshake when sent legacy_sni (no alert)."""
    if not target_ip or not legacy_sni:
        return False
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=legacy_sni) as ssock:
                return ssock.version() == "TLSv1.3"
    except Exception:
        return False


def probe_ip_cert_domains(ip: str, timeout: float = 2.5) -> tuple[str, list[str]]:
    """Fetch leaf cert DER from ip:443 and extract candidate DNS hostnames via openssl."""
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


def find_candidates(cfg: dict, current_dest_host: str, legacy_sni: str, force_scan: bool = False) -> list[dict]:
    banned = cfg.get("banned_domains", [])
    min_days = float(cfg.get("min_cert_days_candidate", 14))
    public_ipv4 = cfg.get("public_ipv4", "").strip()
    skip_hosts = {current_dest_host.lower()}
    skip_ips = {public_ipv4} if public_ipv4 else set()
    skip_ips.update(resolve_ipv4(current_dest_host))

    candidates: dict[str, dict] = {}

    def evaluate(domain: str, expected_ip: str | None, is_fallback: bool) -> dict | None:
        dl = domain.lower().rstrip(".")
        if dl in skip_hosts or is_banned(dl, banned):
            return None
        ips = resolve_ipv4(dl)
        if not ips:
            return None
        if expected_ip and expected_ip not in ips:
            return None
        if any(ip in skip_ips for ip in ips):
            return None
        ok, reason, ip, days_left = check_cover(dl, 443, min_days=min_days)
        if not ok:
            return None
        compat = accepts_legacy_sni(ip, legacy_sni, 443)
        return {
            "domain": dl,
            "ip": ip,
            "days_left": round(days_left, 1),
            "accepts_legacy_sni": compat,
            "is_fallback": is_fallback,
            "reason": reason,
        }

    # Tier 1: curated fallback covers
    for fb in cfg.get("fallback_covers", []):
        res = evaluate(fb, None, is_fallback=True)
        if res:
            candidates[res["domain"]] = res

    has_compat_fallback = any(c["accepts_legacy_sni"] for c in candidates.values())

    # Tier 2: co-located /24 scan
    if (force_scan or not has_compat_fallback) and public_ipv4:
        try:
            net = ipaddress.IPv4Network(f"{public_ipv4}/24", strict=False)
            scan_ips = [str(ip) for ip in net.hosts() if str(ip) not in skip_ips]
        except ValueError:
            scan_ips = []

        discovered: list[tuple[str, str]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
            for ip, doms in pool.map(probe_ip_cert_domains, scan_ips):
                for d in doms:
                    if d not in skip_hosts and not is_banned(d, banned):
                        discovered.append((ip, d))

        seen_doms = set(candidates.keys())
        unique_pairs = []
        for ip, d in discovered:
            if d not in seen_doms:
                seen_doms.add(d)
                unique_pairs.append((ip, d))

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            futs = [pool.submit(evaluate, d, ip, False) for ip, d in unique_pairs]
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                if res:
                    candidates[res["domain"]] = res

    ranked = sorted(
        candidates.values(),
        key=lambda c: (c["accepts_legacy_sni"], c["is_fallback"], c["days_left"]),
        reverse=True,
    )
    return ranked


def get_reality_inbound(xray_cfg: dict) -> dict:
    for ib in xray_cfg.get("inbounds", []):
        if ib.get("port") == 443 and ib.get("protocol") == "vless":
            ss = ib.get("streamSettings", {})
            if ss.get("security") == "reality":
                return ib
    raise RuntimeError("No VLESS+Reality :443 inbound found in Xray config")


def load_telegram_creds(cfg: dict) -> tuple[str, str] | None:
    env_file = cfg.get("telegram_env_file", "")
    if not env_file or not os.path.exists(env_file):
        return None
    env: dict[str, str] = {}
    with open(env_file, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    token = env.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = env.get("TELEGRAM_CHAT_ID", "")
    if not token or not chat_id:
        return None
    return token, chat_id


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def send_telegram(cfg: dict, text: str) -> bool:
    creds = load_telegram_creds(cfg)
    if not creds:
        return False
    token, chat_id = creds
    url = f"https://api.telegram.org/bot{token}/sendMessage"

    # Pass URL & form body via curl -K - stdin so the bot token never appears in `ps`
    curl_cfg = (
        f'url = "{url}"\n'
        f'data-urlencode = "chat_id={chat_id}"\n'
        f'data-urlencode = "disable_web_page_preview=true"\n'
    )

    via_to_vps = bool(cfg.get("telegram_via_to_vps", False))
    proc = None
    tmp_cfg = None
    try:
        cmd = ["curl", "-fsS", "-m", "15", "-K", "-", "--data-urlencode", f"text={text}"]
        if via_to_vps:
            xray_cfg = load_json(XRAY_CONFIG)
            to_vps = next(
                (ob for ob in xray_cfg.get("outbounds", []) if ob.get("tag") == "to-vps"),
                None,
            )
            if not to_vps:
                log("Telegram via to-vps requested, but no to-vps outbound in Xray config")
                return False
            port = _free_local_port()
            ephemeral = {
                "log": {"loglevel": "error"},
                "inbounds": [
                    {"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}}
                ],
                "outbounds": [to_vps],
            }
            fd, tmp_cfg = tempfile.mkstemp(prefix="xray-tg-", suffix=".json")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(ephemeral, f)
            proc = subprocess.Popen(
                [XRAY_BIN, "run", "-c", tmp_cfg],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            # Wait briefly for local socks port to bind
            for _ in range(30):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            cmd.extend(["--socks5-hostname", f"127.0.0.1:{port}"])

        res = subprocess.run(cmd, input=curl_cfg.encode("utf-8"), capture_output=True, timeout=25)
        if res.returncode == 0:
            log("Telegram notification sent")
            return True
        log(f"Telegram notification failed (rc={res.returncode}): {res.stderr.decode(errors='ignore').strip()}")
        return False
    except Exception as exc:
        log(f"Telegram notification error: {exc}")
        return False
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        if tmp_cfg and os.path.exists(tmp_cfg):
            os.unlink(tmp_cfg)


def verify_xray_listening() -> bool:
    act = subprocess.run(["systemctl", "is-active", "--quiet", "xray"])
    if act.returncode != 0:
        return False
    ss = subprocess.run(["ss", "-tln"], capture_output=True, text=True)
    return bool(re.search(r":443(\s|$)", ss.stdout))


def apply_rotation(cfg: dict, new_domain: str, keep_legacy_sni: bool, legacy_sni: str) -> tuple[bool, str]:
    st = os.stat(XRAY_CONFIG)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup = f"{XRAY_CONFIG}.bak-watchdog-{ts}"
    shutil.copy2(XRAY_CONFIG, backup)
    os.chown(backup, st.st_uid, st.st_gid)
    os.chmod(backup, 0o640)

    xray_cfg = load_json(XRAY_CONFIG)
    ib = get_reality_inbound(xray_cfg)
    rs = ib["streamSettings"]["realitySettings"]
    old_dest = rs["dest"]
    rs["dest"] = f"{new_domain}:443"
    if keep_legacy_sni and legacy_sni and legacy_sni != new_domain:
        rs["serverNames"] = [new_domain, legacy_sni]
    else:
        rs["serverNames"] = [new_domain]

    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(XRAY_CONFIG), prefix=".config-watchdog-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(xray_cfg, f, indent=2)
            f.write("\n")
        os.chown(tmp_path, st.st_uid, st.st_gid)
        os.chmod(tmp_path, st.st_mode & 0o777)

        test = subprocess.run(
            [XRAY_BIN, "-test", "-format", "json", "-config", tmp_path],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if test.returncode != 0:
            os.unlink(tmp_path)
            return False, f"xray -test failed: {(test.stderr or test.stdout).strip()}"

        os.replace(tmp_path, XRAY_CONFIG)
    except Exception as exc:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        return False, f"config write failed: {exc}"

    restart = subprocess.run(["systemctl", "restart", "xray"], capture_output=True, text=True, timeout=30)
    ok = False
    if restart.returncode == 0:
        for _ in range(10):
            time.sleep(1)
            if verify_xray_listening():
                ok = True
                break

    if not ok:
        log("xray failed to start with rotated config; rolling back!")
        shutil.copy2(backup, XRAY_CONFIG)
        os.chown(XRAY_CONFIG, st.st_uid, st.st_gid)
        os.chmod(XRAY_CONFIG, st.st_mode & 0o777)
        subprocess.run(["systemctl", "restart", "xray"], timeout=30)
        return False, f"xray failed to restart after swapping {old_dest} -> {new_domain}:443 (rolled back)"

    caddy_cmd = cfg.get("caddy_render_cmd") or []
    caddy_note = ""
    if caddy_cmd:
        c_res = subprocess.run(caddy_cmd, capture_output=True, text=True, timeout=30)
        if c_res.returncode == 0:
            caddy_note = "Caddy subscription re-rendered"
        else:
            caddy_note = f"Caddy re-render FAILED: {(c_res.stderr or c_res.stdout).strip()}"
            log(caddy_note)

    return True, caddy_note


def main() -> int:
    parser = argparse.ArgumentParser(description="Xray Reality cover-domain watchdog")
    parser.add_argument("--config", default=CONFIG_PATH)
    parser.add_argument("--check-only", action="store_true", help="Only check active cover health")
    parser.add_argument("--dry-run-scan", action="store_true", help="Scan /24 and print ranked replacement candidates")
    parser.add_argument("--test-notify", action="store_true", help="Send a test Telegram notification")
    args = parser.parse_args()

    cfg = load_json(args.config)
    if not cfg:
        log(f"Missing or empty config: {args.config}")
        return 1

    host_label = cfg.get("host_label", socket.gethostname())
    role = cfg.get("role", "egress")

    if args.test_notify:
        xray_cfg = load_json(XRAY_CONFIG)
        ib = get_reality_inbound(xray_cfg)
        rs = ib["streamSettings"]["realitySettings"]
        msg = (
            f"✅ [xray-cover-watchdog] {host_label} ({role})\n"
            f"Тестовое уведомление работает.\n"
            f"Текущий cover: {rs['dest']} (serverNames: {', '.join(rs['serverNames'])})"
        )
        return 0 if send_telegram(cfg, msg) else 1

    Path(LOCK_FILE).parent.mkdir(parents=True, exist_ok=True)
    lock_fd = open(LOCK_FILE, "w", encoding="utf-8")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("Another watchdog run is in progress; exiting")
        return 0

    xray_cfg = load_json(XRAY_CONFIG)
    ib = get_reality_inbound(xray_cfg)
    rs = ib["streamSettings"]["realitySettings"]
    dest = rs["dest"]
    dest_host, dest_port_s = dest.rsplit(":", 1)
    dest_port = int(dest_port_s)
    server_names = rs.get("serverNames", [dest_host])
    legacy_sni = server_names[-1] if server_names else dest_host
    min_healthy = float(cfg.get("min_cert_days_healthy", 3))

    if args.dry_run_scan:
        ok, reason, _, _ = check_cover(dest_host, dest_port, min_days=min_healthy)
        log(f"Active cover {dest}: {'HEALTHY' if ok else 'UNHEALTHY'} — {reason}")
        log(f"Scanning fallbacks + /24 for {host_label} ({cfg.get('public_ipv4')}), legacy SNI='{legacy_sni}'...")
        cands = find_candidates(cfg, dest_host, legacy_sni, force_scan=True)
        print(json.dumps(cands[:15], indent=2))
        return 0

    ok, reason, _, _ = check_cover(dest_host, dest_port, min_days=min_healthy)
    if args.check_only:
        log(f"{host_label} cover {dest}: {'HEALTHY' if ok else 'UNHEALTHY'} — {reason}")
        return 0 if ok else 1

    state_file = cfg.get("state_file", "/var/lib/xray-cover-watchdog/state.json")
    state = load_json(state_file, default={"consecutive_failures": 0, "last_rotation_ts": 0, "last_alert_ts": 0})

    if ok:
        if state.get("consecutive_failures", 0) > 0:
            log(f"Cover {dest} recovered: {reason}")
            state["consecutive_failures"] = 0
            save_json_atomic(state_file, state)
        else:
            log(f"Cover {dest} healthy: {reason}")
        return 0

    # Confirm failure with 2 quick retries (10s apart) to avoid single-packet blips
    for attempt in (2, 3):
        log(f"Cover {dest} check failed ({reason}); retry {attempt}/3 in 10s...")
        time.sleep(10)
        ok, reason, _, _ = check_cover(dest_host, dest_port, min_days=min_healthy)
        if ok:
            log(f"Cover {dest} healthy on retry {attempt}: {reason}")
            state["consecutive_failures"] = 0
            save_json_atomic(state_file, state)
            return 0

    state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
    fail_threshold = int(cfg.get("fail_threshold", 2))
    cooldown_sec = int(cfg.get("cooldown_minutes", 30)) * 60
    now = time.time()

    log(f"Cover {dest} UNHEALTHY ({reason}); consecutive_failures={state['consecutive_failures']}/{fail_threshold}")
    save_json_atomic(state_file, state)

    if state["consecutive_failures"] < fail_threshold:
        return 0

    if now - float(state.get("last_rotation_ts", 0)) < cooldown_sec:
        log("Within rotation cooldown window; skipping rotation")
        return 0

    log(f"Triggering automatic cover failover for {host_label} ({role})...")
    cands = find_candidates(cfg, dest_host, legacy_sni, force_scan=False)
    if not cands:
        if now - float(state.get("last_alert_ts", 0)) >= cooldown_sec:
            send_telegram(
                cfg,
                f"🚨 [xray-cover-watchdog] {host_label} ({role})\n"
                f"Cover {dest} сломался ({reason}), но ни одного рабочего кандидата в /24 не найдено! Нужна ручная проверка.",
            )
            state["last_alert_ts"] = now
            save_json_atomic(state_file, state)
        log("No healthy replacement candidates found!")
        return 1

    top = cands[0]
    if role == "egress" and not top["accepts_legacy_sni"]:
        # Do not break relay->egress SNI match silently; alert with ready candidates
        if now - float(state.get("last_alert_ts", 0)) >= cooldown_sec:
            cand_list = ", ".join(f"{c['domain']} ({c['days_left']}d)" for c in cands[:3])
            send_telegram(
                cfg,
                f"⚠️ [xray-cover-watchdog] {host_label} (egress)\n"
                f"Cover {dest} сломался ({reason}).\n"
                f"Соседей, принимающих старый SNI '{legacy_sni}', не нашлось — автопереключение не выполнено, чтобы не сломать relay.\n"
                f"Готовые кандидаты в /24: {cand_list}",
            )
            state["last_alert_ts"] = now
            save_json_atomic(state_file, state)
        log("Egress cover unhealthy and no legacy-SNI-compatible candidate found; alerted operator")
        return 1

    keep_legacy = bool(top["accepts_legacy_sni"])
    rotated, note = apply_rotation(cfg, top["domain"], keep_legacy_sni=keep_legacy, legacy_sni=legacy_sni)
    if not rotated:
        send_telegram(
            cfg,
            f"🚨 [xray-cover-watchdog] {host_label} ({role})\n"
            f"Не удалось переключить cover {dest} -> {top['domain']}:443:\n{note}",
        )
        state["last_alert_ts"] = now
        save_json_atomic(state_file, state)
        return 1

    state["consecutive_failures"] = 0
    state["last_rotation_ts"] = now
    state["last_rotation_from"] = dest
    state["last_rotation_to"] = f"{top['domain']}:443"
    save_json_atomic(state_file, state)

    compat_line = (
        f"Совместим со старым SNI ({legacy_sni}) — клиенты продолжают работать без переподключения."
        if keep_legacy
        else "⚠️ Старый SNI не поддерживается новым сервером — клиентам нужно обновить подписку Clash."
    )
    msg = (
        f"🔄 [xray-cover-watchdog] {host_label} ({role})\n"
        f"Cover автоматически переключён:\n"
        f"• Было: {dest} ({reason})\n"
        f"• Стало: {top['domain']}:443 ({top['ip']}, серт {top['days_left']}д)\n"
        f"• {compat_line}"
    )
    if note:
        msg += f"\n• {note}"
    log(msg.replace("\n", " | "))
    send_telegram(cfg, msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
