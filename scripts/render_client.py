#!/usr/bin/env python3
"""Render client connection artifacts (VLESS link, QR PNG/TXT, Clash YAML, server cheat sheet).

Reads sensitive connection parameters from stdin as JSON so secrets never appear in
process command lines or Ansible logs.
"""
import io
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 3:
        sys.exit("usage: render_client.py <clash_template_path> <output_dir>")

    tpl_path = Path(sys.argv[1])
    out_dir = Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    data = json.load(sys.stdin)
    relay_ip = data["relay_ip"]
    egress_ip = data["egress_ip"]
    relay_uuid = data["relay_uuid"]
    relay_pbk = data["relay_public_key"]
    relay_sid = data["relay_short_id"]
    relay_sni = data["relay_sni"]
    egress_sni = data["egress_sni"]
    ssh_port = int(data.get("ssh_port", 55))
    admin_user = data.get("admin_user", "vpnadmin")
    profile_name = data.get("profile_name", "MyVPN-RU")

    # 1. VLESS + Reality + Vision link
    params = urllib.parse.urlencode(
        {
            "encryption": "none",
            "flow": "xtls-rprx-vision",
            "security": "reality",
            "sni": relay_sni,
            "fp": "chrome",
            "pbk": relay_pbk,
            "sid": relay_sid,
            "type": "tcp",
            "headerType": "none",
        }
    )
    vless_link = f"vless://{relay_uuid}@{relay_ip}:443?{params}#{urllib.parse.quote(profile_name)}"
    (out_dir / "vless-link.txt").write_text(vless_link + "\n", encoding="utf-8")

    # 2. QR code (PNG + compact UTF-8 text) using pure-Python segno
    qr_png_written = False
    qr_text = ""
    try:
        import segno

        qr = segno.make(vless_link, error="m")
        qr.save(str(out_dir / "vless-qr.png"), scale=8, border=4)
        qr_png_written = True
        buf = io.StringIO()
        qr.terminal(out=buf, compact=True)
        qr_text = buf.getvalue()
        (out_dir / "vless-qr.txt").write_text(qr_text, encoding="utf-8")
    except Exception as exc:
        (out_dir / "vless-qr.txt").write_text(
            f"QR generation skipped ({exc}). Import vless-link.txt directly.\n",
            encoding="utf-8",
        )

    # 3. Local Clash / Mihomo profile
    tpl = tpl_path.read_text(encoding="utf-8")
    clash_body = (
        tpl.replace("__RELAY_IP__", relay_ip)
        .replace("__EGRESS_IP__", egress_ip)
        .replace("__UUID__", relay_uuid)
        .replace("__PUBLIC_KEY__", relay_pbk)
        .replace("__SHORT_ID__", relay_sid)
        .replace("__SNI__", relay_sni)
    )
    leftover = re.findall(r"__[A-Z_]+__", clash_body)
    if leftover:
        sys.exit(f"Unfilled placeholders in clash template: {sorted(set(leftover))}")
    (out_dir / "clash-profile.yaml").write_text(clash_body, encoding="utf-8")

    # 4. Non-secret server administration cheat sheet
    info = f"""=== Xray RU Geo-Split VPN — Информация о серверах ===

RU relay (точка входа для всех устройств):
  IP:          {relay_ip}
  Cover SNI:   {relay_sni}
  SSH:         ssh -i keys/id_ed25519 -p {ssh_port} {admin_user}@{relay_ip}

EU egress (зарубежный выход):
  IP:          {egress_ip}
  Cover SNI:   {egress_sni}
  SSH:         ssh -i keys/id_ed25519 -p {ssh_port} {admin_user}@{egress_ip}

Вход по паролю и root-доступ отключены на обоих серверах.
Сохраните папку keys/ — в ней лежит ваш приватный SSH-ключ.

Файлы для подключения клиентов (папка output/):
  - vless-link.txt     -> ссылка для Hiddify / v2rayN / Streisand / v2RayTun
  - vless-qr.png       -> QR-код для телефона ({'создан' if qr_png_written else 'не создан, используйте vless-link.txt'})
  - clash-profile.yaml -> локальный профиль для Clash Verge Rev / Clash Mi / FlClash (режим TUN)

Проверка на сервере (если что-то перестало работать):
  sudo systemctl status xray
  sudo journalctl -u xray -n 50 --no-pager
  sudo systemctl status xray-cover-watchdog.timer
  sudo journalctl -u xray-cover-watchdog -n 30 --no-pager
"""
    (out_dir / "servers-info.txt").write_text(info, encoding="utf-8")

    # Tighten file permissions where supported (harmless on Windows/DrvFs)
    for fname in ("vless-link.txt", "clash-profile.yaml"):
        try:
            os.chmod(out_dir / fname, 0o600)
        except OSError:
            pass

    return 0


if __name__ == "__main__":
    sys.exit(main())
