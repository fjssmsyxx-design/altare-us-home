#!/usr/bin/env python3
"""Jiakuanyun manager: discover volunteer residential exits, generate Mihomo
configuration, serve the dashboard and fixed subscriptions.

Single-container adaptation for DockerFleet (Pool A only, Pool B disabled):
mihomo, Caddy and this manager run in one container and talk over 127.0.0.1.
Only Python's standard library is used.  Secrets are NOT stored in the
repository: they are read from environment variables (UUID, SUB_TOKEN,
ADMIN_TOKEN, PUBLIC_HOST, PORT) at startup and written to the runtime
config under DATA_DIR (default /tmp/jiakuanyun).
"""
import base64
import csv
import hashlib
import hmac
import html
import io
import json
import os
import signal
import re
import secrets
import socket
import ssl
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
import time
import urllib.error
import urllib.parse
import urllib.request
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DATA = Path(os.environ.get("DATA_DIR", "/data"))
CONFIG_PATH = DATA / "config.json"
STATE_PATH = DATA / "state.json"
VERIFY_CACHE_PATH = DATA / "verify-cache.json"
MIHOMO_PATH = DATA / "mihomo.yaml"
CANDIDATE_PATH = DATA / "mihomo.candidate.yaml"
VPN_GATE_URL = "https://www.vpngate.net/api/iphone/"
# GeorgeXie2333/vpngate-list-mirror: latest snapshot (CSV, same format as the
# official API) and the accumulated historical pool (index + per-server configs).
MIRROR_CSV_URL = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv"
MIRROR_POOL_URL = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/servers.json"
MIRROR_RAW_BASE = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/"
# Single container: everything is on localhost (upstream used Compose service names).
CORE_HOST = "127.0.0.1"
CADDY_ADMIN = "127.0.0.1:2019"
MIHOMO_BIN = os.environ.get("MIHOMO_BIN", "/app/mihomo")
WEB_PORT = 8081  # manager HTTP server, only reached through Caddy
TLS_CERT = Path(os.environ.get("DATA_DIR", "/tmp/jiakuanyun")) / "tls" / "cert.pem"
TLS_KEY = Path(os.environ.get("DATA_DIR", "/tmp/jiakuanyun")) / "tls" / "key.pem"
COUNTRY_NAMES = {
    "JP": "日本", "KR": "韩国", "US": "美国", "TW": "台湾", "HK": "香港",
    "SG": "新加坡", "TH": "泰国", "VN": "越南", "CA": "加拿大", "GB": "英国",
    "DE": "德国", "AU": "澳大利亚", "RU": "俄罗斯", "UA": "乌克兰",
    "AR": "阿根廷", "MX": "墨西哥", "BR": "巴西", "IN": "印度",
    "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾", "NL": "荷兰",
    "FR": "法国", "IT": "意大利", "ES": "西班牙", "PL": "波兰",
    "TR": "土耳其", "AE": "阿联酋", "EC": "厄瓜多尔", "HU": "匈牙利",
    "LV": "拉脱维亚", "GE": "格鲁吉亚", "NZ": "新西兰",
    "PA": "巴拿马", "HR": "克罗地亚", "CL": "智利", "CO": "哥伦比亚",
    "PE": "秘鲁", "UY": "乌拉圭", "PY": "巴拉圭", "BO": "玻利维亚",
    "CR": "哥斯达黎加", "GT": "危地马拉", "DO": "多米尼加", "SE": "瑞典",
    "NO": "挪威", "FI": "芬兰", "DK": "丹麦", "CH": "瑞士", "AT": "奥地利",
    "BE": "比利时", "PT": "葡萄牙", "CZ": "捷克", "SK": "斯洛伐克",
    "RO": "罗马尼亚", "BG": "保加利亚", "GR": "希腊", "RS": "塞尔维亚",
    "SI": "斯洛文尼亚", "EE": "爱沙尼亚", "LT": "立陶宛", "IL": "以色列",
    "EG": "埃及", "ZA": "南非", "NG": "尼日利亚", "KE": "肯尼亚",
    "MA": "摩洛哥", "DZ": "阿尔及利亚", "TN": "突尼斯", "PK": "巴基斯坦",
    "BD": "孟加拉国", "LK": "斯里兰卡", "NP": "尼泊尔", "KH": "柬埔寨",
    "MM": "缅甸", "LA": "老挝", "MN": "蒙古", "KZ": "哈萨克斯坦",
    "UZ": "乌兹别克斯坦", "AM": "亚美尼亚", "AZ": "阿塞拜疆", "MD": "摩尔多瓦",
    "AL": "阿尔巴尼亚", "MK": "北马其顿", "BA": "波黑", "ME": "黑山",
    "IS": "冰岛", "IE": "爱尔兰", "LU": "卢森堡", "MT": "马耳他", "CY": "塞浦路斯",
    "BY": "白俄罗斯", "KG": "吉尔吉斯斯坦", "TJ": "塔吉克斯坦", "TM": "土库曼斯坦",
    "IQ": "伊拉克", "IR": "伊朗", "SA": "沙特阿拉伯", "QA": "卡塔尔",
    "KW": "科威特", "OM": "阿曼", "JO": "约旦", "LB": "黎巴嫩",
    "VE": "委内瑞拉", "CU": "古巴", "JM": "牙买加", "PR": "波多黎各",
    "FJ": "斐济", "PG": "巴布亚新几内亚",
}


def flag(cc):
    return "".join(chr(127397 + ord(c)) for c in cc) if len(cc) == 2 else ""


FLAG = {cc: flag(cc) for cc in COUNTRY_NAMES}
refresh_lock = threading.Lock()


def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp-{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(value, ensure_ascii=False, indent=2))
    tmp.replace(path)


_config_lock = threading.Lock()


def update_config(mutator):
    """Read-modify-write config.json under a lock, merging only the
    fields the mutator touches, so a concurrent install.sh re-run is
    not clobbered by a refresh that loaded config minutes ago."""
    with _config_lock:
        fresh = load_json(CONFIG_PATH, {})
        if not isinstance(fresh, dict):
            fresh = {}
        mutator(fresh)
        save_json(CONFIG_PATH, fresh)
        return fresh


def _as_int(value, default, lo=None, hi=None):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    if lo is not None:
        value = max(lo, value)
    if hi is not None:
        value = min(hi, value)
    return value


def cfg():
    c = load_json(CONFIG_PATH, {})
    if not isinstance(c, dict):
        c = {}
    # Secrets must come from install.sh. Missing/known-default values
    # mean config is lost or corrupt: refuse to serve a guessable
    # subscription instead of silently falling back to change-me.
    if (not c.get("sub_token") or c.get("sub_token") == "change-me"
            or not c.get("uuid") or c.get("uuid") == "00000000-0000-4000-8000-000000000000"
            or not c.get("controller_secret") or c.get("controller_secret") == "change-me"):
        raise RuntimeError(
            "config.json missing or corrupt (no valid uuid/sub_token/"
            "controller_secret). Re-run install.sh to repair; your old "
            "subscription stays invalid until then.")
    c.setdefault("public_host", "127.0.0.1")
    if c.get("public_scheme") not in ("http", "https"):
        c["public_scheme"] = "http"
    c["public_port"] = _as_int(c.get("public_port"), 80, 1, 65535)
    countries = c.get("countries")
    if not isinstance(countries, list) or not countries:
        countries = ["US"]
    seen = []
    for cc in countries:
        cc = str(cc).strip().upper()
        if len(cc) == 2 and cc.isalpha() and cc not in seen:
            seen.append(cc)
    c["countries"] = seen[:15] or ["US"]
    c["per_country"] = _as_int(c.get("per_country"), 3, 1, 6)
    c["refresh_minutes"] = _as_int(c.get("refresh_minutes"), 45, 5, 10080)
    # Only mine countries the user picked. Auto-discovery of every
    # country in the volunteer list (up to 40) overwhelmed 1C1G boxes
    # and flooded subscriptions with countries nobody asked for.
    c.setdefault("auto_discover_countries", False)
    c["max_countries"] = _as_int(c.get("max_countries"), 12, 1, 40)
    # Pool A verification cache: a gateway that already verified OK is
    # not re-dialled every round (only new/unverified candidates are),
    # until its result ages out and it gets a spot re-check. Failed
    # gateways cool down briefly instead of dragging every round.
    c["verify_cache_hours"] = _as_int(c.get("verify_cache_hours"), 1, 1, 168)
    c["verify_fail_cooldown_minutes"] = _as_int(
        c.get("verify_fail_cooldown_minutes"), 45, 1, 10080)
    c["verify_cache_keep_days"] = _as_int(c.get("verify_cache_keep_days"), 7, 1, 90)
    c["verify_concurrency"] = _as_int(c.get("verify_concurrency"), 2, 1, 64)
    # Candidates dialled per country per round (verification stage).
    c["candidates_per_country"] = _as_int(c.get("candidates_per_country"), 4, 1, 9)
    # How many accumulated-pool configs to pull per country from the mirror.
    c["mirror_pool_per_country"] = _as_int(c.get("mirror_pool_per_country"), 10, 0, 12)
    c["verify_timeout_seconds"] = _as_int(c.get("verify_timeout_seconds"), 10, 3, 60)
    c["probe_cache_seconds"] = _as_int(c.get("probe_cache_seconds"), 120, 30, 3600)
    c.setdefault("admin_password_hash", "")
    # Session version: bumped when the admin password changes so old
    # cookies stop working.
    c["session_version"] = _as_int(c.get("session_version"), 1, 1)
    # Pool B (Cloudflare borrowed exit) is opt-in: pool_mode "ab" enables
    # it, "a" (default) runs pool A only. Old configs without pool_mode
    # keep their previous behaviour: CF credentials present = enabled.
    # Credentials stay in config.json only.
    for key in ("cf_account_id", "cf_api_token", "cf_pages_project",
                "cf_pages_host", "cf_proxyip"):
        if not isinstance(c.get(key), str):
            c[key] = ""
    c["cf_deployed_at"] = _as_int(c.get("cf_deployed_at"), 0, 0)
    c["cf_blocked_at"] = _as_int(c.get("cf_blocked_at"), 0, 0)
    # Low-risk deploy discipline (deploy once, change rarely): editing
    # variables and redeploying is the action Cloudflare's abuse system
    # has been observed to block, so redeploys are throttled and any
    # refusal stops further attempts for a cooldown period.
    c["cf_redeploy_min_hours"] = _as_int(c.get("cf_redeploy_min_hours"), 24, 0, 720)
    c["cf_block_cooldown_days"] = _as_int(c.get("cf_block_cooldown_days"), 7, 0, 90)
    # Single-container DockerFleet build: Pool B (Cloudflare) is always off.
    c["pool_mode"] = "a"
    return c


def pool_b_enabled(config):
    return config.get("pool_mode") == "ab"


def http_get(url, timeout=30, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "jiakuanyun/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def parse_ovpn(text):
    blocks = {}
    for tag in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"):
        m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", text, re.S | re.I)
        if m:
            blocks[tag] = m.group(1).strip() + "\n"
    opts = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        parts = line.split()
        if parts:
            opts.setdefault(parts[0].lower(), []).append(parts[1:])
    remote = (opts.get("remote") or [[None, "1194"]])[0]
    proto = ((opts.get("proto") or [["udp"]])[0][0]).lower()
    proto = "tcp" if proto.startswith("tcp") else "udp"
    cipher = (opts.get("cipher") or [[None]])[0][0]
    data_ciphers = (opts.get("data-ciphers") or [[None]])[0][0]
    auth = (opts.get("auth") or [[None]])[0][0]
    comp = (opts.get("comp-lzo") or [[None]])[0]
    key_direction = (opts.get("key-direction") or [[None]])[0][0]
    return {
        "server": remote[0], "port": int(remote[1]) if len(remote) > 1 else 1194,
        "proto": proto, "cipher": cipher,
        "data_ciphers": [x for x in (data_ciphers or "").split(":") if x],
        "auth": auth, "comp_lzo": comp[0] if comp else None,
        "key_direction": int(key_direction) if key_direction and key_direction.isdigit() else None,
        "blocks": blocks,
    }


def parse_gate_csv(raw):
    lines = []
    for line in raw.splitlines():
        if not line or line.startswith("*"):
            continue
        lines.append(line[1:] if line.startswith("#") else line)
    return list(csv.DictReader(io.StringIO("\n".join(lines))))


def fetch_gateways():
    """Official VPN Gate API, merged with the mirror's latest snapshot.

    Both are candidate discovery only: every row still has to pass the
    live OpenVPN + ipinfo + ippure verification later. If the official
    API fails, the mirror snapshot is the fallback (and vice versa).
    """
    rows, errors = [], []
    try:
        official = parse_gate_csv(http_get(VPN_GATE_URL, timeout=45).decode("utf-8", "ignore"))
        for row in official:
            row["_live_source"] = True
        rows.extend(official)
        print(f"source official: {len(official)} rows", flush=True)
    except Exception as e:
        errors.append(f"official: {e}")
        print("source official failed:", e, flush=True)
    try:
        mirror = parse_gate_csv(http_get(MIRROR_CSV_URL, timeout=45).decode("utf-8", "ignore"))
        for row in mirror:
            row["_live_source"] = True
        rows.extend(mirror)
        print(f"source mirror snapshot: {len(mirror)} rows", flush=True)
    except Exception as e:
        errors.append(f"mirror snapshot: {e}")
        print("source mirror snapshot failed:", e, flush=True)
    if len(rows) < 5:
        raise RuntimeError("VPN Gate sources returned too few rows: " + "; ".join(errors))
    return rows


def mirror_pool_rows(countries, per_country, known_ips):
    """Accumulated mirror pool: pick verified (then TCP) servers per country and
    download only their OpenVPN configs (a few KB each), so the 7 MB pool
    index is the only large download and it is released right after.
    """
    if per_country <= 0:
        return []
    import gc
    try:
        pool = json.loads(http_get(MIRROR_POOL_URL, timeout=60))
    except Exception as e:
        print("source mirror pool failed:", e, flush=True)
        return []
    servers = pool.get("servers") if isinstance(pool, dict) else None
    if not isinstance(servers, list):
        return []
    picks = []
    for cc in countries:
        items = []
        for srv in servers:
            if not isinstance(srv, dict) or (srv.get("country_code") or "").upper() != cc:
                continue
            if srv.get("ip") in known_ips:
                continue
            path = ((srv.get("config") or {}).get("path") or "")
            if not path.startswith("pool/configs/") or ".." in path:
                continue
            vp = srv.get("vpn_probe") or {}
            status = str(vp.get("status") or "unknown").lower()
            # Verified (working) servers first, then never-failed/unknown,
            # failed ones last. Within a tier prefer TCP relays (UDP
            # volunteers more often answer AUTH_FAILED), then the most
            # recent successful probe. Recency of last_seen alone used to
            # push older verified US/VN servers out of the candidate set.
            status_rank = {"verified": 3, "unknown": 2}.get(status, 1 if status != "failed" else 0)
            proto = str(vp.get("protocol") or srv.get("probe_reason") or "").lower()
            items.append((
                status_rank,
                1 if proto.startswith("tcp") else 0,
                str(vp.get("last_success_at") or ""),
                1 if srv.get("present_in_latest_source") else 0,
                str(srv.get("last_seen_at") or ""),
                safe_num(srv.get("score")),
                srv,
            ))
        items.sort(key=lambda t: t[:6], reverse=True)
        # spread across /24s
        subnets, chosen = set(), []
        for item in items:
            subnet = ".".join(str(item[-1].get("ip") or "").split(".")[:3])
            if subnet in subnets:
                continue
            subnets.add(subnet)
            chosen.append(item[-1])
            if len(chosen) >= per_country:
                break
        picks.extend((cc, srv) for srv in chosen)
    del servers, pool
    gc.collect()
    rows = []
    for cc, srv in picks:
        try:
            cfg_doc = json.loads(http_get(MIRROR_RAW_BASE + srv["config"]["path"], timeout=30))
            b64 = cfg_doc.get("openvpn_config_base64")
            if not b64:
                continue
            rows.append({
                "HostName": srv.get("hostname") or "", "IP": srv.get("ip") or "",
                "Score": str(srv.get("score") or 0), "Ping": str(srv.get("ping_ms") or 0),
                "Speed": str(srv.get("speed_bps") or 0), "CountryShort": cc,
                "NumVpnSessions": str(srv.get("num_vpn_sessions") or 0),
                "Operator": "", "OpenVPN_ConfigData_Base64": b64,
                "_mirror_pool": True,
                "_mirror_status": str((srv.get("vpn_probe") or {}).get("status") or "unknown").lower(),
                "_mirror_proto": str((srv.get("vpn_probe") or {}).get("protocol")
                                     or srv.get("probe_reason") or "").lower(),
            })
        except Exception as e:
            print("mirror pool config failed:", str(e)[:120], flush=True)
    print(f"source mirror pool: {len(rows)} candidate configs", flush=True)
    return rows


def safe_num(value, default=0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def gateway_rank(row):
    def num(key):
        try:
            return float(row.get(key) or 0)
        except ValueError:
            return 0
    score = num("Score")
    ping = num("Ping") or 999
    speed = num("Speed")
    sessions = num("NumVpnSessions")
    operator = (row.get("Operator") or "").lower()
    penalty = 1.0
    if any(x in operator for x in ("academic", "university", "college", "school")):
        penalty *= 0.25
    if sessions > 80:
        penalty *= 0.55
    elif sessions > 40:
        penalty *= 0.8
    return (score * penalty) + min(speed / 1000, 500000) - ping * 3000


def selection_rank(row, scarce):
    """Sort key for candidate selection.

    Countries missing from the current volunteer lists (US, often VN) are
    filled only from the accumulated mirror pool: there, servers the mirror
    probed as working (vpn_probe=verified) come first, TCP before UDP, and
    servers the mirror saw failing come last. Countries with live-list
    entries keep the score ranking, with mirror-failed servers demoted.
    """
    status = row.get("_mirror_status")
    if scarce and row.get("_mirror_pool"):
        tier = {"verified": 3, "unknown": 2}.get(status, 1 if status != "failed" else 0)
        tcp = 1 if str(row.get("_mirror_proto") or "").startswith("tcp") else 0
    else:
        tier = 0 if status == "failed" else 1
        if row.get("_live_source"):
            tier += 1
        tcp = 0
    return (tier, tcp, gateway_rank(row))


def select_gateways(rows, countries, per_country):
    selected = {}
    for cc in countries:
        candidates = [r for r in rows if (r.get("CountryShort") or "").upper() == cc]
        live_ips = {r.get("IP") for r in candidates if r.get("_live_source")}
        scarce = len(live_ips) < 2
        candidates.sort(key=lambda r: selection_rank(r, scarce), reverse=True)
        picked, subnets, seen = [], set(), set()
        # First pass: one per /24 for diversity. Second pass fills if needed.
        for diversity in (True, False):
            for row in candidates:
                if row in picked:
                    continue
                subnet = ".".join((row.get("IP") or "").split(".")[:3])
                if diversity and subnet in subnets:
                    continue
                try:
                    ovpn = parse_ovpn(base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore"))
                except Exception:
                    continue
                if not ovpn["server"] or "ca" not in ovpn["blocks"]:
                    continue
                identity = (row.get("IP"), ovpn["server"], ovpn["port"], ovpn["proto"])
                if identity in seen:
                    continue
                seen.add(identity)
                item = dict(row)
                item["_ovpn"] = ovpn
                picked.append(item)
                subnets.add(subnet)
                if len(picked) >= per_country:
                    break
            if len(picked) >= per_country:
                break
        selected[cc] = picked
    return selected


def build_mihomo(selected, config, countries=None, stage="active"):
    proxies, groups, listeners, meta = [], [], [], {}
    for idx, cc in enumerate(countries or config["countries"]):
        names = []
        country_meta = []
        for n, row in enumerate(selected.get(cc, []), 1):
            ovpn = row["_ovpn"]
            name = f"{cc}-{n}-{row.get('IP')}"
            proxy = {
                "name": name, "type": "openvpn", "server": ovpn["server"],
                "port": ovpn["port"], "proto": ovpn["proto"], "udp": True,
                "username": "vpn", "password": "vpn",
                "ca": ovpn["blocks"]["ca"], "remote-dns-resolve": True,
                "dns": ["1.1.1.1", "8.8.8.8"], "handshake-timeout": 25,
                "ping": 10, "ping-restart": 60,
            }
            if "cert" in ovpn["blocks"] and "key" in ovpn["blocks"]:
                proxy["cert"] = ovpn["blocks"]["cert"]
                proxy["key"] = ovpn["blocks"]["key"]
            for tag in ("tls-auth", "tls-crypt", "tls-crypt-v2"):
                if tag in ovpn["blocks"]:
                    proxy[tag] = ovpn["blocks"][tag]
                    break
            if ovpn["cipher"]:
                proxy["cipher"] = ovpn["cipher"]
            if ovpn["data_ciphers"]:
                proxy["data-ciphers"] = ovpn["data_ciphers"]
            if ovpn["auth"]:
                proxy["auth"] = ovpn["auth"]
            if ovpn["comp_lzo"] in ("yes", "no", "adaptive"):
                proxy["comp-lzo"] = ovpn["comp_lzo"]
            if ovpn["key_direction"] is not None:
                proxy["key-direction"] = ovpn["key_direction"]
            proxies.append(proxy)
            names.append(name)
            country_meta.append({
                "name": name, "ip": row.get("IP"), "operator": row.get("Operator") or "",
                "score": int(safe_num(row.get("Score"))),
                "ping_ms": int(safe_num(row.get("Ping"))),
                "speed_mbps": round(safe_num(row.get("Speed")) / 1_000_000, 1),
                "sessions": int(safe_num(row.get("NumVpnSessions"))),
            })
        group = f"HOME-{cc}"
        # stage "candidate": unverified candidates are loaded only so their
        # per-line verify socks ports can dial them; public VLESS entries
        # point at REJECT. stage "active": names are verified residential
        # lines only. A country without verified lines always REJECTs,
        # never falls back to DIRECT (the container's datacentre IP).
        if names and stage == "active":
            groups.append({
                "name": group, "type": "fallback", "proxies": names,
                "url": "https://www.gstatic.com/generate_204", "interval": 10,
            })
        else:
            groups.append({"name": group, "type": "select", "proxies": ["REJECT"]})
        listeners.append({
            "name": f"in-{cc.lower()}", "type": "vless", "listen": "127.0.0.1",
            "port": 21000 + idx, "proxy": group, "ws-path": f"/ws/{cc.lower()}",
            "allow-insecure": True,
            "users": [{"username": cc.lower(), "uuid": config["uuid"]}],
        })
        listeners.append({
            "name": f"verify-{cc.lower()}", "type": "socks", "listen": "127.0.0.1",
            "port": 22000 + idx, "proxy": group, "udp": True,
            "users": [{"username": "verify", "password": config["controller_secret"]}],
        })
        for n, name in enumerate(names):
            listeners.append({
                "name": f"verify-{cc.lower()}-{n+1}", "type": "socks", "listen": "127.0.0.1",
                "port": 23000 + idx * 10 + n, "proxy": name, "udp": True,
                "users": [{"username": "verify", "password": config["controller_secret"]}],
            })
        # Expose up to six distinct verified exits per country as separate
        # nodes; each extra node is a fallback group rotated to start at
        # that exit, so a dead first line does not take the others down.
        for k in range(2, (min(len(names), 6) + 1) if stage == "active" else 2):
            groupk = f"HOME-{cc}{k}"
            groups.append({
                "name": groupk, "type": "fallback",
                "proxies": names[k - 1:] + names[:k - 1],
                "url": "https://www.gstatic.com/generate_204", "interval": 10,
            })
            listeners.append({
                "name": f"in-{cc.lower()}{k}", "type": "vless", "listen": "127.0.0.1",
                "port": 24000 + idx * 8 + (k - 2), "proxy": groupk,
                "ws-path": f"/ws/{cc.lower()}{k}",
                "allow-insecure": True,
                "users": [{"username": cc.lower() + str(k), "uuid": config["uuid"]}],
            })
        meta[cc] = country_meta
    doc = {
        "allow-lan": False, "mode": "rule", "log-level": "warning",
        "ipv6": False, "external-controller": "127.0.0.1:9090",
        "secret": config["controller_secret"],
        # DoH bootstrapped by IP: some container hosts hand out fake-IP DNS.
        "dns": {"enable": True, "ipv6": False,
                "default-nameserver": ["1.1.1.1", "8.8.8.8"],
                "nameserver": ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"]},
        "proxies": proxies, "proxy-groups": groups, "listeners": listeners,
        "rules": ["MATCH,DIRECT"],
    }
    return doc, meta


def restart_mihomo_for_reload(reason):
    """Ask the start.sh supervisor to restart Mihomo on the new config.

    Returns True once the controller answers again after the restart.
    """
    pid_path = DATA / "mihomo.pid"
    flag_path = DATA / "mihomo.restart"
    try:
        pid = int(pid_path.read_text().strip())
    except Exception as e:
        print("mihomo restart skipped (no pid file; supervisor not in use):", e, flush=True)
        return False
    try:
        flag_path.write_text(str(int(time.time())))
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except Exception as e:
        print("mihomo restart failed:", e, flush=True)
        try:
            flag_path.unlink()
        except Exception:
            pass
        return False
    print("note: requested mihomo restart after failed controller reload:", str(reason)[:200], flush=True)
    deadline = time.time() + 40
    while time.time() < deadline:
        time.sleep(1)
        try:
            new_pid = int(pid_path.read_text().strip())
        except Exception:
            continue
        if new_pid == pid:
            continue
        try:
            controller("/version", timeout=5)
            print("note: mihomo restarted and controller is responding", flush=True)
            return True
        except Exception:
            continue
    print("mihomo restart did not bring the controller back within 40s", flush=True)
    return False



def controller(path, method="GET", payload=None, timeout=15):
    config = cfg()
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        "http://" + CORE_HOST + ":9090" + path, data=data, method=method,
        headers={"Authorization": "Bearer " + config["controller_secret"],
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read()
        return json.loads(body) if body else {}


class CurlTimeout(RuntimeError):
    """The tunnel/query timed out (as opposed to answering badly)."""


def curl_via_socks(port, url, timeout=25):
    config = cfg()
    auth = urllib.parse.quote("verify") + ":" + urllib.parse.quote(config["controller_secret"])
    cmd = ["curl", "-fsSL", "--max-time", str(timeout),
           "--socks5-hostname", f"{auth}@{CORE_HOST}:{port}", url]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
    except subprocess.TimeoutExpired:
        raise CurlTimeout(f"curl timed out after {timeout}s")
    if out.returncode != 0:
        err = (out.stderr or "curl failed").strip()[-300:]
        # curl exit 28 is --max-time expiry; a pure timeout means the
        # volunteer tunnel never came up, so retrying rarely helps.
        if out.returncode == 28 or "timed out" in err.lower():
            raise CurlTimeout(err)
        raise RuntimeError(err)
    return out.stdout


def verify_country(cc, index, port=None):
    """End-to-end check of one candidate line through its socks port.

    ipinfo (exit IP/country) and ippure (residential/fraud) are queried
    in parallel: neither result is needed to ask the other, and serial
    queries doubled the wait on slow volunteer tunnels.
    """
    config = cfg()
    timeout = max(3, int(config.get("verify_timeout_seconds") or 10))
    result = {"ok": False, "checked_at": int(time.time())}
    if not port:
        # Group check (kept for compatibility; refresh no longer needs
        # a separate group round, see refresh()).
        try:
            delay = controller(
                f"/group/HOME-{cc}/delay?url=" +
                urllib.parse.quote("https://www.gstatic.com/generate_204", safe="") +
                "&timeout=15000", timeout=20)
            result["delay_ms"] = delay.get("delay")
        except Exception as e:
            result["delay_error"] = str(e)[:200]
    socks_port = port or (22000 + index)
    def query(url):
        return json.loads(curl_via_socks(socks_port, url, timeout))
    with ThreadPoolExecutor(max_workers=2) as pool:
        info_future = pool.submit(query, "https://ipinfo.io/json")
        pure_future = pool.submit(query, "https://my.ippure.com/v1/info")
        host_future = pool.submit(
            query, "http://ip-api.com/json/?fields=status,countryCode,isp,hosting,mobile,proxy,query")
        try:
            info = info_future.result()
            result.update({"exit_ip": info.get("ip"), "exit_country": info.get("country"),
                           "org": info.get("org"), "city": info.get("city")})
        except CurlTimeout as e:
            result["exit_error"] = str(e)[:200]
            result["timed_out"] = True
        except Exception as e:
            result["exit_error"] = str(e)[:200]
        try:
            pure = pure_future.result()
            result.update({"is_residential": pure.get("isResidential"),
                           "fraud_score": pure.get("fraudScore"),
                           "ippure_ip": pure.get("ip"),
                           "ippure_country": pure.get("countryCode")})
        except Exception as e:
            result["ippure_error"] = str(e)[:200]
        try:
            host = host_future.result()
            if host.get("status") == "success":
                result.update({"hosting": host.get("hosting"), "mobile": host.get("mobile"),
                               "isp": host.get("isp"), "ipapi_ip": host.get("query"),
                               "ipapi_country": host.get("countryCode")})
        except Exception as e:
            result["ipapi_error"] = str(e)[:200]
    # ipinfo rate-limits shared volunteer exits (HTTP 429). The tunnel is
    # still proven live by ip-api / ippure answering through it, so fall
    # back to their exit IP and country instead of failing a working line.
    if not result.get("exit_country"):
        if result.get("ipapi_country") and result.get("ipapi_ip"):
            result["exit_ip"] = result["ipapi_ip"]
            result["exit_country"] = result["ipapi_country"]
            result["exit_source"] = "ip-api"
        elif result.get("ippure_ip") and result.get("ippure_country"):
            result["exit_ip"] = result["ippure_ip"]
            result["exit_country"] = result["ippure_country"]
            result["exit_source"] = "ippure"
    # Live tunnel + exit country match + ippure says residential + not hosting.
    result["ok"] = bool(result.get("exit_ip") and result.get("exit_country") == cc)
    result["residential_ok"] = bool(
        result["ok"] and result.get("is_residential") is True
        and result.get("hosting") is not True)
    return result


# ---- Pool A verification cache -------------------------------------------
# Re-dialling every candidate every round was the slow part of refresh:
# hundreds of volunteer tunnels, most of them already known good or
# known dead. Results are cached per gateway; each round only dials
# candidates that have never been verified, whose OK result aged out
# (spot re-check, so a silently dead line does not stay "online"), or
# whose failure cooldown expired.
def gateway_key(cc, row):
    ovpn = row.get("_ovpn") or {}
    return "|".join(str(x) for x in (
        cc, row.get("IP") or "", ovpn.get("server") or "",
        ovpn.get("port") or "", ovpn.get("proto") or ""))


def load_verify_cache():
    cache = load_json(VERIFY_CACHE_PATH, {})
    return cache if isinstance(cache, dict) else {}


def cached_verification(cache, key, config, now):
    """Return (verification, kind) on a usable cache hit, else (None, why).

    kind is "ok" for a still-fresh verified line, "fail_cooldown" for a
    recently failed line that should not be retried yet.
    """
    entry = cache.get(key)
    if not isinstance(entry, dict):
        return None, "new"
    checked = _as_int(entry.get("checked_at"), 0, 0)
    if not checked or checked > now + 300:
        return None, "new"
    age = now - checked
    if entry.get("ok"):
        if age < int(config.get("verify_cache_hours") or 1) * 3600:
            return {**entry, "cached": True}, "ok"
        return None, "expired_ok"
    if age < int(config.get("verify_fail_cooldown_minutes") or 45) * 60:
        return {**entry, "cached": True}, "fail_cooldown"
    return None, "expired_fail"


def prune_verify_cache(cache, config, now):
    keep = _as_int(config.get("verify_cache_keep_days"), 7, 1) * 86400
    return {k: v for k, v in cache.items()
            if isinstance(v, dict)
            and 0 < _as_int(v.get("checked_at"), 0, 0) <= now + 300
            and now - _as_int(v.get("checked_at"), 0, 0) < keep}


def caddy_text(config, countries):
    """Plain HTTP entry on $PORT (TLS is terminated by DockerFleet/Cloudflare).

    /health is answered by Caddy itself so the platform health check passes
    immediately; country VLESS+WS paths go to mihomo's local listeners;
    everything else (dashboard, /sub/<token>, /clash/<token>) goes to the
    manager on 127.0.0.1:8081.
    """
    routes = []
    for idx, cc in enumerate(countries):
        routes.append(f"""    @ws_{cc.lower()} path /ws/{cc.lower()} /ws/{cc.lower()}/*
    handle @ws_{cc.lower()} {{
        reverse_proxy 127.0.0.1:{21000 + idx}
    }}""")
        for k in range(2, 7):
            routes.append(f"""    @ws_{cc.lower()}{k} path /ws/{cc.lower()}{k} /ws/{cc.lower()}{k}/*
    handle @ws_{cc.lower()}{k} {{
        reverse_proxy 127.0.0.1:{24000 + idx * 8 + (k - 2)}
    }}""")
    body = "\n".join(routes) + f"""
    handle /health {{
        respond "ok" 200
    }}
    handle {{
        reverse_proxy 127.0.0.1:{WEB_PORT}
    }}
    header {{
        X-Content-Type-Options nosniff
        Referrer-Policy no-referrer
        -Server
    }}
"""
    return ("{\n    auto_https off\n    admin " + CADDY_ADMIN + "\n}\n\n"
            ":{$PORT:8080} {\n" + body + "}\n")


def sync_caddy(config, countries):
    """Keep web routing in step with the mined countries and node count."""
    text = caddy_text(config, countries)
    try:
        tmp = DATA / f"Caddyfile.tmp-{secrets.token_hex(4)}"
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(DATA / "Caddyfile")
    except Exception as e:
        print("caddyfile write failed:", e, flush=True)
    try:
        req = urllib.request.Request(
            "http://" + CADDY_ADMIN + "/load", data=text.encode(), method="POST",
            headers={"Content-Type": "text/caddyfile"})
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()
    except Exception as e:
        print("caddy reload deferred:", e, flush=True)


# ---- Pool B: Cloudflare borrowed exit -------------------------------------
# Public landing-pool domains resolve to many candidate hosts. Most are
# datacenter machines; residential exits are screened out by checking the
# ASN/hosting flags and then dialing through the candidate to a
# Cloudflare-fronted trace endpoint, which reports the real exit.
CF_POOL_DOMAINS = {
    "HK": "ProxyIP.HK.CMLiussss.net", "SG": "ProxyIP.SG.CMLiussss.net",
    "JP": "ProxyIP.JP.CMLiussss.net", "KR": "ProxyIP.KR.CMLiussss.net",
    "TW": "ProxyIP.TW.CMLiussss.net", "US": "ProxyIP.US.CMLiussss.net",
    "CA": "ProxyIP.CA.CMLiussss.net", "GB": "ProxyIP.GB.CMLiussss.net",
    "DE": "ProxyIP.DE.CMLiussss.net", "FR": "ProxyIP.FR.CMLiussss.net",
    "NL": "ProxyIP.NL.CMLiussss.net", "SE": "ProxyIP.SE.CMLiussss.net",
    "RU": "ProxyIP.RU.CMLiussss.net", "LV": "ProxyIP.LV.CMLiussss.net",
    "IN": "ProxyIP.IN.CMLiussss.net",
}
CF_TRACE_HOST = "www.cloudflare.com"


def cf_resolve(domain):
    try:
        url = "https://dns.google/resolve?" + urllib.parse.urlencode(
            {"name": domain, "type": "A"})
        req = urllib.request.Request(url, headers={"User-Agent": "jiakuanyun/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        return [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
    except Exception:
        try:
            return sorted({x[4][0] for x in socket.getaddrinfo(domain, 443, socket.AF_INET)})
        except Exception:
            return []


def cf_screen(ips):
    """Batch-check hosting flags; keep non-hosting candidates only."""
    kept = {}
    for i in range(0, len(ips), 100):
        batch = ips[i:i + 100]
        try:
            body = json.dumps([{"query": ip, "fields":
                                "status,query,countryCode,isp,org,as,hosting,proxy,mobile"}
                               for ip in batch]).encode()
            req = urllib.request.Request(
                "http://ip-api.com/batch", data=body,
                headers={"Content-Type": "application/json", "User-Agent": "jiakuanyun/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                rows = json.loads(resp.read().decode())
        except Exception:
            continue
        for row in rows:
            if (row.get("status") == "success" and row.get("hosting") is False
                    and row.get("proxy") is not True):
                kept[row["query"]] = row
    return kept


def cf_trace_verify(ip):
    """Dial through the candidate; the trace endpoint reports the exit."""
    started = time.time()
    try:
        out = subprocess.run(
            ["curl", "-s", "--noproxy", "*", "--max-time", "12",
             "--resolve", f"{CF_TRACE_HOST}:443:{ip}",
             f"https://{CF_TRACE_HOST}/cdn-cgi/trace"],
            capture_output=True, text=True, timeout=20)
        fields = dict(line.split("=", 1) for line in out.stdout.splitlines() if "=" in line)
        if fields.get("ip") and fields.get("loc"):
            return {"exit_ip": fields["ip"], "exit_country": fields["loc"],
                    "delay_ms": int((time.time() - started) * 1000)}
    except Exception:
        pass
    return None


def cf_mine(config):
    """Mine pool B: resolve, screen, dial-verify. Returns verified nodes."""
    if not pool_b_enabled(config):
        return {"updated_at": int(time.time()), "candidates": 0,
                "screened": 0, "verified": 0, "nodes": []}
    candidates = {}
    # Resolve all pool domains in parallel; serial DNS lookups were a
    # visible slice of every refresh round.
    with ThreadPoolExecutor(max_workers=len(CF_POOL_DOMAINS)) as pool:
        resolved = pool.map(lambda item: (item[0], cf_resolve(item[1])),
                            CF_POOL_DOMAINS.items())
        for cc, ips in resolved:
            for ip in ips[:60]:
                candidates.setdefault(ip, cc)
    screened = cf_screen(sorted(candidates))
    nodes = []
    ordered = sorted(screened.items(), key=lambda kv: bool(kv[1].get("proxy")))
    def check(item):
        ip, info = item
        ver = cf_trace_verify(ip)
        if not ver:
            return None
        return {"proxyip": ip, "expected_country": candidates.get(ip),
                "exit_ip": ver["exit_ip"], "exit_country": ver["exit_country"],
                "org": info.get("org") or info.get("isp") or "",
                "asn": info.get("as") or "", "hosting": False,
                "proxy_flag": bool(info.get("proxy")),
                "delay_ms": ver["delay_ms"], "checked_at": int(time.time())}
    with ThreadPoolExecutor(max_workers=12) as pool:
        for node in pool.map(check, ordered[:80]):
            if node:
                nodes.append(node)
    consumer = ("telecom", "broadband", "netvigator", "hkt", "pccw", "comcast",
                "verizon", "spectrum", "rogers", "bell", "telus", "kddi",
                "softbank", "broadnnet", "hinet", "chunghwa", "singtel",
                "starhub", "virgin", "vodafone", "orange", "telefonica",
                "cable", "fiber", "fibre", "dsl", "communications")
    def score(node):
        org = (node.get("org") or "").lower()
        value = 0
        if any(k in org for k in consumer):
            value += 100
        if node["exit_ip"] == node["proxyip"]:
            value += 20
        if node["proxy_flag"]:
            value -= 50
        return value
    for node in nodes:
        node["score"] = score(node)
    nodes.sort(key=lambda n: (-n["score"], n["delay_ms"]))
    # Keep the best few exits per country (not just one): the dashboard
    # groups pool B by country, and a wider list also makes the
    # "current landing still alive" check in cf_sync less flaky.
    # Only the single published landing enters the subscription.
    by_country = {}
    for node in nodes:
        bucket = by_country.setdefault(node["exit_country"], [])
        if len(bucket) < 3:
            bucket.append(node)
    kept = [node for bucket in by_country.values() for node in bucket]
    kept.sort(key=lambda n: (-n["score"], n["delay_ms"]))
    return {"updated_at": int(time.time()), "candidates": len(candidates),
            "screened": len(screened), "verified": len(nodes),
            "nodes": kept}


class CfApiError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def cf_api(config, method, path, payload=None, raw=None, content_type=None):
    url = "https://api.cloudflare.com/client/v4" + path
    headers = {"Authorization": "Bearer " + config["cf_api_token"]}
    data = raw
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode())
        except Exception:
            body = {}
        raise CfApiError(f"HTTP {e.code}: {body.get('errors') or 'request failed'}",
                         status=e.code)
    if body.get("success") is False:
        raise CfApiError(f"api refused: {body.get('errors')}")
    return body


def _cf_pages_env(config, proxyip):
    return {"UUID": {"type": "plain_text", "value": config["uuid"]},
            "PROXYIP": {"type": "plain_text", "value": proxyip},
            "JIAKUANYUN": {"type": "plain_text", "value": "1"}}


def cf_deploy(config, proxyip):
    """Deploy the pool B front door as a Cloudflare Pages project.

    Pages, not Workers: on fresh accounts the workers.dev channel can be
    silently blocked (every request 1101, even a hello worker) while the
    Pages channel works. Discipline is deploy once, change rarely:
    UUID/PROXYIP are decided before deployment and set in one pass, and
    this is only called when the landing host is dead or nothing is
    deployed yet, subject to the throttle/cooldown in cf_sync. If the
    project already exists with the same env, return its pages.dev host
    without redeploying at all.

    PROXYIP is a bare, dial-verified landing IP, never a pool domain:
    a domain resolves to a rotating pool, so the real exit would be
    unverified and could silently become datacenter or another country.
    """
    account = config["cf_account_id"]
    name = config.get("cf_pages_project") or ""
    if not name:
        # Unique per instance: a fixed "home-relay" collides with the
        # user's own projects and with other jiakuanyun instances
        # sharing one CF account, and deploying would overwrite them.
        name = "home-relay-" + secrets.token_hex(3)
        config["cf_pages_project"] = name
    base = f"/accounts/{account}/pages/projects"
    project = None
    try:
        project = cf_api(config, "GET", f"{base}/{name}").get("result") or {}
    except CfApiError as e:
        if e.status != 404:
            raise
    if project is None:
        env = _cf_pages_env(config, proxyip)
        deployment_config = {"env_vars": env,
                             "compatibility_date": "2025-04-01",
                             "compatibility_flags": ["nodejs_compat"]}
        created = cf_api(config, "POST", base, {
            "name": name, "production_branch": "main",
            "deployment_configs": {"production": deployment_config,
                                   "preview": deployment_config}})
        project = created.get("result") or {}
    else:
        configs = project.get("deployment_configs") or {}
        production = configs.get("production") or {}
        env_vars = production.get("env_vars") or {}
        current = {k: (v or {}).get("value") for k, v in env_vars.items()}
        # Ownership: only take over a project that is ours (marker env
        # or same UUID). A same-named foreign project is never touched.
        if current.get("JIAKUANYUN") != "1" and current.get("UUID") != config["uuid"]:
            raise CfApiError(
                f"Pages project {name} already exists and is not owned "
                "by jiakuanyun; refusing to overwrite it. Change "
                "cf_pages_project in data/config.json or use another "
                "CF account.", status=409)
        if current.get("UUID") == config["uuid"] and current.get("PROXYIP") == proxyip:
            # Env already as wanted. Only skip deployment if a
            # successful production deployment actually exists; a
            # half-finished first deploy must be completed, not
            # reported as online.
            latest = project.get("latest_deployment") or {}
            stage = ((latest.get("latest_stage") or {}).get("status")
                     or latest.get("status") or "")
            if stage == "success":
                return project.get("subdomain") or f"{name}.pages.dev"
        merged = dict(env_vars)
        merged.update(_cf_pages_env(config, proxyip))
        deployment_config = {"env_vars": merged,
                             "compatibility_date": "2025-04-01",
                             "compatibility_flags": ["nodejs_compat"]}
        cf_api(config, "PATCH", f"{base}/{name}", {
            "deployment_configs": {"production": deployment_config,
                                   "preview": deployment_config}})
    worker = (Path(__file__).parent / "cf-worker.js").read_bytes()
    index = b"home-relay\n"
    manifest = {"/index.html": hashlib.md5(index).hexdigest()}
    boundary = "----pages" + secrets.token_hex(8)
    body = b""
    # _worker.js must be its own multipart field (Pages advanced mode);
    # putting it in the manifest serves it as a static file instead.
    for field, filename, ctype, content in (
            ("manifest", None, "application/json", json.dumps(manifest).encode()),
            ("_worker.js", "_worker.js", "application/javascript+module", worker),
            ("/index.html", "index.html", "text/html", index)):
        disp = f'form-data; name="{field}"'
        if filename:
            disp += f'; filename="{filename}"'
        body += (f"--{boundary}\r\nContent-Disposition: {disp}\r\n"
                 f"Content-Type: {ctype}\r\n\r\n").encode() + content + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    cf_api(config, "POST", f"{base}/{name}/deployments",
           raw=body, content_type=f"multipart/form-data; boundary={boundary}")
    return project.get("subdomain") or f"{name}.pages.dev"


def _cf_front_door_alive(host):
    """Probe the pages.dev front door itself. A deleted project or a
    blocked front door must not stay "alive" just because the landing
    IP still appears in this round's mining list."""
    if not host:
        return False
    try:
        req = urllib.request.Request(
            f"https://{host}/", headers={"User-Agent": "jiakuanyun/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except Exception:
        return False


def _cf_error_is_abuse(exc):
    """Only abuse-style refusals earn the long cooldown. Credential
    mistakes (401/403), ownership conflicts (409), CF 5xx and local
    network failures must not lock pool B for a week."""
    if isinstance(exc, CfApiError):
        if exc.status in (401, 403, 404, 409):
            return False
        if exc.status and exc.status >= 500:
            return False
        text = str(exc).lower()
        return any(k in text for k in
                   ("abuse", "blocked", "1101", "suspended", "restricted"))
    return False


def cf_sync(config, pool_state, old_published=None):
    """Keep the front door pointed at a verified landing host.

    Low-risk rules, in order: a live landing is never changed; without
    credentials nothing is deployed; after an abuse refusal no new
    attempt is made for cf_block_cooldown_days; redeploys are at most
    one per cf_redeploy_min_hours. A temporarily offline pool B node is
    always preferred over risking the Cloudflare account. A mining
    round that finds nothing keeps the previous published node instead
    of yanking it from the subscription.
    """
    if not pool_b_enabled(config):
        return None
    nodes = pool_state.get("nodes") or []
    now = int(time.time())
    current = config.get("cf_proxyip") or ""
    alive = next((n for n in nodes if n["proxyip"] == current), None)
    if not nodes:
        pool_state["deploy_status"] = "no_nodes"
        if old_published and config.get("cf_pages_host"):
            return old_published
        return alive
    if config.get("cf_pages_host") and alive:
        if _cf_front_door_alive(config["cf_pages_host"]):
            pool_state["deploy_status"] = "alive"
            return alive
        pool_state["deploy_status"] = "front_door_down"
        # Front door is gone but landing is fine: fall through to a
        # redeploy of the SAME landing, still throttled below.
    if not (config.get("cf_account_id") and config.get("cf_api_token")):
        pool_state["deploy_status"] = "no_credentials"
        return alive or old_published
    blocked_at = _as_int(config.get("cf_blocked_at"), 0, 0)
    cooldown = _as_int(config.get("cf_block_cooldown_days"), 7, 0) * 86400
    if blocked_at and now - blocked_at < cooldown:
        pool_state["deploy_status"] = "blocked_cooldown"
        pool_state["deploy_retry_after"] = blocked_at + cooldown
        return old_published
    deployed_at = _as_int(config.get("cf_deployed_at"), 0, 0)
    min_interval = _as_int(config.get("cf_redeploy_min_hours"), 24, 0) * 3600
    if deployed_at and now - deployed_at < min_interval:
        pool_state["deploy_status"] = "throttled"
        pool_state["deploy_retry_after"] = deployed_at + min_interval
        return old_published
    # Highest score first (consumer ISP, exit == landing, no proxy flag),
    # lowest delay within that tier: the most stable landing available.
    # If only the front door died, redeploy the same landing.
    if alive and pool_state.get("deploy_status") == "front_door_down":
        best = alive
    else:
        best = max(nodes, key=lambda n: (n.get("score", 0), -n.get("delay_ms", 999999)))
    try:
        host = cf_deploy(config, best["proxyip"])
    except Exception as e:
        if _cf_error_is_abuse(e):
            def mark_blocked(fresh):
                fresh["cf_blocked_at"] = now
            update_config(mark_blocked)
            pool_state["deploy_status"] = "blocked"
            pool_state["deploy_retry_after"] = now + cooldown
            print("cf deploy refused (abuse), cooling down:", e, flush=True)
        else:
            pool_state["deploy_status"] = "deploy_error"
            print("cf deploy failed (no cooldown):", e, flush=True)
        pool_state["deploy_error"] = str(e)[:300]
        return old_published
    def mark_deployed(fresh):
        fresh["cf_pages_host"] = host
        fresh["cf_proxyip"] = best["proxyip"]
        fresh["cf_pages_project"] = config.get("cf_pages_project") or fresh.get("cf_pages_project", "")
        fresh["cf_deployed_at"] = now
        fresh["cf_blocked_at"] = 0
    update_config(mark_deployed)
    config["cf_pages_host"] = host
    config["cf_proxyip"] = best["proxyip"]
    pool_state["deploy_status"] = "deployed"
    return best


class _PoolBDisabled(Exception):
    pass


def refresh(reason="scheduled"):
    if not refresh_lock.acquire(blocking=False):
        return {"ok": False, "error": "refresh already running"}
    started = int(time.time())
    phases = {}
    previous_doc = None
    publish_fn = None
    def mark(name, since):
        phases[name] = round(time.time() - since, 1)
        return time.time()
    try:
        phase_t = time.time()
        config = cfg()
        rows = fetch_gateways()
        # Default: only the countries the user picked. Auto-discovery
        # (opt-in, capped) adds other countries from the volunteer
        # list; mining up to 40 countries overwhelmed 1C1G boxes.
        countries = list(config["countries"])
        if config.get("auto_discover_countries"):
            counts = {}
            for row in rows:
                cc = (row.get("CountryShort") or "").strip().upper()
                if len(cc) == 2:
                    counts[cc] = counts.get(cc, 0) + 1
            extras = sorted((cc for cc in counts if cc not in countries),
                            key=lambda cc: -counts[cc])
            countries = (countries + extras)[:config["max_countries"]]
        wanted = int(config["candidates_per_country"])
        pool_rows = mirror_pool_rows(countries, int(config["mirror_pool_per_country"]),
                                     {r.get("IP") for r in rows})
        rows = rows + pool_rows
        selected = select_gateways(rows, countries, wanted)
        doc, meta = build_mihomo(selected, config, countries, stage="candidate")
        if not doc["proxies"]:
            raise RuntimeError("no usable gateways selected; keeping previous config")
        phase_t = mark("fetch_select", phase_t)
        def publish(document):
            CANDIDATE_PATH.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
            os.chmod(CANDIDATE_PATH, 0o600)
            test = subprocess.run(
                [MIHOMO_BIN, "-t", "-d", str(DATA), "-f", str(CANDIDATE_PATH)],
                capture_output=True, text=True, timeout=60)
            if test.returncode != 0:
                raise RuntimeError("mihomo config test failed: " + (test.stdout + test.stderr)[-800:])
            CANDIDATE_PATH.replace(MIHOMO_PATH)
            os.chmod(MIHOMO_PATH, 0o600)
            last_error = None
            for _ in range(15):
                try:
                    controller("/configs?force=true", "PUT", {"path": str(MIHOMO_PATH)}, timeout=30)
                    last_error = None
                    break
                except Exception as e:
                    last_error = e
                    time.sleep(2)
            if last_error:
                print("controller reload deferred:", last_error, flush=True)
                # start.sh supervises Mihomo: it restarts it on the new
                # mihomo.yaml when the restart flag is present, and keeps
                # the container alive. Without a restart the running core
                # would keep the old config (initially REJECT-only).
                if restart_mihomo_for_reload(last_error):
                    last_error = None
            time.sleep(3)

        previous_doc = load_json(MIHOMO_PATH, None)
        publish_fn = publish
        publish(doc)
        phase_t = mark("publish_candidates", phase_t)
        # Phase 2: verify candidates, but only the ones that need it.
        # Already-verified lines reuse the cache; recently failed lines
        # cool down; new/expired candidates are dialled for real.
        verify_started = time.time()
        now = int(time.time())
        cache = load_verify_cache()
        jobs, results = [], {}
        cache_hits = cache_ok = cache_fail = 0
        for idx, cc in enumerate(countries):
            for n, row in enumerate(selected.get(cc, [])):
                key = gateway_key(cc, row)
                hit, kind = cached_verification(cache, key, config, now)
                if hit is not None:
                    if hit.get("ok") and not hit.get("residential_ok"):
                        hit = {**hit, "ok": False}
                    results.setdefault(cc, {})[n] = hit
                    cache_hits += 1
                    if kind == "ok":
                        cache_ok += 1
                    else:
                        cache_fail += 1
                else:
                    jobs.append((cc, idx, n, row, key))
        def check(job):
            cc, idx, n, row, key = job
            ver = verify_country(cc, idx, port=23000 + idx * 10 + n)
            if not ver.get("ok") and not ver.get("timed_out"):
                # Connected but answered badly (wrong exit country, one
                # query failed): volunteer tunnels often fail the first
                # TLS handshake while warming up, one retry rescues real
                # lines. A pure timeout means the tunnel never came up;
                # retrying it only drags the round out.
                time.sleep(1)
                retry = verify_country(cc, idx, port=23000 + idx * 10 + n)
                if retry.get("ok") or ver.get("exit_ip") is None:
                    ver = retry
            ver["ok"] = bool(ver.get("residential_ok"))
            return cc, n, key, ver
        fresh_ok = fresh_fail = 0
        if jobs:
            workers = config["verify_concurrency"]
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for cc, n, key, ver in pool.map(check, jobs):
                    results.setdefault(cc, {})[n] = ver
                    cache[key] = {**ver, "cc": cc}
                    if ver.get("ok"):
                        fresh_ok += 1
                    else:
                        fresh_fail += 1
        cache = prune_verify_cache(cache, config, int(time.time()))
        try:
            save_json(VERIFY_CACHE_PATH, cache)
        except Exception as e:
            print("verify cache save failed:", e, flush=True)
        total_candidates = sum(len(selected.get(cc, [])) for cc in countries)
        verify_elapsed = time.time() - verify_started
        verify_stats = {"candidates": total_candidates,
                        "cache_hits": cache_hits, "cache_ok": cache_ok,
                        "cache_fail_cooldown": cache_fail,
                        "fresh": len(jobs), "fresh_ok": fresh_ok,
                        "fresh_fail": fresh_fail,
                        "elapsed_seconds": round(verify_elapsed, 1)}
        print(f"verify: candidates={total_candidates} cache_hits={cache_hits} "
              f"(ok={cache_ok} fail_cooldown={cache_fail}) fresh={len(jobs)} "
              f"fresh_ok={fresh_ok} fresh_fail={fresh_fail} "
              f"elapsed={verify_elapsed:.1f}s", flush=True)
        phase_t = mark("verify", phase_t)
        filtered = {}
        for cc in countries:
            ranked = []
            for n, row in enumerate(selected.get(cc, [])):
                ver = (results.get(cc) or {}).get(n, {})
                quality = 0
                if ver.get("ok"): quality += 100
                if ver.get("is_residential") is True: quality += 30
                if ver.get("fraud_score") is not None:
                    quality -= min(safe_num(ver["fraud_score"]), 100)
                row["_verification"] = ver
                ranked.append((quality, row))
            ranked.sort(key=lambda x: x[0], reverse=True)
            # A verified line stays even with a high fraud score; the
            # score only ranks lines. Keeping dead lines ahead of a
            # verified one would break the fallback group.
            # Only lines that passed live tunnel + country + residential checks.
            good = [row for _, row in ranked
                    if (row.get("_verification") or {}).get("ok")
                    and (row.get("_verification") or {}).get("residential_ok")]
            filtered[cc] = good[:int(config["per_country"])]
        # Second chance: a country whose first candidates all failed
        # (typically US/VN, filled only from the accumulated mirror pool,
        # where the mirror's "verified" flag can be hours stale) gets the
        # next batch of ranked mirror candidates dialled, one batch only,
        # so memory stays at the first-pass level.
        missing = [cc for cc in countries if not filtered.get(cc)]
        if missing:
            tried = {row.get("IP") for cc in countries for row in selected.get(cc, [])}
            rest = [r for r in rows if r.get("IP") not in tried]
            extra = select_gateways(rest, missing, wanted)
            extra = {cc: v for cc, v in extra.items() if v}
            if extra:
                print("second chance for", ",".join(sorted(extra)),
                      {cc: len(v) for cc, v in extra.items()}, flush=True)
                doc2, _ = build_mihomo(extra, config, countries, stage="candidate")
                publish(doc2)
                jobs2 = []
                now2 = int(time.time())
                res2 = {}
                for idx, cc in enumerate(countries):
                    for n, row in enumerate(extra.get(cc, [])):
                        key = gateway_key(cc, row)
                        hit, kind = cached_verification(cache, key, config, now2)
                        if hit is not None:
                            if hit.get("ok") and not hit.get("residential_ok"):
                                hit = {**hit, "ok": False}
                            res2.setdefault(cc, {})[n] = hit
                        else:
                            jobs2.append((cc, idx, n, row, key))
                if jobs2:
                    with ThreadPoolExecutor(max_workers=config["verify_concurrency"]) as pool:
                        for cc, n, key, ver in pool.map(check, jobs2):
                            res2.setdefault(cc, {})[n] = ver
                            cache[key] = {**ver, "cc": cc}
                try:
                    save_json(VERIFY_CACHE_PATH, prune_verify_cache(cache, config, int(time.time())))
                except Exception as e:
                    print("verify cache save failed:", e, flush=True)
                for cc in missing:
                    good = []
                    for n, row in enumerate(extra.get(cc, [])):
                        ver = (res2.get(cc) or {}).get(n, {})
                        row["_verification"] = ver
                        if ver.get("ok") and ver.get("residential_ok"):
                            good.append(row)
                    good.sort(key=lambda r: (r["_verification"].get("is_residential") is True,
                                             -min(safe_num(r["_verification"].get("fraud_score")), 100)),
                              reverse=True)
                    filtered[cc] = good[:int(config["per_country"])]
                    print(f"second chance {cc}: {len(filtered[cc])} verified residential", flush=True)
                phase_t = mark("second_chance", phase_t)
        selected = filtered
        doc, meta = build_mihomo(selected, config, countries, stage="active")
        sync_caddy(config, countries)
        for cc in countries:
            for item, row in zip(meta.get(cc, []), selected.get(cc, [])):
                item["verification"] = row.get("_verification") or {}
        publish(doc)
        phase_t = mark("publish_filtered", phase_t)
        # No separate group verification round: the country's status is
        # assembled from its best candidate result above (preferring a
        # verified non-datacenter exit, matching what the subscription
        # will actually publish). Re-dialling the fallback group here
        # duplicated phase 2 and kept countries "待验证" for minutes.
        country_state = {}
        for cc in countries:
            gateways = meta.get(cc, [])
            vers = [g.get("verification") or {} for g in gateways]
            verification = (
                next((v for v in vers
                      if v.get("ok") and v.get("is_residential") is not False), None)
                or next((v for v in vers if v.get("ok")), None)
                or (vers[0] if vers else
                    {"ok": False, "checked_at": int(time.time()),
                     "error": "no gateway available"}))
            if gateways and not verification.get("ok"):
                verification = {**verification,
                                "error": verification.get("error")
                                or "no verified gateway this round"}
            country_state[cc] = {"name": COUNTRY_NAMES.get(cc, cc), "flag": flag(cc),
                                 "gateways": gateways, "verification": verification}
        state = {"ok": True, "reason": reason, "updated_at": int(time.time()),
                 "started_at": started, "source_rows": len(rows),
                 "verify_stats": verify_stats,
                 "countries_order": countries, "countries": country_state}
        # Pool B mines every round too (pool_mode=ab only); a failure
        # keeps the previous pool.
        try:
            if not pool_b_enabled(config):
                raise _PoolBDisabled
            pool_state = cf_mine(config)
            old_pool = (load_json(STATE_PATH, {}).get("cf_pool") or {})
            published = cf_sync(config, pool_state,
                                old_published=old_pool.get("published"))
            pool_state["published"] = published
            state["cf_pool"] = pool_state
            print("cf pool:", pool_state["candidates"], "candidates,",
                  pool_state["verified"], "verified, published",
                  bool(published and config.get("cf_pages_host")), flush=True)
        except _PoolBDisabled:
            pass  # pool A only: no cf_pool in state, no CF node anywhere
        except Exception as e:
            old = load_json(STATE_PATH, {})
            if old.get("cf_pool"):
                state["cf_pool"] = old["cf_pool"]
            print("cf pool mining failed:", e, flush=True)
        mark("cf_pool", phase_t)
        state["refresh_phases"] = phases
        print(f"refresh done: reason={reason} phases={phases} "
              f"total_elapsed={time.time() - started:.1f}s", flush=True)
        save_json(STATE_PATH, state)
        return state
    except Exception as e:
        # If candidates were already switched live and verification
        # then blew up, put the previous verified config back instead
        # of leaving unverified lines serving the subscription.
        if previous_doc and publish_fn:
            try:
                publish_fn(previous_doc)
                print("restored previous mihomo config after failure", flush=True)
            except Exception as restore_error:
                print("restore previous config failed:", restore_error, flush=True)
        old = load_json(STATE_PATH, {})
        if not isinstance(old, dict):
            old = {}
        old.update({"ok": False, "last_error": str(e)[:1000],
                    "last_error_at": int(time.time()), "reason": reason})
        try:
            save_json(STATE_PATH, old)
        except Exception as save_error:
            print("state save failed:", save_error, flush=True)
        print("refresh failed:", e, flush=True)
        return old
    finally:
        refresh_lock.release()


def public_base(config):
    scheme, host, port = config["public_scheme"], config["public_host"], int(config["public_port"])
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def node_name(cc, suffix=""):
    return f"{flag(cc)} {COUNTRY_NAMES.get(cc, cc)}家宽{suffix}".strip()


def effective_countries(config, state):
    order = state.get("countries_order") or []
    return order if order else list(config["countries"])


def subscription_nodes(config):
    state = load_json(STATE_PATH, {})
    nodes = []
    for cc in effective_countries(config, state):
        item = (state.get("countries") or {}).get(cc) or {}
        gateways = item.get("gateways") or []
        if not gateways:
            continue
        group_ver = item.get("verification") or {}
        first_ver = (gateways[0].get("verification") or {}) if gateways else {}
        # Only verified residential exits enter the subscription.
        # is_residential must be True: unknown (ippure query failed)
        # is not good enough to present a line as residential.
        if first_ver.get("ok") and first_ver.get("is_residential") is True:
            nodes.append((cc, ""))
        elif group_ver.get("ok") and group_ver.get("is_residential") is True:
            nodes.append((cc, ""))
        for k in range(2, min(len(gateways), 6) + 1):
            ver = gateways[k - 1].get("verification") or {}
            if ver.get("ok") and ver.get("is_residential") is True:
                nodes.append((cc, str(k)))
    return nodes


# ---- Subscription liveness probe ------------------------------------
# A verified volunteer line can die minutes later; the verify cache
# (1h) alone would keep serving it. Before a subscription is handed
# out, each published line gets a quick end-to-end probe through its
# socks verify port (generate_204, short timeout, parallel). Lines
# that fail are dropped from THIS response only; state is untouched,
# so a transient hiccup does not delete a good line permanently.
# Results are cached briefly so repeated subscription pulls (clients
# auto-update) do not re-probe every time.
_probe_cache = {"at": 0, "alive": {}, "state_at": None}
_probe_lock = threading.Lock()
_probe_run_lock = threading.Lock()


def _probe_port(port, timeout):
    """True if a generate_204 comes back through this socks port.

    Google first, gstatic second: a single slow or blocked 204 endpoint
    must not mark a working residential line dead.
    """
    for url in ("https://www.google.com/generate_204",
                "https://www.gstatic.com/generate_204"):
        try:
            curl_via_socks(port, url, timeout=timeout)
            return True
        except Exception:
            continue
    return False


def _probe_line(cc, idx, suffix, line_count=1):
    # suffix "" is the country fallback group (socks 22000+idx).
    # Suffix k (2..6) is the fallback group starting at gateway index
    # k-1 (0-based); its own verify port is 23000+idx*10+(k-1).
    #
    # A fallback group whose first member just dropped can take longer
    # than one short probe to fail over, and right after a config reload
    # every OpenVPN session reconnects. So a failed probe is retried, and
    # the country's other verified line ports are tried before the node
    # is dropped: the node is only dropped when none of the country's
    # verified lines answers.
    line_count = max(1, min(int(line_count or 1), 6))
    line_ports = [23000 + idx * 10 + n for n in range(line_count)]
    if suffix == "":
        ports = [22000 + idx] + line_ports
    else:
        own = 23000 + idx * 10 + (int(suffix) - 1)
        ports = [own, 22000 + idx] + [p for p in line_ports if p != own]
    for attempt, timeout in enumerate((10, 15)):
        for port in ports:
            if _probe_port(port, timeout):
                return True
        if attempt == 0:
            time.sleep(2)
    return False


def live_subscription_nodes(config):
    nodes = subscription_nodes(config)
    if not nodes:
        return nodes
    state = load_json(STATE_PATH, {})
    if not isinstance(state, dict):
        state = {}
    order = effective_countries(config, state)
    ttl = config["probe_cache_seconds"]
    state_at = state.get("updated_at")
    now = time.time()

    def cached():
        with _probe_lock:
            if (now - _probe_cache["at"] < ttl and _probe_cache["alive"]
                    and _probe_cache["state_at"] == state_at):
                return _probe_cache["alive"]
        return None

    def apply(alive):
        live = [(cc, suf) for cc, suf in nodes if alive.get((cc, suf), True)]
        # Never hand out an empty subscription because probing itself
        # failed (core down, network blip): fall back to verified list.
        return live or nodes

    hit = cached()
    if hit is not None:
        return apply(hit)
    # Singleflight: concurrent subscription pulls share one probe run.
    with _probe_run_lock:
        now = time.time()
        hit = cached()
        if hit is not None:
            return apply(hit)
        counts = {}
        for cc in order:
            item = (state.get("countries") or {}).get(cc) or {}
            counts[cc] = len(item.get("gateways") or [])
        jobs = [(cc, order.index(cc) if cc in order else 0, suf, counts.get(cc, 1))
                for cc, suf in nodes]
        alive = {}
        # Few parallel probes: each one is a curl process plus tunnel
        # traffic, and a burst of them on a 256 MB container slowed the
        # very lines being probed.
        with ThreadPoolExecutor(max_workers=min(3, len(jobs))) as pool:
            for (cc, suf), ok in zip(nodes,
                                     pool.map(lambda j: _probe_line(*j), jobs)):
                alive[(cc, suf)] = ok
        with _probe_lock:
            _probe_cache["at"] = time.time()
            _probe_cache["alive"] = alive
            _probe_cache["state_at"] = state_at
    dropped = [f"{cc}{suf}" for (cc, suf), ok in alive.items() if not ok]
    if dropped:
        print("subscription probe dropped:", ",".join(dropped), flush=True)
    return apply(alive)


def vless_link(cc, config, suffix=""):
    q = {"encryption": "none", "type": "ws", "path": f"/ws/{cc.lower()}{suffix}"}
    if config["public_scheme"] == "https":
        q.update({"security": "tls", "sni": config["public_host"], "host": config["public_host"]})
    return (f"vless://{config['uuid']}@{config['public_host']}:{config['public_port']}?"
            + urllib.parse.urlencode(q, safe="/") + "#" + urllib.parse.quote(node_name(cc, suffix)))


def cf_node(config):
    """Published pool B node, only while its landing host stays verified."""
    if not pool_b_enabled(config):
        return None
    state = load_json(STATE_PATH, {})
    pool_state = state.get("cf_pool") or {}
    published = pool_state.get("published")
    if not published or not config.get("cf_pages_host"):
        return None
    if published.get("proxyip") != config.get("cf_proxyip"):
        return None
    return published


def cf_node_name(node):
    cc = node.get("exit_country") or ""
    return f"{flag(cc)} CF借出口{COUNTRY_NAMES.get(cc, cc)}".strip()


def cf_vless_link(config, node):
    host = config["cf_pages_host"]
    q = {"encryption": "none", "type": "ws", "path": "/",
         "security": "tls", "sni": host, "host": host}
    return (f"vless://{config['uuid']}@{host}:443?"
            + urllib.parse.urlencode(q) + "#"
            + urllib.parse.quote(cf_node_name(node)))


def clash_yaml(config):
    lines = ["mixed-port: 7890", "allow-lan: false", "mode: rule", "proxies:"]
    names = []
    for cc, suffix in live_subscription_nodes(config):
        name = node_name(cc, suffix); names.append(name)
        lines += [f"  - name: {json.dumps(name, ensure_ascii=False)}", "    type: vless",
                  f"    server: {config['public_host']}", f"    port: {config['public_port']}",
                  f"    uuid: {config['uuid']}", "    udp: true",
                  f"    tls: {'true' if config['public_scheme'] == 'https' else 'false'}",
                  f"    servername: {config['public_host']}",
                  "    network: ws", "    ws-opts:", f"      path: /ws/{cc.lower()}{suffix}"]
        if True:  # always TLS now
            lines += ["      headers:", f"        Host: {config['public_host']}"]
    node = cf_node(config)
    if node:
        name = cf_node_name(node); names.append(name)
        host = config["cf_pages_host"]
        lines += [f"  - name: {json.dumps(name, ensure_ascii=False)}", "    type: vless",
                  f"    server: {host}", "    port: 443",
                  f"    uuid: {config['uuid']}", "    udp: true",
                  "    tls: true", f"    servername: {host}",
                  "    network: ws", "    ws-opts:", "      path: /",
                  "      headers:", f"        Host: {host}"]
    if not names:
        # First mining round may not have finished; an empty proxy
        # group makes some clients reject the whole subscription.
        names = ["DIRECT"]
    lines += ["proxy-groups:", "  - name: 家宽云", "    type: select", "    proxies:"]
    lines += [f"      - {json.dumps(n, ensure_ascii=False)}" for n in names]
    lines += ["rules:", "  - MATCH,家宽云", ""]
    return "\n".join(lines)


def password_ok(password, encoded):
    try:
        algo, iterations, salt, digest = encoded.split("$", 3)
        calc = hashlib.pbkdf2_hmac(algo, password.encode(), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(calc.hex(), digest)
    except Exception:
        return False


def session_value(config):
    msg = (f"admin:v{config.get('session_version', 1)}:"
           + config["sub_token"]).encode()
    return hmac.new(config["controller_secret"].encode(), msg, hashlib.sha256).hexdigest()


def qr_svg(url):
    try:
        import segno
        out = io.BytesIO()
        segno.make(url, error="m").save(out, kind="svg", scale=6, border=4,
                                         dark="#000000", light="#ffffff")
        return out.getvalue().decode()
    except Exception:
        return ""


def sub_block(label, url, key):
    svg = qr_svg(url)
    download = ""
    if svg:
        download = (f'<a class=dl download="jiakuanyun-{key}-qr.svg" '
                    f'href="data:image/svg+xml;base64,{base64.b64encode(svg.encode()).decode()}">下载二维码</a>')
    return f"""<p>{label}</p><code class=copy id=sub-{key}>{html.escape(url)}</code>
    <div class=actions><button type=button onclick="copySub('sub-{key}',this)">一键复制</button>
    <button type=button onclick="toggleQr('qr-{key}',this)">二维码</button>{download}</div>
    <div class=qr id=qr-{key} hidden>{svg}</div>"""


def mask_ip(ip):
    parts = str(ip or "").split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return "***"


def dashboard(config, state, is_admin):
    cards = []
    for cc in effective_countries(config, state):
        item = (state.get("countries") or {}).get(cc, {})
        ver = item.get("verification") or {}
        gateways = item.get("gateways") or []
        status = "在线" if ver.get("ok") else ("待验证" if gateways else "暂无线路")
        cls = "ok" if ver.get("ok") else ("warn" if gateways else "bad")
        rows = "".join(
            f"<li><code>{html.escape(g.get('ip','') if is_admin else mask_ip(g.get('ip','')))}</code><span>{html.escape((g.get('operator') or '')[:42])}</span>"
            f"<b>{g.get('speed_mbps',0)} Mbps</b></li>" for g in gateways)
        detail = ""
        if ver.get("exit_ip"):
            exit_ip = ver["exit_ip"] if is_admin else mask_ip(ver["exit_ip"])
            detail = (f"出口 {html.escape(str(exit_ip))} · {html.escape(str(ver.get('org') or ''))}"
                      f" · 延迟 {ver.get('delay_ms') or '-'}ms")
            if ver.get("is_residential") is not None:
                detail += f" · 住宅 {ver['is_residential']} · 欺诈分 {ver.get('fraud_score')}"
        cards.append(f"""<section class=card><div class=head><h2>{flag(cc)} {COUNTRY_NAMES.get(cc,cc)}</h2>
        <span class="badge {cls}">{status}</span></div><p>{html.escape(detail or '等待本轮端到端验证')}</p>
        <ul>{rows or '<li>本轮没有合格网关，不用别国顶替</li>'}</ul></section>""")
    pool_state = state.get("cf_pool") or {}
    pool_nodes = (pool_state.get("nodes") or []) if pool_b_enabled(config) else []
    if pool_nodes:
        published = pool_state.get("published") or {}
        live = bool(published and config.get("cf_pages_host")
                    and published.get("proxyip") == config.get("cf_proxyip"))
        deploy_status = pool_state.get("deploy_status") or ""
        status = "在线" if live else {
            "throttled": "落地已失效，节流等待重部署",
            "blocked": "部署被拒，冷却中",
            "blocked_cooldown": "部署被拒，冷却中",
            "no_credentials": "已挖到，未填 CF 账号",
            "deploy_error": "部署失败，下一轮自动重试",
            "front_door_down": "前台失效，等待重部署",
            "no_nodes": "本轮没挖到可用落地",
        }.get(deploy_status, "已挖到，待部署前台")
        cls = "ok" if live else "warn"
        # Group exits by country, like pool A: one card per country.
        # The published country comes first; the rest keep mining order
        # (score, then delay). One Pages front door binds one landing,
        # so only the published exit is in the subscription.
        groups = {}
        for n in pool_nodes:
            groups.setdefault(n.get("exit_country") or "", []).append(n)
        published_cc = published.get("exit_country") if live else None
        ordered_cc = sorted(groups, key=lambda cc: cc != published_cc)
        published_note = ""
        if live:
            pub_ip = published.get("proxyip", "") if is_admin else mask_ip(published.get("proxyip", ""))
            published_note = (f"当前发布：{flag(published_cc)} "
                              f"{COUNTRY_NAMES.get(published_cc, published_cc)}"
                              f"（{html.escape(str(pub_ip))}），"
                              "已进入订阅；其余国家为已验证出口。")
        cards.append(f"""<section class=card><div class=head><h2>☁️ CF借出口</h2>
        <span class="badge {cls}">{status}</span></div>
        <p>公开落地池筛出的真家宽出口，只对套 Cloudflare 的网站生效；候选 {pool_state.get('candidates',0)} 个，实拨验证通过 {pool_state.get('verified',0)} 个，按国家分组如下。{published_note}</p>
        </section>""")
        for cc in ordered_cc:
            exits = groups[cc]
            is_published = live and cc == published_cc
            badge = "发布中" if is_published else f"{len(exits)} 个出口"
            badge_cls = "ok" if is_published else "warn"
            detail = ("当前订阅发布中，只对套 Cloudflare 的网站生效"
                      if is_published else "实拨验证通过，暂未发布")
            rows = ""
            for n in exits:
                mark = (" · <span class=ok>发布中</span>"
                        if is_published
                        and n.get("proxyip") == published.get("proxyip") else "")
                rows += (f"<li><code>{html.escape(n.get('exit_ip','') if is_admin else mask_ip(n.get('exit_ip','')))}</code>"
                         f"<span>{html.escape((n.get('org') or '')[:42])}{mark}</span>"
                         f"<b>{n.get('delay_ms','-')}ms</b></li>")
            cards.append(f"""<section class=card><div class=head><h2>{flag(cc)} {COUNTRY_NAMES.get(cc, cc)} · CF借出口</h2>
        <span class="badge {badge_cls}">{badge}</span></div><p>{detail}</p>
        <ul>{rows}</ul></section>""")
    updated = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(state.get("updated_at", 0))) if state.get("updated_at") else "尚未完成"
    admin = ""
    if is_admin:
        base = public_base(config)
        admin = f"""<section class=panel><h2>管理员</h2>
        {sub_block('小火箭订阅', base + '/sub/' + config['sub_token'], 'shadowrocket')}
        {sub_block('Clash Meta 订阅', base + '/clash/' + config['sub_token'], 'clash')}
        <form method=post action=/admin/refresh><button>立即拉新换血</button></form>
        <form method=post action=/admin/logout><button>退出登录</button></form></section>"""
    else:
        admin = """<section class=panel><h2>管理员登录</h2><form method=post action=/admin/login>
        <input type=password name=password placeholder=管理员密码 required><button>登录</button></form></section>"""
    error = f"<p class=error>{html.escape(state.get('last_error',''))}</p>" if state.get("last_error") else ""
    return f"""<!doctype html><html lang=zh-CN data-theme=dark><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>家宽云</title>
<script>try{{document.documentElement.dataset.theme=localStorage.getItem('jiakuanyun-theme')||'dark'}}catch(e){{}}</script>
<style>
:root{{--bg:#070a09;--glow:#12301d;--card:rgba(16,23,19,.92);--line:#213028;--text:#edf7f0;--muted:#9db3a5;--green:#00ff41;--warn:#ffd166;--bad:#ff6b6b;--code:#b7ffc7;--field:#0a0f0c;--shadow:#0008}}
html[data-theme=light]{{--bg:#f4f7f4;--glow:#d9f2df;--card:rgba(255,255,255,.94);--line:#cfe0d4;--text:#12211a;--muted:#5a7264;--green:#00a82e;--warn:#b97d00;--bad:#d92d20;--code:#007a22;--field:#eef4ef;--shadow:#9db3a555}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at top,var(--glow),var(--bg) 55%);color:var(--text);font-family:system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif}}
main{{max-width:1180px;margin:auto;padding:34px 18px 60px}}h1{{font-size:44px;margin:0}}h1 span{{color:var(--green)}}
.sub{{color:var(--muted);margin:8px 0 26px}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:16px}}
.card,.panel{{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:20px;box-shadow:0 16px 40px var(--shadow)}}
.head{{display:flex;justify-content:space-between;align-items:center}}h2{{margin:0}}.badge{{border:1px solid var(--line);border-radius:999px;padding:4px 10px;font-size:13px}}
.ok{{color:var(--green)}}.warn{{color:var(--warn)}}.bad{{color:var(--bad)}}p{{color:var(--muted);line-height:1.6}}
ul{{list-style:none;padding:0;margin:14px 0 0}}li{{display:grid;grid-template-columns:118px 1fr auto;gap:8px;padding:9px 0;border-top:1px solid var(--line);font-size:13px}}
li span{{color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}code{{color:var(--code);word-break:break-all}}
.panel{{margin-top:16px}}input,button{{font:inherit;border-radius:10px;padding:11px 14px}}input{{background:var(--field);color:var(--text);border:1px solid var(--line);min-width:240px}}
button{{background:var(--green);border:0;font-weight:700;cursor:pointer;margin-left:8px}}.copy{{display:block;background:var(--field);border:1px solid var(--line);padding:12px;border-radius:10px}}
#theme-toggle{{position:fixed;top:16px;right:16px;margin:0;background:var(--card);color:var(--text);border:1px solid var(--line);font-weight:400;z-index:10}}
.actions{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0 4px}}.actions button{{margin:0}}
.actions .dl{{color:var(--green);text-decoration:none;border:1px solid var(--line);border-radius:10px;padding:11px 14px;background:var(--card)}}
.qr{{margin:12px 0}}.qr svg{{width:260px;height:260px;max-width:80vw;background:#fff;padding:16px;box-sizing:content-box}}
.error{{color:var(--bad)}}footer{{color:var(--muted);font-size:13px;margin-top:24px;line-height:1.7}}
@media(max-width:640px){{h1{{font-size:34px}}li{{grid-template-columns:1fr auto}}li span{{display:none}}button{{margin:8px 0 0}}#theme-toggle{{margin:0}}}}
</style></head><body><button id=theme-toggle type=button>白天</button><main><h1>家宽<span>云</span></h1>
<p class=sub>自动挖取多国志愿者家庭宽带出口 · 固定订阅 · 废线自动切换 · 最后更新 {updated}</p>{error}
<div class=grid>{''.join(cards)}</div>{admin}
<footer>志愿者出口会下线或更换 IP，系统会自动测活、切换和拉新，但不能承诺永不波动。请勿用公共志愿者出口登录主力银行、券商或大额支付账号。</footer>
</main><script>
var t=document.getElementById('theme-toggle');
function paint(){{t.textContent=document.documentElement.dataset.theme==='light'?'黑夜':'白天'}}
t.onclick=function(){{var next=document.documentElement.dataset.theme==='light'?'dark':'light';
document.documentElement.dataset.theme=next;try{{localStorage.setItem('jiakuanyun-theme',next)}}catch(e){{}}paint()}};
paint();
function copySub(id,btn){{var text=document.getElementById(id).textContent.trim();
function done(){{btn.textContent='已复制';setTimeout(function(){{btn.textContent='一键复制'}},1600)}}
if(navigator.clipboard&&navigator.clipboard.writeText){{navigator.clipboard.writeText(text).then(done,function(){{fallback()}})}}else{{fallback()}}
function fallback(){{var ta=document.createElement('textarea');ta.value=text;document.body.appendChild(ta);
ta.select();try{{document.execCommand('copy');done()}}catch(e){{btn.textContent='复制失败，长按链接复制'}}ta.remove()}}}}
function toggleQr(id,btn){{var el=document.getElementById(id);el.hidden=!el.hidden;
btn.textContent=el.hidden?'二维码':'收起二维码'}}
</script></body></html>"""


_login_failures = {}
_login_lock = threading.Lock()


def _login_blocked(ip):
    now = time.time()
    with _login_lock:
        hits = [t for t in _login_failures.get(ip, []) if now - t < 600]
        _login_failures[ip] = hits
        return len(hits) >= 10


def _login_failed(ip):
    with _login_lock:
        _login_failures.setdefault(ip, []).append(time.time())


class Handler(BaseHTTPRequestHandler):
    server_version = "jiakuanyun/1.0"

    def log_message(self, fmt, *args):
        # Never log subscription tokens: /sub/<token> and /clash/<token>
        # in docker logs would hand the subscription to anyone who
        # sees a log screenshot.
        msg = fmt % args
        msg = re.sub(r"/(sub|clash)/[^\s]+", r"/\1/<redacted>", msg)
        print(self.address_string(), msg, flush=True)

    def send_body(self, body, status=200, content_type="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def is_admin(self):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        morsel = jar.get("jiakuanyun_admin")
        return bool(morsel and hmac.compare_digest(morsel.value, session_value(cfg())))

    def do_GET(self):
        try:
            self._get()
        except Exception as e:
            print("GET failed:", e, flush=True)
            try:
                self.send_body("服务暂时出错，请稍后重试。", 500,
                               "text/plain; charset=utf-8")
            except Exception:
                pass

    def _get(self):
        config, state = cfg(), load_json(STATE_PATH, {})
        if not isinstance(state, dict):
            state = {}
        path = urllib.parse.urlparse(self.path).path
        if path == "/health":
            return self.send_body(json.dumps({
                "ok": True,
                "updated_at": state.get("updated_at"),
                "last_error_at": state.get("last_error_at"),
                "refreshing": refresh_lock.locked(),
            }), content_type="application/json")
        if path == "/api/status":
            if not self.is_admin():
                return self.send_body("未登录", 403, "text/plain; charset=utf-8")
            return self.send_body(json.dumps(state, ensure_ascii=False),
                                  content_type="application/json")
        if path == "/sub/" + config["sub_token"]:
            links = [vless_link(cc, config, suffix)
                     for cc, suffix in live_subscription_nodes(config)]
            node = cf_node(config)
            if node:
                links.append(cf_vless_link(config, node))
            links = "\n".join(links)
            return self.send_body(base64.b64encode(links.encode()).decode(),
                                  content_type="text/plain; charset=utf-8")
        if path == "/clash/" + config["sub_token"]:
            return self.send_body(clash_yaml(config),
                                  content_type="text/yaml; charset=utf-8")
        if path == "/":
            return self.send_body(dashboard(config, state, self.is_admin()))
        return self.send_body("not found", 404, "text/plain")

    def do_POST(self):
        try:
            self._post()
        except Exception as e:
            print("POST failed:", e, flush=True)
            try:
                self.send_body("服务暂时出错，请稍后重试。", 500,
                               "text/plain; charset=utf-8")
            except Exception:
                pass

    def _post(self):
        config = cfg()
        length = _as_int(self.headers.get("Content-Length"), 0, 0, 10000)
        form = urllib.parse.parse_qs(
            self.rfile.read(length).decode("utf-8", "ignore"))
        path = urllib.parse.urlparse(self.path).path
        if path == "/admin/login":
            ip = self.client_address[0]
            if _login_blocked(ip):
                return self.send_body("登录失败次数太多，请 10 分钟后再试。",
                                      429, "text/plain; charset=utf-8")
            password = (form.get("password") or [""])[0]
            if password_ok(password, config["admin_password_hash"]):
                cookie = (f"jiakuanyun_admin={session_value(config)}; "
                          "Path=/; HttpOnly; SameSite=Lax; Max-Age=604800")
                if config["public_scheme"] == "https":
                    cookie += "; Secure"
                return self.send_body("", 303, headers={
                    "Location": "/", "Set-Cookie": cookie})
            _login_failed(ip)
            time.sleep(1)
            return self.send_body("密码错误", 403, "text/plain; charset=utf-8")
        if path == "/admin/logout":
            cookie = ("jiakuanyun_admin=; Path=/; HttpOnly; SameSite=Lax; "
                      "Max-Age=0")
            return self.send_body("", 303, headers={
                "Location": "/", "Set-Cookie": cookie})
        if path == "/admin/refresh":
            if not self.is_admin():
                return self.send_body("未登录", 403, "text/plain; charset=utf-8")
            if refresh_lock.locked():
                return self.send_body("正在刷新中，请稍等几分钟再看。",
                                      200, "text/plain; charset=utf-8")
            threading.Thread(target=refresh, args=("manual",),
                             daemon=True).start()
            return self.send_body("", 303, headers={"Location": "/"})
        return self.send_body("not found", 404, "text/plain")


def scheduler():
    while True:
        try:
            refresh("scheduled")
        except Exception as e:
            # A dead scheduler thread would leave the site looking
            # healthy while nodes silently stop updating.
            print("scheduler round failed:", e, flush=True)
        try:
            minutes = cfg()["refresh_minutes"]
        except Exception:
            minutes = 45
        time.sleep(minutes * 60)


def bootstrap_config_from_env():
    """Build the runtime config from environment variables (no secrets in repo)."""
    uuid = (os.environ.get("UUID") or "").strip()
    sub_token = (os.environ.get("SUB_TOKEN") or "").strip()
    admin = (os.environ.get("ADMIN_TOKEN") or os.environ.get("ADMIN_PASSWORD") or "").strip()
    public_host = (os.environ.get("PUBLIC_HOST") or "").strip()
    if not public_host and os.environ.get("ALTARE_URL"):
        public_host = urllib.parse.urlparse(os.environ["ALTARE_URL"].strip()).hostname or ""
    missing = [k for k, v in (("UUID", uuid), ("SUB_TOKEN", sub_token),
                              ("PUBLIC_HOST", public_host)) if not v]
    if missing:
        raise RuntimeError("missing required environment variables: " + ", ".join(missing))
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", uuid):
        raise RuntimeError("UUID env var is not a valid UUID")
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", sub_token):
        raise RuntimeError("SUB_TOKEN env var must be 8-128 chars of [A-Za-z0-9_-]")
    if not admin:
        admin = secrets.token_urlsafe(18)
        print("note: ADMIN_TOKEN not set; dashboard login disabled for this start", flush=True)
        admin_enabled = False
    else:
        admin_enabled = True
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", admin.encode(), salt, 200000)
    countries = [c.strip().upper() for c in
                 (os.environ.get("COUNTRIES") or "US").split(",") if c.strip()]
    config = {
        "uuid": uuid,
        "sub_token": sub_token,
        "controller_secret": secrets.token_hex(16),
        "admin_password_hash": "sha256$200000$" + salt.hex() + "$" + digest.hex() if admin_enabled else "",
        "public_host": public_host,
        # DockerFleet/Cloudflare terminate TLS: clients use wss on 443.
        "public_scheme": "https",
        "public_port": _as_int(os.environ.get("PUBLIC_PORT"), 443, 1, 65535),
        "countries": countries,
        "per_country": _as_int(os.environ.get("PER_COUNTRY"), 3, 1, 6),
        "candidates_per_country": _as_int(os.environ.get("CANDIDATES_PER_COUNTRY"), 4, 1, 9),
        "mirror_pool_per_country": _as_int(os.environ.get("MIRROR_POOL_PER_COUNTRY"), 10, 0, 12),
        "verify_concurrency": _as_int(os.environ.get("VERIFY_CONCURRENCY"), 2, 1, 8),
        "refresh_minutes": _as_int(os.environ.get("REFRESH_MINUTES"), 45, 5, 10080),
        "pool_mode": "a",
        "auto_discover_countries": False,
    }
    DATA.mkdir(parents=True, exist_ok=True)
    save_json(CONFIG_PATH, config)


def main():
    bootstrap_config_from_env()
    config = cfg()  # raises with a clear message if config is corrupt
    if not MIHOMO_PATH.exists():
        # A valid placeholder lets Mihomo start before the first refresh finishes.
        doc, _ = build_mihomo({}, config, stage="active")
        save_json(MIHOMO_PATH, doc)
    else:
        # DATA_DIR can survive a container restart, but bootstrap writes a new
        # controller secret on every start. Align the saved mihomo.yaml (and the
        # socks verify listeners' password) with it before Mihomo starts,
        # otherwise every controller reload is rejected with HTTP 401.
        try:
            doc = load_json(MIHOMO_PATH, None)
            if isinstance(doc, dict) and doc.get("secret") != config["controller_secret"]:
                doc["secret"] = config["controller_secret"]
                for lst in doc.get("listeners") or []:
                    for user in lst.get("users") or []:
                        if user.get("username") == "verify":
                            user["password"] = config["controller_secret"]
                save_json(MIHOMO_PATH, doc)
                print("note: aligned saved mihomo.yaml with the new controller secret", flush=True)
        except Exception as e:
            print("mihomo.yaml secret alignment failed:", e, flush=True)
    try:
        state = load_json(STATE_PATH, {})
        sync_caddy(cfg(), effective_countries(cfg(), state))
    except Exception as e:
        print("initial caddy sync deferred:", e, flush=True)
    # Failed checks recorded before a restart may be stale (for example,
    # recorded while the controller rejected reloads). Recheck them on start;
    # every line still has to pass live verification before being published.
    try:
        startup_cache = load_verify_cache()
        kept = {k: v for k, v in startup_cache.items()
                if not isinstance(v, dict) or v.get("ok")}
        if len(kept) != len(startup_cache):
            save_json(VERIFY_CACHE_PATH, kept)
            print(f"note: cleared {len(startup_cache) - len(kept)} failed verification cache entries on startup", flush=True)
    except Exception as e:
        print("startup verification cache cleanup failed:", e, flush=True)
    (DATA / "manager.ready").write_text("ready\n", encoding="utf-8")
    threading.Thread(target=scheduler, daemon=True).start()
    print(f"manager listening on 127.0.0.1:{WEB_PORT}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", WEB_PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
