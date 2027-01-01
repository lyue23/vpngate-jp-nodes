#!/usr/bin/env python3
"""VPN Gate Japan residential node probe, author-style path.

Runs on GitHub Actions (never on the owner's machine):
  fetch official VPN Gate CSV -> filter JP residential TCP candidates
  -> register a fresh free WARP account with wgcf (or use $WARP_PROFILE)
  -> Mihomo: WARP (WireGuard) dialer -> OpenVPN tunnel -> HTTPS 204
  -> speed test the fastest -> write JP-住宅轮换.ovpn + nodes.json

If WARP registration / handshake fails, falls back to direct OpenVPN
probing and marks method="direct" in nodes.json (never silently).
Stdlib only. Secrets (WARP private key) live only in a temp Mihomo
config that is deleted afterwards and are never printed or committed.
"""
import argparse, base64, csv, io, json, os, re, socket, ssl, struct
import subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
MIHOMO = os.path.join(HERE, "tools", "mihomo")
CTRL = "http://127.0.0.1:19090"
MIXED = 17890
CSV_URL = "https://www.vpngate.net/api/iphone/"
MAX_CANDIDATES = 150
KEEP = 16          # usque: one config holds at most 16 remotes
MIN_KEEP = 6       # fewer passes than this: keep previous outputs


# ---------- minimal SOCKS5 + TLS fetch through Mihomo mixed port ----------
def socks_fetch(host, path="/", port=443, timeout=30):
    t0 = time.time()
    s = socket.create_connection(("127.0.0.1", MIXED), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise ConnectionError("socks greeting failed")
    hb = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", port))
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise ConnectionError(f"socks connect reply {head!r}")
    atyp = head[3]
    if atyp == 1: s.recv(4)
    elif atyp == 3: s.recv(s.recv(1)[0])
    elif atyp == 4: s.recv(16)
    s.recv(2)
    ctx = ssl.create_default_context()
    ss = ctx.wrap_socket(s, server_hostname=host)
    ss.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                f"User-Agent: vpngate-jp-probe\r\nConnection: close\r\n\r\n").encode())
    data = b""
    while True:
        chunk = ss.recv(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > 2_000_000:
            break
    ss.close()
    head_b, _, body = data.partition(b"\r\n\r\n")
    status = head_b.split(b"\r\n")[0].decode("latin1") if head_b else ""
    if b"transfer-encoding: chunked" in head_b.lower():
        out, rest = b"", body
        while rest:
            line, _, rest = rest.partition(b"\r\n")
            try:
                n = int(line.strip(), 16)
            except Exception:
                break
            if n == 0:
                break
            out += rest[:n]
            rest = rest[n + 2:]
        body = out
    return status, body, time.time() - t0


def http_json(url, timeout=10, method="GET", data=None):
    req = urllib.request.Request(
        url, method=method,
        data=json.dumps(data).encode() if data else None,
        headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        body = r.read().decode()
        return json.loads(body) if body else {}


def yaml_str(s):
    return json.dumps(s)  # JSON string is a valid YAML double-quoted string


# ---------- VPN Gate candidates ----------
def parse_ovpn(text):
    out = {"proto": "tcp", "remote": None, "cipher": "AES-128-CBC",
           "data_ciphers": None, "auth": "SHA1"}
    blocks, cur = {}, None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"<(ca|cert|key)>", s)
        if m:
            cur = m.group(1); blocks[cur] = []; continue
        if re.match(r"</(ca|cert|key)>", s):
            cur = None; continue
        if cur:
            blocks[cur].append(line); continue
        p = s.split()
        if not p:
            continue
        if p[0] == "proto" and len(p) > 1:
            out["proto"] = p[1].lower()
        elif p[0] == "remote" and len(p) > 1 and out["remote"] is None:
            out["remote"] = (p[1], int(p[2]) if len(p) > 2 and p[2].isdigit() else 1194)
        elif p[0] == "cipher" and len(p) > 1:
            out["cipher"] = p[1]
        elif p[0] == "data-ciphers" and len(p) > 1:
            out["data_ciphers"] = p[1].split(":")
        elif p[0] == "auth" and len(p) > 1:
            out["auth"] = p[1]
    out["blocks"] = {k: "\n".join(v) for k, v in blocks.items()}
    return out


def fetch_candidates():
    req = urllib.request.Request(CSV_URL, headers={"User-Agent": "vpngate-jp-probe"})
    with urllib.request.urlopen(req, timeout=60) as r:
        text = r.read().decode("utf-8", "replace")
    lines = [l.lstrip("#") if l.startswith("#HostName") else l
             for l in text.splitlines() if not l.startswith("*")]
    nodes = []
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        if row.get("CountryShort") != "JP":
            continue
        kind = "datacenter" if row["HostName"].lower().startswith("public-vpn") else "residential"
        try:
            ovpn_text = base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode(
                "utf-8", "replace")
        except Exception:
            continue
        o = parse_ovpn(ovpn_text)
        if not o["remote"] or not {"ca", "cert", "key"} <= set(o["blocks"]):
            continue
        if not o["proto"].startswith("tcp"):
            continue
        def num(k, default=0):
            try:
                return float(row.get(k) or default)
            except Exception:
                return default
        nodes.append({
            "name": f"JP-{row['HostName']}", "hostname": row["HostName"], "kind": kind,
            "ip": row["IP"], "host": o["remote"][0], "port": o["remote"][1],
            "score": num("Score"), "ping": num("Ping", 9999),
            "speed_bps": num("Speed"), "sessions": num("NumVpnSessions"),
            "ovpn_text": ovpn_text, "ovpn_parsed": o,
        })
    # Prefer fast, low-ping, not-overloaded volunteers.
    nodes.sort(key=lambda n: ((0 if n["kind"]=="residential" else 50) -(n["speed_bps"] / 1e6) + n["ping"] / 10
                              + n["sessions"] * 2))
    seen, uniq = set(), []
    for n in nodes:
        if n["ip"] in seen:
            continue
        seen.add(n["ip"])
        uniq.append(n)
    return uniq[:MAX_CANDIDATES]


# ---------- WARP carrier (fresh wgcf registration or $WARP_PROFILE) ----------
def parse_wg_profile(text):
    """Parse wgcf-profile.conf into a Mihomo wireguard outbound dict."""
    kv = {}
    for line in text.splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    addrs = [a.strip() for a in kv.get("Address", "").split(",") if a.strip()]
    endpoint = kv.get("Endpoint", "engage.cloudflareclient.com:2408")
    host, _, port = endpoint.rpartition(":")
    out = {
        "name": "WARP", "type": "wireguard",
        "server": host or endpoint, "port": int(port) if port.isdigit() else 2408,
        "private-key": kv["PrivateKey"], "public-key": kv["PublicKey"],
        "mtu": int(kv.get("MTU", "1280")), "udp": True,
        "persistent-keepalive": 25,
    }
    for a in addrs:
        if ":" in a:
            out["ipv6"] = a
        else:
            out["ip"] = a
    if kv.get("Reserved"):
        out["reserved"] = [int(x) for x in kv["Reserved"].replace(",", " ").split()]
    return out


def register_warp():
    """Fresh free WARP account via wgcf; returns outbound or None."""
    profile_env = os.environ.get("WARP_PROFILE", "").strip()
    if profile_env:
        print("WARP: using $WARP_PROFILE secret", flush=True)
        return parse_wg_profile(profile_env)
    wgcf = os.path.join(HERE, "tools", "wgcf")
    if not os.path.exists(wgcf):
        print("WARP: wgcf binary missing, will probe direct", flush=True)
        return None
    work = os.path.join(HERE, "tools", "wgcf-work")
    os.makedirs(work, exist_ok=True)
    try:
        subprocess.run([wgcf, "register", "--accept-tos"], cwd=work,
                       check=True, capture_output=True, timeout=120)
        subprocess.run([wgcf, "generate"], cwd=work,
                       check=True, capture_output=True, timeout=60)
        text = open(os.path.join(work, "wgcf-profile.conf")).read()
        print("WARP: fresh wgcf registration ok", flush=True)
        return parse_wg_profile(text)
    except Exception as e:
        print(f"WARP: registration failed ({type(e).__name__}), direct fallback",
              flush=True)
        return None
    finally:
        for f in ("wgcf-account.toml", "wgcf-profile.conf"):
            try:
                os.remove(os.path.join(work, f))
            except OSError:
                pass


# ---------- Mihomo config + probing ----------
def build_config(nodes, warp):
    proxies = []
    if warp:
        proxies.append(warp)
    for n in nodes:
        o, b = n["ovpn_parsed"], n["ovpn_parsed"]["blocks"]
        p = {
            "name": n["name"], "type": "openvpn",
            "server": o["remote"][0], "port": o["remote"][1],
            "proto": o["proto"], "dev": "tun", "cipher": o["cipher"],
            "data-ciphers": o["data_ciphers"] or [o["cipher"]],
            "auth": o["auth"], "ca": b["ca"], "cert": b["cert"], "key": b["key"],
            "ping": 10, "ping-restart": 60, "handshake-timeout": 25,
            "udp": True, "remote-dns-resolve": True,
            "dns": ["1.1.1.1", "8.8.8.8"],
        }
        if warp:
            p["dialer-proxy"] = "WARP"
        proxies.append(p)
    names = (["WARP"] if warp else []) + [n["name"] for n in nodes]
    lines = [f"mixed-port: {MIXED}", "allow-lan: false", "mode: global",
             "log-level: warning", "external-controller: 127.0.0.1:19090",
             "ipv6: false", "proxies:"]
    for p in proxies:
        lines.append(f"  - name: {yaml_str(p['name'])}")
        for k, v in p.items():
            if k == "name":
                continue
            lines.append(f"    {k}: {json.dumps(v)}")
    lines += ["proxy-groups:", "  - name: GLOBAL", "    type: select",
              f"    proxies: {json.dumps(names)}", "rules:", "  - MATCH,GLOBAL"]
    return "\n".join(lines) + "\n"


def select(name):
    http_json(CTRL + "/proxies/GLOBAL", method="PUT", data={"name": name}, timeout=5)


def probe_all(nodes, warp):
    cfg_path = os.path.join(HERE, "tools", "probe-config.yaml")
    os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
    with open(cfg_path, "w") as f:
        f.write(build_config(nodes, warp))
    os.chmod(cfg_path, 0o600)
    log = open(os.path.join(HERE, "tools", "mihomo.log"), "w")
    proc = subprocess.Popen([MIHOMO, "-f", cfg_path, "-d",
                             os.path.join(HERE, "tools")],
                            stdout=log, stderr=subprocess.STDOUT)
    warp_check, results = {}, []
    try:
        for _ in range(50):
            try:
                http_json(CTRL + "/version", timeout=2)
                break
            except Exception:
                time.sleep(0.3)
        if warp:
            for attempt in range(4):
                try:
                    select("WARP")
                    status, body, dt = socks_fetch(
                        "www.cloudflare.com", "/cdn-cgi/trace", timeout=30)
                    trace = dict(l.split("=", 1) for l in body.decode().splitlines()
                                 if "=" in l)
                    warp_check = {"ok": trace.get("warp") in ("on", "plus"),
                                  "loc": trace.get("loc"),
                                  "ms": round(dt * 1000)}
                    break
                except Exception as e:
                    warp_check = {"ok": False, "error": type(e).__name__}
                    time.sleep(5)
            print("WARP carrier:", json.dumps(warp_check), flush=True)
            if not warp_check.get("ok"):
                return warp_check, None  # caller retries direct
        for n in nodes:
            res = {k: n[k] for k in ("name", "hostname", "ip", "host", "port", "kind")}
            try:
                select(n["name"])
                status, body, dt = socks_fetch(
                    "www.gstatic.com", "/generate_204", timeout=35)
                res["delay_ms"] = round(dt * 1000)
                res["tunnel_ok"] = "204" in status
                if not res["tunnel_ok"]:
                    res["error"] = f"unexpected_status {status}"
            except Exception as e:
                res["tunnel_ok"] = False
                res["error"] = type(e).__name__
            results.append(res)
            print(json.dumps({k: res.get(k) for k in
                              ("name", "tunnel_ok", "delay_ms", "error")}),
                  flush=True)
        # Speed-test the 40 fastest tunnels, keep the best KEEP overall.
        passed = sorted([r for r in results if r["tunnel_ok"]],
                        key=lambda r: r["delay_ms"])[:40]
        by_name = {n["name"]: n for n in nodes}
        for res in passed:
            try:
                select(res["name"])
                status, body, dt = socks_fetch("api.ipify.org", "/", timeout=20)
                if "200" in status:
                    res["exit_ip"] = body.decode().strip()
                status, body, dt = socks_fetch(
                    "speed.cloudflare.com", "/__down?bytes=524288", timeout=35)
                if "200" in status and len(body) > 100000:
                    res["speed_kbps"] = round(len(body) * 8 / dt / 1000)
            except Exception:
                pass
            res["ovpn_text"] = by_name[res["name"]]["ovpn_text"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        log.close()
        try:
            os.remove(cfg_path)
        except OSError:
            pass
    return warp_check, results


# ---------- outputs ----------
def write_outputs(results, method, warp_check):
    passed = [r for r in results if r["tunnel_ok"] and r.get("ovpn_text")]
    passed.sort(key=lambda r: -(r.get("speed_kbps") or 0))
    kept = passed[:KEEP]
    if len(kept) < MIN_KEEP:
        print(f"only {len(kept)} passed (<{MIN_KEEP}); keeping previous outputs")
        return False
    # Rotation config: first node's template, remotes in speed order.
    # No connect-retry / remote-random: usque rejects those directives.
    base = kept[0]["ovpn_text"]
    remotes = "\n".join(f"remote {r['host']} {r['port']}" for r in kept)
    rotation = re.sub(r"^remote\s+\S+\s+\d+.*$", remotes, base,
                      count=1, flags=re.M)
    rotation = re.sub(r"^(remote-random|connect-retry.*)\s*$", "", rotation,
                      flags=re.M)
    with open(os.path.join(HERE, "JP-住宅轮换.ovpn"), "w") as f:
        f.write(rotation)
    nodes_json = {
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": method,  # "warp->openvpn" (author-style) or "direct"
        "warp_check": warp_check,
        "candidates": len(results),
        "passed": len(passed),
        "nodes": [{k: r.get(k) for k in
                   ("hostname", "ip", "host", "port", "kind", "delay_ms",
                    "speed_kbps", "exit_ip")} for r in kept],
    }
    with open(os.path.join(HERE, "nodes.json"), "w") as f:
        json.dump(nodes_json, f, ensure_ascii=False, indent=1)
    # Mihomo subscription: same nodes as openvpn proxies + url-test group.
    lines = ["mixed-port: 7890", "allow-lan: false", "mode: rule",
             "log-level: info", "ipv6: true", "proxies:"]
    names = []
    for i, r in enumerate(kept, 1):
        o = parse_ovpn(r["ovpn_text"]); b = o["blocks"]
        name = f"JP-住宅{i:02d}"
        names.append(name)
        p = {"name": name, "type": "openvpn", "server": r["host"],
             "port": r["port"], "proto": o["proto"], "dev": "tun",
             "cipher": o["cipher"],
             "data-ciphers": o["data_ciphers"] or [o["cipher"]],
             "auth": o["auth"], "ca": b["ca"], "cert": b["cert"],
             "key": b["key"], "udp": True, "remote-dns-resolve": True,
             "dns": ["1.1.1.1", "8.8.8.8"]}
        lines.append(f"  - name: {yaml_str(name)}")
        for k, v in p.items():
            if k != "name":
                lines.append(f"    {k}: {json.dumps(v)}")
    lines += ["proxy-groups:",
              "  - name: 节点选择", "    type: select",
              f"    proxies: {json.dumps(['自动选择'] + names + ['DIRECT'], ensure_ascii=False)}",
              "  - name: 自动选择", "    type: url-test",
              f"    proxies: {json.dumps(names, ensure_ascii=False)}",
              "    url: http://www.gstatic.com/generate_204",
              "    interval: 300",
              "rules:", "  - GEOIP,CN,DIRECT", "  - MATCH,节点选择"]
    with open(os.path.join(HERE, "mihomo.yaml"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"kept {len(kept)} nodes, method={method}")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-warp", action="store_true",
                    help="skip WARP carrier, probe direct")
    a = ap.parse_args()
    nodes = fetch_candidates()
    print(f"JP residential TCP candidates: {len(nodes)}", flush=True)
    if not nodes:
        print("no candidates; keeping previous outputs")
        return
    warp = None if a.no_warp else register_warp()
    method, warp_check, results = "direct", {}, None
    if warp:
        # Try the registered endpoint, then alternate WARP UDP ports.
        for port in [warp["port"], 2408, 500, 1701, 4500]:
            warp_try = dict(warp, port=port)
            warp_check, results = probe_all(nodes, warp_try)
            if results is not None:
                method = "warp->openvpn"
                break
            print(f"WARP port {port} unreachable, trying next", flush=True)
    if results is None:
        print("probing direct (no WARP carrier)", flush=True)
        warp_check, results = probe_all(nodes, None)
        method = "direct"
    write_outputs(results, method, warp_check)


if __name__ == "__main__":
    main()
