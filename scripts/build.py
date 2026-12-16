import os, re, json, base64, urllib.parse
import requests, yaml

SOURCES = [l.strip() for l in open("sources.txt", encoding="utf-8") if l.strip() and not l.startswith("#")]
os.makedirs("dist", exist_ok=True)

VMESS_CIPHERS = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}

def safe_filename(url):
    name = urllib.parse.unquote(os.path.basename(urllib.parse.urlparse(url).path))
    name = re.sub(r"\.(txt|ya?ml)$", "", name, flags=re.I)
    name = re.sub(r"[^\w\-.+]", "_", name)
    return name + ".yaml"

def fix_bad_yaml_colons(text):
    # Экранирует значения с ": " без кавычек (частая причина line 47 mapping values)
    out = []
    for line in text.splitlines():
        m = re.match(r'^(\s*(?:-\s*)?[\w\-]+:\s*)([^"\'|>\s].*?:\s.*)$', line)
        if m:
            val = m.group(2).replace('\\', '\\\\').replace('"', '\\"')
            line = f'{m.group(1)}"{val}"'
        out.append(line)
    return "\n".join(out)

def sanitize_proxies(proxies):
    clean = []
    for p in proxies:
        if not isinstance(p, dict):
            continue
        if not p.get("name") or not p.get("server") or not p.get("port"):
            continue
        p["name"] = str(p["name"])
        if p.get("type") == "vmess":
            cipher = p.get("cipher") or p.get("security")
            if cipher in (None, "", "null") or str(cipher).lower() not in VMESS_CIPHERS:
                p["cipher"] = "auto"
            else:
                p["cipher"] = str(cipher)
            p.pop("security", None)  # в Clash для vmess это cipher, а не security
        clean.append(p)
    return clean

def parse_txt(text):
    proxies = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("vmess://"):
            try:
                b64 = line[8:] + "=" * (-len(line[8:]) % 4)
                d = json.loads(base64.b64decode(b64).decode("utf-8", "ignore"))
                scy = d.get("scy") or d.get("security")
                if scy in (None, "", "null") or str(scy).lower() not in VMESS_CIPHERS:
                    scy = "auto"
                proxies.append({
                    "name": d.get("ps") or "vmess",
                    "type": "vmess",
                    "server": d["add"],
                    "port": int(d["port"]),
                    "uuid": d["id"],
                    "alterId": int(d.get("aid", 0) or 0),
                    "cipher": "auto",
                    "udp": True
                })
            except Exception as e:
                print("skip vmess:", e)
        elif line.startswith("ss://"):
            try:
                raw = line[5:]
                name = "ss-node"
                if "#" in raw:
                    raw, name = raw.split("#", 1)
                    name = urllib.parse.unquote(name)
                if "@" not in raw:
                    raw = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "ignore")
                else:
                    userinfo, hostpart = raw.split("@", 1)
                    if ":" not in userinfo:
                        userinfo = base64.b64decode(userinfo + "=" * (-len(userinfo) % 4)).decode("utf-8", "ignore")
                    raw = f"{userinfo}@{hostpart}"
                userinfo, hostpart = raw.split("@", 1)
                method, password = userinfo.split(":", 1)
                host, port = hostpart.split(":", 1)
                proxies.append({
                    "name": name, "type": "ss",
                    "server": host, "port": int(port),
                    "cipher": method, "password": password, "udp": True
                })
            except Exception as e:
                print("skip ss:", e)
    return proxies

def main():
    for url in SOURCES:
        print("Fetching:", url)
        r = requests.get(url, timeout=40)
        r.raise_for_status()
        text = r.text.strip()

        # Если файл завёрнут в общий base64
        if "://" not in text and "proxies:" not in text:
            try:
                dec = base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "ignore")
                if "://" in dec or "proxies:" in dec:
                    text = dec
            except Exception:
                pass

        data = None
        if "proxies:" in text or text.startswith("mixed-port:"):
            fixed = fix_bad_yaml_colons(text)
            try:
                data = yaml.safe_load(fixed)
            except Exception as e:
                print(f"YAML parse failed for {url}: {e}")
                continue

        if isinstance(data, dict) and "proxies" in data:
            proxies = sanitize_proxies(data["proxies"])
            data["proxies"] = proxies
            # если групп нет — добавляем базовую
            if not data.get("proxy-groups"):
                data["proxy-groups"] = [{
                    "name": "PROXY", "type": "select",
                    "proxies": [p["name"] for p in proxies] + ["DIRECT"]
                }]
            if not data.get("rules"):
                data["rules"] = ["MATCH,PROXY"]
        else:
            proxies = sanitize_proxies(parse_txt(text))
            data = {
                "mixed-port": 7890,
                "allow-lan": False,
                "mode": "rule",
                "log-level": "info",
                "proxies": proxies,
                "proxy-groups": [{
                    "name": "PROXY", "type": "select",
                    "proxies": [p["name"] for p in proxies] + ["DIRECT"]
                }],
                "rules": ["MATCH,PROXY"]
            }

        out_name = safe_filename(url)
        out_path = os.path.join("dist", out_name)
        with open(out_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f, allow_unicode=True, sort_keys=False)
        print(f"Saved {out_path} ({len(proxies)} proxies)")

if __name__ == "__main__":
    main()
