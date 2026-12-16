import yaml, requests, base64, json

SOURCES = [l.strip() for l in open("sources.txt") if l.strip() and not l.startswith("#")]

def fetch_and_parse():
    proxies = []
    for url in SOURCES:
        r = requests.get(url, timeout=30)
        r.raise_for_status()
        text = r.text.strip()
        # Если файл целиком в base64 — декодируем
        try:
            decoded = base64.b64decode(text).decode('utf-8', errors='ignore')
            if '://' in decoded:
                text = decoded
        except Exception:
            pass
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.startswith('vmess://'):
                try:
                    b64 = line[8:]
                    b64 += '=' * (-len(b64) % 4)  # добиваем паддинг
                    data = json.loads(base64.b64decode(b64).decode('utf-8'))
                    # Ключевой фикс: security/cipher -> auto
                    if not data.get('scy') or data.get('scy') == 'null':
                        data['scy'] = 'auto'
                    proxy = {
                        'name': data.get('ps', 'vmess-node'),
                        'type': 'vmess',
                        'server': data['add'],
                        'port': int(data['port']),
                        'uuid': data['id'],
                        'alterId': int(data.get('aid', 0)),
                        'cipher': 'auto',  # Явно ставим auto
                        'udp': True
                    }
                    proxies.append(proxy)
                except Exception as e:
                    print(f"Пропущен битый vmess: {e}")
            # Здесь можно добавить парсинг ss://, vless:// и т.д.
    return proxies

def main():
    proxies = fetch_and_parse()
    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "proxies": proxies,
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": [p["name"] for p in proxies] + ["DIRECT"]}
        ],
        "rules": ["MATCH,PROXY"]
    }
    with open("dist/clash.yaml", "w", encoding="utf-8") as f:
        # safe_dump сам экранирует двоеточия и спецсимволы
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

if __name__ == "__main__":
    main()
