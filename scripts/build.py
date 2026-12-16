import os
import re
import json
import urllib.parse
import requests
import yaml

SOURCES_FILE = "sources.txt"
OUT_DIR = "dist"
VMESS_CIPHERS = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}
BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}

os.makedirs(OUT_DIR, exist_ok=True)


def safe_filename(url: str) -> str:
    path = urllib.parse.urlparse(url).path
    name = urllib.parse.unquote(os.path.basename(path))
    name = re.sub(r"\.(txt|ya?ml)$", "", name, flags=re.I)
    name = name.replace("+", "_")
    name = re.sub(r"[^\w\-.]+", "_", name)
    return name + ".yaml"


def quote_yaml_value(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def preprocess_broken_yaml(text: str) -> str:
    """
    Лечит частую ошибку:
      mapping values are not allowed in this context
    когда в значении (например в name) есть ': ' без кавычек.
    """
    fixed_lines = []
    for line in text.splitlines():
        # Строки вида:  - name: Foo: Bar
        # или:          name: Foo: Bar
        m = re.match(r'^(\s*(?:-\s*)?[A-Za-z0-9_-]+:\s*)(.*)$', line)
        if m:
            prefix, val = m.group(1), m.group(2).rstrip()
            stripped = val.strip()
            if stripped and not (
                stripped.startswith(("'", '"', "[", "{", "|", ">", "&", "*", "#"))
            ):
                if ": " in stripped or stripped.endswith(":"):
                    line = f"{prefix}{quote_yaml_value(stripped)}"
        fixed_lines.append(line)
    return "\n".join(fixed_lines)


def sanitize_proxies(proxies):
    if not isinstance(proxies, list):
        return []

    clean = []
    used_names = {}

    for p in proxies:
        if not isinstance(p, dict):
            continue

        name = p.get("name")
        ptype = p.get("type")
        server = p.get("server")
        port = p.get("port")

        if not name or not ptype or not server or not port:
            continue

        try:
            port = int(port)
        except Exception:
            continue

        p = dict(p)
        p["name"] = str(name).strip()
        p["port"] = port

        # VMess: лечим unsupported security type: null
        if str(ptype).lower() == "vmess":
            cipher = p.get("cipher")
            if cipher in (None, "", "null", "None"):
                cipher = p.get("security")
            if cipher is None or str(cipher).lower() in ("", "null", "none_null"):
                cipher = "auto"
            cipher = str(cipher).lower()
            if cipher not in VMESS_CIPHERS:
                cipher = "auto"

            p["cipher"] = cipher
            p.pop("security", None)

        # Уникальные имена
        base_name = p["name"]
        if base_name in used_names:
            used_names[base_name] += 1
            p["name"] = f"{base_name} ({used_names[base_name]})"
        else:
            used_names[base_name] = 1

        clean.append(p)

    return clean


def sanitize_groups_and_rules(config: dict, proxies: list):
    proxy_names = {p["name"] for p in proxies}
    groups = config.get("proxy-groups") or []

    group_names = set()
    if isinstance(groups, list):
        for g in groups:
            if isinstance(g, dict) and g.get("name"):
                group_names.add(str(g["name"]))

    valid_for_groups = proxy_names | group_names | BUILTIN_TARGETS

    clean_groups = []
    if isinstance(groups, list):
        for g in groups:
            if not isinstance(g, dict):
                continue
            gname = g.get("name")
            if not gname:
                continue

            sub_proxies = g.get("proxies")
            if isinstance(sub_proxies, list):
                filtered = [str(x) for x in sub_proxies if str(x) in valid_for_groups]
                if not filtered:
                    filtered = list(proxy_names)[:1] + ["DIRECT"]
                g["proxies"] = filtered
            clean_groups.append(g)

    if not clean_groups:
        clean_groups = [{
            "name": "PROXY",
            "type": "select",
            "proxies": [p["name"] for p in proxies][:50] + ["DIRECT"]
        }]

    config["proxy-groups"] = clean_groups

    valid_targets = proxy_names | {g["name"] for g in clean_groups} | BUILTIN_TARGETS

    rules = config.get("rules")
    if not isinstance(rules, list) or not rules:
        config["rules"] = ["MATCH,PROXY"]
        return config

    clean_rules = []
    for rule in rules:
        if not isinstance(rule, str) or "," not in rule:
            continue
        parts = rule.split(",")
        target = parts[-1].strip()
        if target not in valid_targets:
            parts[-1] = "DIRECT"
        clean_rules.append(",".join(parts))

    if not clean_rules:
        clean_rules = ["MATCH,DIRECT"]

    config["rules"] = clean_rules
    return config


def build_from_yaml(url: str, text: str):
    try:
        data = yaml.safe_load(text)
    except Exception:
        fixed = preprocess_broken_yaml(text)
        data = yaml.safe_load(fixed)

    if not isinstance(data, dict):
        raise ValueError("YAML root is not a mapping")

    proxies = sanitize_proxies(data.get("proxies", []))
    if not proxies:
        raise ValueError("No valid proxies found")

    data["proxies"] = proxies
    data = sanitize_groups_and_rules(data, proxies)

    # Базовые поля, если отсутствуют
    data.setdefault("mixed-port", 7890)
    data.setdefault("allow-lan", False)
    data.setdefault("mode", "rule")
    data.setdefault("log-level", "info")

    return data, len(proxies)


def main():
    with open(SOURCES_FILE, encoding="utf-8") as f:
        sources = [
            line.strip()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]

    for url in sources:
        print(f"\nFetching: {url}")
        try:
            r = requests.get(url, timeout=40)
            r.raise_for_status()
            text = r.text.strip()

            data, count = build_from_yaml(url, text)

            out_name = safe_filename(url)
            out_path = os.path.join(OUT_DIR, out_name)

            with open(out_path, "w", encoding="utf-8") as out:
                yaml.safe_dump(
                    data,
                    out,
                    allow_unicode=True,
                    sort_keys=False,
                    width=1000
                )

            print(f"OK: {out_path} ({count} proxies)")

        except Exception as e:
            print(f"FAILED {url}: {e}")


if __name__ == "__main__":
    main()
