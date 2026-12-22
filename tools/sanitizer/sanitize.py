#!/usr/bin/env python3
"""
soc-agents sanitizer: replace sensitive values in Wazuh alerts and other logs
with consistent placeholders, and keep a local mapping so they can be reversed.

Nothing here talks to the network. Python 3.9+, standard library only.

Commands
  init                       create ~/.soc-agents (assets.json template, raw/ folder)
  sanitize IN [-o OUT]       sanitize a file ("-" for stdin); output goes to stdout or OUT
  restore  IN [-o OUT]       put real values back, for reading reports locally
  check    [PATHS] [--staged]
                             scan files for anything that looks like a leak

Placeholders
  USER_01, HOST_01, EMAIL_01, REDACTED_01      names learned from fields and text
  IP_LAB_01, IP_TRUSTED_01, IP_PRIV_01         private IPs, by zone from assets.json
  IP_EXT_01                                    public IPs (unless --keep-public-ips)
  IP_DC01, DC01                                known hosts from assets.json
  MAC_005056_01                                MAC, keeping the vendor prefix (OUI)
  HASH_SHA256_01                               file hashes (unless --keep-hashes)
  S-1-5-21-DOMSID_01-1105                      domain SIDs (the RID is kept)

The mapping (real value <-> placeholder) lives in ~/.soc-agents/mapping.json, or
$SOC_AGENTS_HOME/mapping.json. It never goes in the repo and never goes to an LLM.
This tool never prints a real value except through `restore`, which writes
only to a terminal or to a file you name.
"""
from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]


def soc_home() -> Path:
    return Path(os.environ.get("SOC_AGENTS_HOME", str(Path.home() / ".soc-agents"))).expanduser()


# --------------------------------------------------------------------------
# Values that are never sensitive and are kept as they are
# --------------------------------------------------------------------------
BUILTIN_USERS = {
    "system", "local service", "network service", "anonymous logon", "administrator",
    "guest", "krbtgt", "defaultaccount", "wdagutilityaccount", "-", "", "n/a", "none",
    "null", "root", "nobody", "daemon", "www-data", "wazuh", "ossec", "sshd", "syslog",
    "trustedinstaller", "localsystem", "local system", "everyone", "authenticated users",
    "administrators", "users", "domain admins", "domain users", "enterprise admins",
    "public", "default", "all users", "default user", "defaultuser0",
}
BUILTIN_USER_RE = re.compile(r"^(dwm|umfd)-\d+$", re.I)
# Values that are already placeholders (from an earlier sanitizing pass)
PLACEHOLDER_RE = re.compile(r"^(USER|HOST|EMAIL|REDACTED|IP_[A-Z0-9-]+|MAC_[0-9A-F]*|HASH_[A-Z0-9]+)_\d+$")
BUILTIN_DOMAINS = {
    "nt authority", "builtin", "window manager", "font driver host", "workgroup",
    "nt service", "nt virtual machine", "iis apppool", "-", "",
}
NOT_HOSTS = {"localhost", "-", "", "unknown", "n/a", "none", "null", "localhost.localdomain"}
EMAIL_ALLOW_DOMAINS = (
    "example.com", "example.org", "example.net", "example", "invalid", "test",
)

# Field names (the last key of the path, lower-cased)
USER_KEYS = {
    "targetusername", "subjectusername", "username", "user", "srcuser", "dstuser",
    "accountname", "samaccountname", "targetoutboundusername", "callerusername",
    "clientusername", "parentuser", "sourceuser", "destinationuser", "logonaccount",
    "suser", "duser", "account", "login", "logonuser",
}
DN_KEYS = {"membername", "objectdn", "distinguishedname", "dn", "subjectdn", "targetdn"}
DOMAIN_KEYS = {
    "targetdomainname", "subjectdomainname", "domainname", "callerdomain",
    "clientdomain", "targetoutbounddomainname", "domain",
}
HOST_KEY_PARTS = (
    "hostname", "workstation", "computer", "clientalias", "clienthostname",
    "devicename", "dvchost", "machinename", "servername",
)
HOST_KEYS_EXACT = {"host", "shost", "dhost", "srchost", "dsthost"}

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------
IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w]|\.\d)")
IPV6_RE = re.compile(r"(?<![\w:.])((?:[0-9A-Fa-f]{1,4}:){1,7}:?(?:[0-9A-Fa-f]{1,4})?(?::[0-9A-Fa-f]{1,4}){0,6})(?![\w:])")
MAC_RE = re.compile(r"(?<![\w:-])([0-9A-Fa-f]{2}(?:([:-])[0-9A-Fa-f]{2})(?:\2[0-9A-Fa-f]{2}){4})(?![\w:-])")
EMAIL_RE = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(?![\w-])")
HASH_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
SID_RE = re.compile(r"(?<![\w-])S-1-5-21-(\d+-\d+-\d+)(?=-\d|(?![\w-]))")
WIN_PROFILE_RE = re.compile(r"(?i)[A-Z]:\\{1,2}(?:Users|Documents and Settings)\\{1,2}([^\\/\"'\s:*?<>|]+)")
NIX_HOME_RE = re.compile(r"/(?:home|Users)/([^/\s\"':]+)")
UNC_RE = re.compile(r"(?<![\\\w])\\{2,4}([A-Za-z0-9][A-Za-z0-9-]{0,62})\\")

HASH_LABEL = {32: "MD5", 40: "SHA1", 64: "SHA256"}

# Address space that belongs to you (RFC 1918, CGNAT, IPv6 ULA and link-local).
# Python's is_private also counts documentation ranges, so it is not used.
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _boundary_alternation(values: Iterable[str]) -> Optional[re.Pattern]:
    vals = sorted({v for v in values if v}, key=len, reverse=True)
    if not vals:
        return None
    body = "|".join(re.escape(v) for v in vals)
    return re.compile(r"(?<![A-Za-z0-9_])(?:" + body + r")(?![A-Za-z0-9_])", re.I)


# --------------------------------------------------------------------------
# Assets and mapping
# --------------------------------------------------------------------------
class Assets:
    """The real environment, from assets.json (local only, never committed)."""

    def __init__(self, data: Dict[str, Any]):
        self.zones: List[Tuple[str, Any]] = []
        for z in data.get("zones", []):
            self.zones.append((str(z["name"]).upper(), ipaddress.ip_network(z["cidr"], strict=False)))
        self.hosts: List[Dict[str, Any]] = data.get("hosts", [])
        self.domains: List[Dict[str, str]] = data.get("domains", [])
        self.never_reveal: List[str] = [s for s in data.get("never_reveal", []) if s]
        self.keep: set = {s.lower() for s in data.get("keep", [])}
        self.internal_suffixes: List[str] = [s.lower().lstrip(".") for s in data.get("internal_suffixes", [])]

    @classmethod
    def load(cls, path: Optional[Path]) -> "Assets":
        if path and path.exists():
            with open(path, encoding="utf-8") as fh:
                return cls(json.load(fh))
        return cls({})

    def is_internal_domain(self, name: str) -> bool:
        n = name.lower().rstrip(".")
        for d in self.domains:
            real = d.get("real", "").lower()
            if real and (n == real or n.endswith("." + real)):
                return True
        return any(n == s or n.endswith("." + s) for s in self.internal_suffixes)

    def netbios_names(self) -> List[str]:
        return [d["netbios"] for d in self.domains if d.get("netbios")]


class Mapping:
    def __init__(self, path: Path):
        self.path = path
        self.counters: Dict[str, int] = {}
        self.forward: Dict[str, str] = {}   # "kind:normalized real" -> token
        self.reverse: Dict[str, str] = {}   # token -> real
        self.kinds: Dict[str, str] = {}     # token -> kind
        self.new = 0
        if path.exists():
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.counters = data.get("counters", {})
            self.forward = data.get("forward", {})
            self.reverse = data.get("reverse", {})
            self.kinds = data.get("kinds", {})

    def save(self) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "counters": self.counters, "forward": self.forward,
                       "reverse": self.reverse, "kinds": self.kinds}, fh, indent=1, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def get(self, kind: str, key: str) -> Optional[str]:
        return self.forward.get(f"{kind}:{key}")

    def fixed(self, kind: str, key: str, real: str, token: str) -> str:
        """Register a placeholder chosen in assets.json (host aliases, domains)."""
        fk = f"{kind}:{key}"
        if self.forward.get(fk) != token:
            self.forward[fk] = token
            self.new += 1
        self.reverse.setdefault(token, real)
        self.kinds.setdefault(token, kind)
        return token

    def token(self, kind: str, key: str, real: str, prefix: str) -> str:
        fk = f"{kind}:{key}"
        tok = self.forward.get(fk)
        if tok:
            return tok
        n = self.counters.get(prefix, 0) + 1
        self.counters[prefix] = n
        tok = f"{prefix}_{n:02d}"
        self.forward[fk] = tok
        self.reverse[tok] = real
        self.kinds[tok] = kind
        self.new += 1
        return tok


# --------------------------------------------------------------------------
# Sanitizer
# --------------------------------------------------------------------------
class Sanitizer:
    NAME_KINDS = ("redact", "domain", "host", "user")

    def __init__(self, assets: Assets, mapping: Mapping, keep_public_ips: bool = False,
                 keep_hashes: bool = False, keep_mac_oui: bool = True):
        self.a = assets
        self.m = mapping
        self.keep_public_ips = keep_public_ips
        self.keep_hashes = keep_hashes
        self.keep_mac_oui = keep_mac_oui
        self.stats: Dict[str, int] = {}
        self.never_reveal_lc = {s.lower() for s in assets.never_reveal}
        self._register_assets()

    # ---- registration -------------------------------------------------
    def _register_assets(self) -> None:
        self.known_host_names: Dict[str, str] = {}
        for h in self.a.hosts:
            alias = str(h["alias"]).upper()
            names = [n for n in h.get("names", []) if n]
            canonical = names[0] if names else alias
            self.m.fixed("host", alias.lower(), canonical, alias)
            for n in names:
                self.m.fixed("host", n.lower(), canonical, alias)
                self.known_host_names[n.lower()] = alias
            self.known_host_names[alias.lower()] = alias
            for i, ip in enumerate(h.get("ips", [])):
                key = str(ipaddress.ip_address(ip))
                tok = f"IP_{alias}" if i == 0 else f"IP_{alias}_{i + 1}"
                self.m.fixed("ip", key, key, tok)
        for d in self.a.domains:
            if d.get("real") and d.get("alias"):
                self.m.fixed("domain", d["real"].lower(), d["real"], d["alias"])
                labels_real = d["real"].split(".")
                labels_alias = d["alias"].split(".")
                dn_real = ",".join("DC=" + x for x in labels_real)
                dn_alias = ",".join("DC=" + x for x in labels_alias)
                self.m.fixed("domain", dn_real.lower(), dn_real, dn_alias)
            if d.get("netbios") and d.get("netbios_alias"):
                self.m.fixed("domain", d["netbios"].lower(), d["netbios"], d["netbios_alias"])
        for s in self.a.never_reveal:
            if _is_ip(s):
                self.m.token("ip", str(ipaddress.ip_address(s)), s, "REDACTED")
            else:
                self.m.token("redact", s.lower(), s, "REDACTED")

    def _bump(self, kind: str) -> None:
        self.stats[kind] = self.stats.get(kind, 0) + 1

    def add_user(self, value: str) -> None:
        v = value.strip().strip("\"'")
        if not v:
            return
        if "\\" in v:
            dom, v = v.rsplit("\\", 1)
            self.add_domain_value(dom)
        if "@" in v:
            local, dom = v.split("@", 1)
            if not self.a.is_internal_domain(dom):
                return  # a real e-mail address: EMAIL_RE handles it
            v = local
        lv = v.lower()
        if PLACEHOLDER_RE.match(v):
            return
        if not v or lv in BUILTIN_USERS or lv in self.a.keep or BUILTIN_USER_RE.match(v) or v.isdigit():
            return
        if v.endswith("$"):
            self.add_host(v[:-1])
            return
        if lv in self.known_host_names or _is_ip(v):
            return
        if self.m.get("host", lv) or self.m.get("domain", lv):
            return
        self.m.token("user", lv, v, "USER")

    def add_host(self, value: str) -> None:
        v = value.strip().strip("\"'").strip("\\")
        if "/" in v:  # SPN such as cifs/WS01
            v = v.split("/")[-1]
        if not v or v.lower() in NOT_HOSTS or _is_ip(v) or v.lower() in self.a.keep or PLACEHOLDER_RE.match(v):
            return
        if " " not in v and "." in v:
            first, rest = v.split(".", 1)
            if not self.a.is_internal_domain(rest):
                return  # external FQDN: kept, it matters for threat intel
            v = first
        lv = v.lower()
        if lv in self.known_host_names or self.m.get("domain", lv):
            return
        self.m.token("host", lv, v, "HOST")

    def add_domain_value(self, value: str) -> None:
        v = value.strip()
        lv = v.lower()
        if lv in BUILTIN_DOMAINS or lv in self.a.keep or self.m.get("domain", lv):
            return
        if "." in v:
            return  # DNS domains are only replaced when listed in assets.json
        # A NetBIOS "domain" that is not ours is usually a stand-alone machine name.
        self.add_host(v)

    def add_dn(self, value: str) -> None:
        for cn in re.findall(r"CN=((?:[^,\\]|\\.)+)", value, re.I):
            cn = cn.replace("\\,", ",").strip()
            if cn.lower() not in BUILTIN_USERS and cn.lower() not in {"users", "computers", "builtin"}:
                self.add_user(cn)

    # ---- pass 1: learn entities ---------------------------------------
    def learn(self, obj: Any, path: Tuple[str, ...] = ()) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                self.learn(v, path + (str(k),))
        elif isinstance(obj, list):
            for v in obj:
                self.learn(v, path)
        elif isinstance(obj, str):
            key = path[-1].lower() if path else ""
            parent = path[-2].lower() if len(path) > 1 else ""
            if key in USER_KEYS:
                self.add_user(obj)
            elif key in DN_KEYS:
                self.add_dn(obj)
            elif key in DOMAIN_KEYS:
                self.add_domain_value(obj)
            elif key in HOST_KEYS_EXACT or any(p in key for p in HOST_KEY_PARTS) or \
                    (key == "name" and parent in ("agent", "manager")):
                self.add_host(obj)
            self.learn_text(obj)

    def learn_text(self, s: str) -> None:
        for m in WIN_PROFILE_RE.finditer(s):
            self.add_user(m.group(1))
        for m in NIX_HOME_RE.finditer(s):
            self.add_user(m.group(1))
        for m in UNC_RE.finditer(s):
            self.add_host(m.group(1))
        for nb in self.a.netbios_names():
            for m in re.finditer(r"(?<![\w])" + re.escape(nb) + r"\\{1,2}([A-Za-z0-9._$-]+)", s, re.I):
                self.add_user(m.group(1))
        for m in EMAIL_RE.finditer(s):
            if self.a.is_internal_domain(m.group(2)):
                self.add_user(m.group(1))

    # ---- pass 2: replace ----------------------------------------------
    def _ip_token(self, raw: str) -> str:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        key = str(ip)
        tok = self.m.get("ip", key)
        if tok:
            self._bump("ip")
            return tok
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or key in ("255.255.255.255",):
            return raw
        if ip.version == 4 and ip.is_link_local:
            return raw
        for zone, net in self.a.zones:
            if ip.version == net.version and ip in net:
                self._bump("ip")
                return self.m.token("ip", key, raw, f"IP_{zone}")
        if any(ip.version == n.version and ip in n for n in PRIVATE_NETS):
            self._bump("ip")
            return self.m.token("ip", key, raw, "IP_PRIV")
        if self.keep_public_ips:
            return raw
        self._bump("ip")
        return self.m.token("ip", key, raw, "IP_EXT")

    def _mac_token(self, m: re.Match) -> str:
        raw = m.group(1)
        norm = raw.lower().replace("-", ":")
        if norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return raw
        self._bump("mac")
        prefix = "MAC_" + norm[:8].replace(":", "").upper() if self.keep_mac_oui else "MAC"
        return self.m.token("mac", norm, raw, prefix)

    def _email_token(self, m: re.Match) -> str:
        local, dom = m.group(1), m.group(2)
        if dom.lower().endswith(EMAIL_ALLOW_DOMAINS):
            return m.group(0)
        if self.a.is_internal_domain(dom):
            return m.group(0)  # a UPN: the names pass handles user and domain
        self._bump("email")
        return self.m.token("email", m.group(0).lower(), m.group(0), "EMAIL")

    def _hash_token(self, m: re.Match) -> str:
        raw = m.group(1)
        if set(raw) <= {"0"}:
            return raw
        self._bump("hash")
        return self.m.token("hash", raw.lower(), raw, "HASH_" + HASH_LABEL[len(raw)])

    def _sid_token(self, m: re.Match) -> str:
        self._bump("sid")
        return "S-1-5-21-" + self.m.token("sid", m.group(1), m.group(1), "DOMSID")

    def _names_regex(self) -> Tuple[Optional[re.Pattern], Dict[str, str]]:
        # When one string is known as two kinds, the first kind wins:
        # never_reveal, then domains, hosts, users.
        order = {k: i for i, k in enumerate(self.NAME_KINDS)}
        ranked = sorted(self.m.forward.items(), key=lambda kv: order.get(kv[0].split(":", 1)[0], 9))
        lookup: Dict[str, str] = {}
        for fk, tok in ranked:
            kind, _, key = fk.partition(":")
            if kind not in order or key == tok.lower():
                continue
            if kind in ("user", "host") and len(key) < 3:
                continue  # too short to replace safely in free text
            lookup.setdefault(key, tok)
        return _boundary_alternation(lookup.keys()), lookup

    def replace_text(self, s: str, names: Tuple[Optional[re.Pattern], Dict[str, str]]) -> str:
        s = EMAIL_RE.sub(self._email_token, s)
        s = SID_RE.sub(self._sid_token, s)
        s = MAC_RE.sub(self._mac_token, s)
        s = IPV4_RE.sub(lambda m: self._ip_token(m.group(1)), s)
        s = IPV6_RE.sub(lambda m: self._ip_token(m.group(1)) if _is_ip(m.group(1)) and ":" in m.group(1)
                        and m.group(1) != "::" else m.group(0), s)
        if not self.keep_hashes:
            s = HASH_RE.sub(self._hash_token, s)
        rx, lookup = names
        if rx is not None:
            def sub(m: re.Match) -> str:
                tok = lookup.get(m.group(0).lower())
                if tok is None:
                    return m.group(0)
                self._bump(self.m.kinds.get(tok, "name"))
                return tok
            s = rx.sub(sub, s)
        return s

    def _replace_obj(self, obj: Any, names, path: Tuple[str, ...] = ()) -> Any:
        if isinstance(obj, dict):
            return {k: self._replace_obj(v, names, path + (str(k),)) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._replace_obj(v, names, path) for v in obj]
        if isinstance(obj, str):
            out = self.replace_text(obj, names)
            # Exact field values too short for the free-text pass
            key = path[-1].lower() if path else ""
            if out == obj and len(obj.strip()) < 3 and obj.strip():
                kind = "user" if key in USER_KEYS else "host" if (key in HOST_KEYS_EXACT or any(
                    p in key for p in HOST_KEY_PARTS)) else None
                if kind:
                    tok = self.m.get(kind, obj.strip().lower())
                    if tok:
                        self._bump(kind)
                        return tok
            return out
        return obj

    def sanitize_docs(self, docs: List[Any]) -> List[Any]:
        for d in docs:
            if isinstance(d, str):
                self.learn_text(d)
            else:
                self.learn(d)
        names = self._names_regex()
        return [self._replace_obj(d, names) for d in docs]


# --------------------------------------------------------------------------
# I/O
# --------------------------------------------------------------------------
def read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def parse_docs(text: str) -> Tuple[List[Any], str]:
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except ValueError:
            data = None
        if data is not None:
            if isinstance(data, dict) and isinstance(data.get("hits"), dict):
                return [h.get("_source", h) for h in data["hits"].get("hits", [])], "json"
            if isinstance(data, list):
                return [d["_source"] if isinstance(d, dict) and "_source" in d else d for d in data], "json"
            return [data["_source"] if isinstance(data, dict) and "_source" in data else data], "json"
        docs = []
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                docs.append(json.loads(line))
            except ValueError:
                docs = []
                break
        if docs:
            return docs, "jsonl"
    return [text], "text"


def render(docs: List[Any], fmt: str) -> str:
    if fmt == "jsonl":
        return "\n".join(json.dumps(d, ensure_ascii=False) for d in docs) + "\n"
    if fmt == "json":
        return json.dumps(docs[0] if len(docs) == 1 else docs, indent=2, ensure_ascii=False) + "\n"
    return docs[0]


def write_output(text: str, out: Optional[str]) -> None:
    if out and out != "-":
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
ASSETS_TEMPLATE = {
    "_comment": "Real values of your environment. Local only: never commit or share this file.",
    "zones": [
        {"name": "TRUSTED", "cidr": "10.10.2.0/24"},
        {"name": "IOT", "cidr": "10.10.3.0/24"},
        {"name": "LAB", "cidr": "10.10.4.0/24"},
    ],
    "hosts": [
        {"alias": "DC01", "ips": ["10.10.4.10"], "names": ["WIN-REALNAME", "DC01"]},
    ],
    "domains": [
        {"real": "corp.internal", "alias": "corp.example", "netbios": "CORPREAL", "netbios_alias": "CORP"},
    ],
    "internal_suffixes": [],
    "never_reveal": ["your public IP", "your real name"],
    "keep": [],
}


def cmd_init(_: argparse.Namespace) -> int:
    home = soc_home()
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    (home / "raw").mkdir(mode=0o700, exist_ok=True)
    assets = home / "assets.json"
    if assets.exists():
        print(f"{assets} already exists; left as it is.")
    else:
        with open(assets, "w", encoding="utf-8") as fh:
            json.dump(ASSETS_TEMPLATE, fh, indent=2)
        os.chmod(assets, 0o600)
        print(f"Wrote a template to {assets}. Fill it in with your real values.")
    print(f"Put raw exports in {home / 'raw'} (outside the repo).")
    return 0


def _paths(args: argparse.Namespace) -> Tuple[Path, Path]:
    home = soc_home()
    return (Path(args.assets).expanduser() if args.assets else home / "assets.json",
            Path(args.map).expanduser() if args.map else home / "mapping.json")


def cmd_sanitize(args: argparse.Namespace) -> int:
    assets_path, map_path = _paths(args)
    if not assets_path.exists():
        print(f"warning: no assets file at {assets_path}; known hosts, zones and domains "
              "will not be recognized. Run `sanitize.py init`.", file=sys.stderr)
    assets = Assets.load(assets_path)
    mapping = Mapping(map_path)
    s = Sanitizer(assets, mapping, keep_public_ips=args.keep_public_ips,
                  keep_hashes=args.keep_hashes, keep_mac_oui=not args.no_mac_oui)
    docs, fmt = parse_docs(read_input(args.input))
    out = s.sanitize_docs(docs)
    mapping.save()
    write_output(render(out, fmt), args.output)
    summary = ", ".join(f"{k}: {v}" for k, v in sorted(s.stats.items())) or "nothing replaced"
    print(f"sanitized {len(docs)} {fmt} record(s). Replacements: {summary}. "
          f"New mappings: {mapping.new}.", file=sys.stderr)
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    if not args.output and not sys.stdout.isatty():
        print("restore prints real values, so it writes only to a terminal or to a file "
              "named with -o.", file=sys.stderr)
        return 2
    _, map_path = _paths(args)
    mapping = Mapping(map_path)
    text = read_input(args.input)
    # S-1-5-21-DOMSID_01 -> S-1-5-21-<real>; other tokens map directly
    rx = _boundary_alternation(mapping.reverse.keys())
    lookup = {k.lower(): v for k, v in mapping.reverse.items()}
    if rx is not None:
        text = rx.sub(lambda m: lookup.get(m.group(0).lower(), m.group(0)), text)
    write_output(text, args.output)
    return 0


# ---- leak check --------------------------------------------------------
EMAIL_ALLOW_EXACT = {"noreply@anthropic.com"}


def _ignore_patterns() -> List[str]:
    f = REPO_ROOT / ".leakcheckignore"
    if not f.exists():
        return []
    return [l.strip() for l in f.read_text().splitlines() if l.strip() and not l.startswith("#")]


def _real_values() -> Tuple[Optional[re.Pattern], Dict[str, str]]:
    """Real values from assets.json and mapping.json, by lower-case value -> kind."""
    home = soc_home()
    kinds: Dict[str, str] = {}
    tokens: set = set()
    assets_path = home / "assets.json"
    if assets_path.exists():
        data = json.loads(assets_path.read_text())
        for h in data.get("hosts", []):
            tokens.add(str(h.get("alias", "")).lower())
            for n in h.get("names", []):
                kinds[n.lower()] = "host name"
            for ip in h.get("ips", []):
                kinds[ip.lower()] = "host IP"
        for d in data.get("domains", []):
            tokens.update({d.get("alias", "").lower(), d.get("netbios_alias", "").lower()})
            for k in ("real", "netbios"):
                if d.get(k):
                    kinds[d[k].lower()] = "domain"
        for s in data.get("never_reveal", []):
            kinds[s.lower()] = "never_reveal value"
    map_path = home / "mapping.json"
    if map_path.exists():
        data = json.loads(map_path.read_text())
        for tok, real in data.get("reverse", {}).items():
            tokens.add(tok.lower())
            kinds.setdefault(str(real).lower(), data.get("kinds", {}).get(tok, "mapped value"))
    for t in tokens:
        kinds.pop(t, None)
    kinds = {k: v for k, v in kinds.items() if len(k) >= 4 and k.lower() not in BUILTIN_USERS}
    return _boundary_alternation(kinds.keys()), kinds


def _staged_files() -> List[Tuple[str, str]]:
    names = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                           capture_output=True, text=True, cwd=REPO_ROOT, check=True).stdout.split()
    out = []
    for n in names:
        r = subprocess.run(["git", "show", f":{n}"], capture_output=True, cwd=REPO_ROOT)
        try:
            out.append((n, r.stdout.decode("utf-8")))
        except UnicodeDecodeError:
            out.append((n, ""))  # binary
    return out


def _walk(paths: List[str]) -> List[Tuple[str, str]]:
    out = []
    for p in paths:
        p = Path(p)
        files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file() and ".git" not in f.parts]
        for f in files:
            try:
                rel = str(f.resolve().relative_to(REPO_ROOT))
            except ValueError:
                rel = str(f)
            try:
                out.append((rel, f.read_text(encoding="utf-8")))
            except (UnicodeDecodeError, OSError):
                continue
    return out


def cmd_check(args: argparse.Namespace) -> int:
    files = _staged_files() if args.staged else _walk(args.paths or [str(REPO_ROOT)])
    ignore = _ignore_patterns()
    real_rx, real_kinds = _real_values()
    problems = 0
    for name, text in files:
        generic = not any(fnmatch.fnmatch(name, pat) for pat in ignore)
        for lineno, line in enumerate(text.splitlines(), 1):
            found: List[str] = []
            if real_rx is not None:
                for m in real_rx.finditer(line):
                    found.append(f"a real value from your local assets/mapping ({real_kinds.get(m.group(0).lower(), '?')})")
            if generic:
                for m in IPV4_RE.finditer(line):
                    try:
                        ip = ipaddress.ip_address(m.group(1))
                    except ValueError:
                        continue
                    if any(ip.version == n.version and ip in n for n in PRIVATE_NETS):
                        found.append("a private IP address")
                for m in MAC_RE.finditer(line):
                    if m.group(1).lower().replace("-", ":") not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                        found.append("a MAC address")
                for m in EMAIL_RE.finditer(line):
                    if m.group(0).lower() not in EMAIL_ALLOW_EXACT and \
                            not m.group(2).lower().endswith(EMAIL_ALLOW_DOMAINS):
                        found.append("an e-mail address")
            for what in dict.fromkeys(found):
                problems += 1
                print(f"{name}:{lineno}: {what}")
    if problems:
        print(f"\nleak check: {problems} finding(s). Sanitize these files, or add a path to "
              ".leakcheckignore only if it holds fake test values.", file=sys.stderr)
        return 1
    print(f"leak check: {len(files)} file(s) clean.", file=sys.stderr)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create ~/.soc-agents with an assets.json template").set_defaults(fn=cmd_init)

    for name, fn, helptext in (("sanitize", cmd_sanitize, "replace sensitive values"),
                               ("restore", cmd_restore, "put real values back (local use only)")):
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("input", help='file to read, or "-" for stdin')
        sp.add_argument("-o", "--output", help="file to write (default: stdout)")
        sp.add_argument("--assets", help="assets file (default: ~/.soc-agents/assets.json)")
        sp.add_argument("--map", help="mapping file (default: ~/.soc-agents/mapping.json)")
        if name == "sanitize":
            sp.add_argument("--keep-public-ips", action="store_true",
                            help="keep public IPs (never_reveal values are still replaced)")
            sp.add_argument("--keep-hashes", action="store_true", help="keep MD5/SHA1/SHA256 hashes")
            sp.add_argument("--no-mac-oui", action="store_true", help="hide the MAC vendor prefix too")
        sp.set_defaults(fn=fn)

    cp = sub.add_parser("check", help="scan files for leaks (never prints the values)")
    cp.add_argument("paths", nargs="*")
    cp.add_argument("--staged", action="store_true", help="check the files staged for commit")
    cp.set_defaults(fn=cmd_check)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
