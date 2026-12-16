from __future__ import annotations

import ipaddress
import re
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import CONFIG
from .parsers import json_unwrap

# ═══════════════════════════════════════════════════════════════
# VALUE HELPERS
# ═══════════════════════════════════════════════════════════════

def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    v = json_unwrap(v)
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled"):
        return True
    if s in ("false", "0", "no", "off", "disabled", ""):
        return False
    return None

def dget(d: Any, path: str, default: Any = None) -> Any:
    cur = d
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return default
        cur = cur[p]
    return json_unwrap(cur)

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if h.lower() == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def parse_url(u: str) -> Tuple[str, str, Optional[int]]:
    u = str(u or "").strip()
    if "://" not in u:
        u = "http://" + u
    try:
        sp = urlsplit(u)
        return (sp.scheme.lower(), sp.hostname or "", sp.port)
    except ValueError:
        return ("?", "", None)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def is_reference(v: Any) -> bool:
    """Values pulled from env / files / templates are not inline secrets."""
    s = str(v if v is not None else "").strip()
    return bool(re.match(r"^(\$\{|\$[A-Z_]|\{\{|env:|file:|vault:|<)", s))

def password_weak(pw: str, min_len: int) -> Optional[str]:
    if len(pw) < min_len:
        return "length " + str(len(pw)) + " < " + str(min_len)
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        return "only " + str(classes) + " character class(es)"
    if re.fullmatch(r"(.)\1+", pw):
        return "repeated character"
    return None

def version_tuple(v: Any) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"v?(\d+)\.(\d+)(?:\.(\d+))?", str(v or ""))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))

def port_mappings(v: Any) -> List[Tuple[str, str, str]]:
    """docker-compose ports → (host_ip, host_port, container_port)."""
    out: List[Tuple[str, str, str]] = []
    for p in v if isinstance(v, list) else ([v] if v else []):
        if isinstance(p, dict):
            out.append((str(p.get("host_ip", "")), str(p.get("published", "")), str(p.get("target", ""))))
            continue
        s = str(p).split("/")[0]
        m = re.match(r"^(?:\[?([0-9a-fA-F:.]+?)\]?:)?(\d+(?:-\d+)?):(\d+(?:-\d+)?)$", s)
        if m:
            out.append((m.group(1) or "", m.group(2), m.group(3)))
        elif re.fullmatch(r"\d+", s):
            out.append(("", "", s))
    return out

def to_int(v: Any) -> Optional[int]:
    try:
        return int(json_unwrap(v))
    except (TypeError, ValueError):
        return None

def out_of_range(v: Any, lo: int, hi_key: str, hi_default: int) -> bool:
    n = to_int(v)
    return n is not None and (n < lo or n > int(CONFIG.get(hi_key, hi_default)))

def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]
