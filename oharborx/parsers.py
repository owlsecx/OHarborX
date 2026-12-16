from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# PARSERS  (YAML-lite, env, nginx.conf, JSON)
# ═══════════════════════════════════════════════════════════════

def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if (v[0] == v[-1]) and v[0] in "'\"" and len(v) >= 2:
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return [yaml_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    if v.startswith("{") and v.endswith("}"):
        d: Dict[str, Any] = {}
        for part in v[1:-1].split(","):
            if ":" in part:
                a, b = part.split(":", 1)
                d[a.strip().strip("'\"")] = yaml_scalar(b)
        return d
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", v):
        try:
            return int(v)
        except ValueError:
            return v
    if re.fullmatch(r"-?\d+\.\d+", v):
        return v if v.count(".") > 1 else float(v)
    return v

def _yaml_strip_comment(s: str) -> str:
    out, q = [], ""
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = ""
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()

def parse_yaml_lite(text: str) -> Tuple[Dict[str, Any], Dict[str, int], List[Tuple[str, int]], List[Tuple[str, int]]]:
    """Tolerant block-style YAML subset.

    Returns (data, line-index by dotted path, duplicate keys, unparsable lines).
    Block scalars (| and >) are captured as text; anchors / tags are ignored.
    """
    root: Dict[str, Any] = {}
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    bad: List[Tuple[str, int]] = []
    stack: List[List[Any]] = [[-1, root, [], None, None]]
    block: Optional[List[Any]] = None   # [indent, container, key, lines]
    for ln, raw in enumerate(text.splitlines(), 1):
        if block is not None:
            ind = len(raw) - len(raw.lstrip(" "))
            if not raw.strip() or ind > block[0]:
                block[3].append(raw.strip())
                block[1][block[2]] = "\n".join(block[3]).strip()
                continue
            block = None
        s = _yaml_strip_comment(raw.replace("\t", "  "))
        if not s.strip() or s.strip() in ("---", "...") or s.strip().startswith("%"):
            continue
        indent = len(s) - len(s.lstrip(" "))
        body = s.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        top = stack[-1]
        cont = top[1]
        if body.startswith("- ") or body == "-":
            item = body[1:].strip()
            if cont is None or (isinstance(cont, dict) and not cont):
                cont = []
                if top[3] is not None:
                    top[3][top[4]] = cont
                top[1] = cont
            if isinstance(cont, list):
                m2 = re.match(r"^(\"[^\"]*\"|'[^']*'|[A-Za-z0-9_.\-/$]+)\s*:(\s+(.*))?$", item)
                if m2 and not item.startswith(("'", '"', "{", "[")):
                    d: Dict[str, Any] = {}
                    k2 = m2.group(1).strip("'\"")
                    if m2.group(3) is None or not m2.group(3).strip():
                        d[k2] = None
                        cont.append(d)
                        stack.append([indent + 1, d, top[2], None, None])
                        stack.append([indent + 2, None, top[2] + [k2], d, k2])
                    else:
                        d[k2] = yaml_scalar(m2.group(3))
                        cont.append(d)
                        stack.append([indent + 1, d, top[2], None, None])
                else:
                    cont.append(yaml_scalar(item))
            else:
                bad.append((body[:60], ln))
            continue
        m = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:{}\[\]]+?)\s*:(\s+(.*))?$", body)
        if not m:
            bad.append((body[:60], ln))
            continue
        key = m.group(1).strip().strip("'\"")
        val = m.group(3)
        if cont is None:
            cont = {}
            if top[3] is not None:
                top[3][top[4]] = cont
            top[1] = cont
        if not isinstance(cont, dict):
            bad.append((body[:60], ln))
            continue
        path = top[2] + [key]
        dotted = ".".join(path)
        if key in cont and dotted not in ("<<",):
            dups.append((dotted, ln))
        lines[dotted] = ln
        if val is not None and re.match(r"^[|>][-+0-9]*$", val.strip()):
            cont[key] = ""
            block = [indent, cont, key, []]
            continue
        if val is not None and val.strip().startswith(("&", "!")):
            val = re.sub(r"^[&!]\S*\s*", "", val.strip())
        if val is None or val.strip() == "":
            cont[key] = None
            stack.append([indent, None, path, cont, key])
        else:
            cont[key] = yaml_scalar(val)
    return root, lines, dups, bad

def parse_env(text: str) -> Tuple[Dict[str, str], Dict[str, int]]:
    """KEY=VALUE env file (docker env_file / common/config/*/env)."""
    data: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        s = re.sub(r"^export\s+", "", s)
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
            data[k] = v
            lines[k] = ln
    return data, lines

def parse_nginx(text: str) -> List[Dict[str, Any]]:
    """Flatten nginx.conf into directives with their block path and line."""
    out: List[Dict[str, Any]] = []
    stack: List[str] = []
    buf = ""
    start = 1
    ln = 1
    i = 0
    q = ""
    while i < len(text):
        ch = text[i]
        if q:
            buf += ch
            if ch == q:
                q = ""
        elif ch == "#":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif ch in "'\"":
            q = ch
            buf += ch
        elif ch == "{":
            name = buf.strip()
            stack.append(name)
            out.append({"name": "__block__", "args": name, "path": list(stack), "line": start})
            buf = ""
        elif ch == "}":
            if stack:
                out.append({"name": "__end__", "args": stack[-1], "path": list(stack), "line": ln})
                stack.pop()
            buf = ""
        elif ch == ";":
            parts = buf.strip().split(None, 1)
            if parts:
                out.append({"name": parts[0], "args": parts[1] if len(parts) > 1 else "",
                            "path": list(stack), "line": start})
            buf = ""
        else:
            if not buf.strip():
                start = ln
            buf += ch
        if ch == "\n":
            ln += 1
        i += 1
    return out

def json_unwrap(v: Any) -> Any:
    """Harbor /configurations wraps values as {"value": x, "editable": bool}."""
    if isinstance(v, dict) and "value" in v and set(v) <= {"value", "editable"}:
        return v["value"]
    return v

def json_line(text: str, key: str, value: Any = None) -> int:
    pat = '"' + key + '"'
    if value is not None:
        m = re.search(re.escape(pat) + r"\s*:\s*\"?" + re.escape(str(value)), text)
        if m:
            return text.count("\n", 0, m.start()) + 1
    idx = text.find(pat)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 0
