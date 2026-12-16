from __future__ import annotations

import os
import stat
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .auth_checks import _AUTH_FLAT_KEYS, check_auth
from .config import CONFIG
from .document_model import Doc, Target
from .knowledge_base import _BROAD_GROUPS, _WELL_KNOWN_UPSTREAMS
from .parsers import json_line, json_unwrap
from .path_helpers import Ctx, file_mode, is_world_writable, mode_str
from .rule_catalogue import finding
from .value_helpers import as_list, host_scope, is_reference, mask_secret, out_of_range, parse_url, tb, to_int

# ═══════════════════════════════════════════════════════════════
# JSON EXPORTS — projects / members / robots / registries / configurations
# ═══════════════════════════════════════════════════════════════

_ROLE_NAMES: Dict[int, str] = {1: "projectAdmin", 2: "developer", 3: "guest", 4: "maintainer", 5: "limitedGuest"}
_PUSH_ROLES: Set[str] = {"projectadmin", "developer", "maintainer", "admin", "project admin"}

def detect_export(data: Any) -> str:
    if isinstance(data, dict):
        for wrap in ("projects", "robots", "members", "registries", "items", "data"):
            if isinstance(data.get(wrap), list):
                inner = detect_export(data[wrap])
                if inner:
                    return inner
        if any(k in data for k in _AUTH_FLAT_KEYS):
            return "configurations"
        return ""
    if not isinstance(data, list) or not data:
        return ""
    first = next((x for x in data if isinstance(x, dict)), None)
    if first is None:
        return ""
    keys = set(first)
    if "permissions" in keys or str(first.get("name", "")).startswith("robot$") or "level" in keys and "duration" in keys:
        return "robots"
    if "entity_name" in keys or "entity_type" in keys or ("role_name" in keys and "project_id" in keys):
        return "members"
    if "project_id" in keys or ("metadata" in keys and "name" in keys):
        return "projects"
    if "url" in keys and ("insecure" in keys or "type" in keys or "credential" in keys):
        return "registries"
    return ""

def _export_list(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, dict):
        for wrap in ("projects", "robots", "members", "registries", "items", "data"):
            if isinstance(data.get(wrap), list):
                return [x for x in data[wrap] if isinstance(x, dict)]
        return []
    return [x for x in (data or []) if isinstance(x, dict)]

def _role(m: Dict[str, Any]) -> str:
    rn = m.get("role_name")
    if rn:
        return str(rn)
    return _ROLE_NAMES.get(to_int(m.get("role_id")) or 0, "?")

def _robot_access(r: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """→ [(namespace, resource, action)]."""
    out: List[Tuple[str, str, str]] = []
    for p in as_list(r.get("permissions")):
        if not isinstance(p, dict):
            continue
        ns = str(p.get("namespace", "") or ("*" if p.get("kind") == "system" else ""))
        for a in as_list(p.get("access")):
            if isinstance(a, dict):
                out.append((ns, str(a.get("resource", "")), str(a.get("action", ""))))
    for a in as_list(r.get("access")):           # legacy v1 robot format
        if isinstance(a, dict):
            res = str(a.get("resource", ""))
            ns = res.split("/")[2] if res.startswith("/project/") and res.count("/") >= 2 else "*"
            out.append((ns, res, str(a.get("action", ""))))
    return out

def audit_exports(t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    projects: List[Tuple[Doc, Dict[str, Any]]] = []
    members: List[Tuple[Doc, Dict[str, Any]]] = []
    robots: List[Tuple[Doc, Dict[str, Any]]] = []
    registries: Dict[str, Tuple[Doc, Dict[str, Any]]] = {}
    for d in t.of("export"):
        if d.bad:
            ff.append(d.f("OHX-193", d.bad[0][0]))
            continue
        et = d.export_type
        if et == "configurations":
            cfg = d.data if isinstance(d.data, dict) else {}
            flat = {k: json_unwrap(v) for k, v in cfg.items()}
            ff.extend(check_auth(d, flat, {}, is_export=True))
            continue
        if not et:
            ff.append(d.f("OHX-196", d.path.name))
            continue
        for x in _export_list(d.data):
            if et == "projects":
                projects.append((d, x))
                for m in as_list(x.get("members")):
                    if isinstance(m, dict):
                        mm = dict(m)
                        mm.setdefault("project_name", x.get("name"))
                        members.append((d, mm))
            elif et == "members":
                members.append((d, x))
            elif et == "robots":
                robots.append((d, x))
            elif et == "registries":
                registries[str(x.get("id", x.get("name", "")))] = (d, x)
    # robots
    push_ns: Dict[str, List[str]] = {}
    now = time.time()
    for d, r in robots:
        name = str(r.get("name", "?"))
        acc = _robot_access(r)
        ln = json_line(d.text, "name", name)
        all_ns = any(ns == "*" for ns, _r, _a in acc) or str(r.get("level", "")) == "system" and not acc
        wild_res = any(res == "*" or act == "*" for _n, res, act in acc)
        acts = {act for _n, _r, act in acc}
        for ns, res, act in acc:
            if act in ("push", "delete", "*", "create"):
                push_ns.setdefault(ns, []).append(name)
        if all_ns and (wild_res or len(acts) >= 6):
            ff.append(d.f("OHX-063", name + " namespace=* actions=" + ",".join(sorted(acts))[:60], line=ln))
        elif all_ns and acts & {"push", "delete"}:
            ff.append(d.f("OHX-065", name + " namespace=* " + ",".join(sorted(acts & {"push", "delete"})), line=ln))
        dur = r.get("duration")
        exp = r.get("expires_at")
        dn, en = to_int(dur), to_int(exp)
        if dn == -1 or en == -1:
            ff.append(d.f("OHX-064", name + " duration=" + str(dur) + " expires_at=" + str(exp), line=ln))
        elif out_of_range(dur, -1, "max_robot_days", 365):
            ff.append(d.f("OHX-064", name + " duration=" + str(dur) + " days", line=ln, severity="low"))
        sec = r.get("secret") or r.get("token") or r.get("password")
        if sec and not is_reference(sec):
            ff.append(d.f("OHX-066", name + " secret=" + mask_secret(sec), line=ln))
        expired = en is not None and 0 < en < now
        if tb(r.get("disable")) is True or tb(r.get("disabled")) is True or expired:
            ff.append(d.f("OHX-070", name + (" expired" if expired else " disabled"), line=ln))
    # members per project
    by_proj: Dict[str, List[Dict[str, Any]]] = {}
    for d, m in members:
        pn = str(m.get("project_name") or m.get("project_id") or "?")
        by_proj.setdefault(pn, []).append(m)
        role = _role(m).lower()
        en = str(m.get("entity_name", "")).strip().lower()
        et = str(m.get("entity_type", "")).lower()
        if (et in ("g", "group") or en in _BROAD_GROUPS) and en.split(",")[0].replace("cn=", "") in _BROAD_GROUPS \
                and role in ("projectadmin", "maintainer", "project admin", "admin"):
            ff.append(d.f("OHX-067", "project " + pn + ": " + str(m.get("entity_name")) + " → " + _role(m),
                          line=json_line(d.text, "entity_name", m.get("entity_name"))))
        mpw = m.get("password")
        if mpw and not is_reference(mpw):
            ff.append(d.f("OHX-066", "member " + str(m.get("entity_name")) + " password=" + mask_secret(mpw)))
    # projects
    for d, p in projects:
        name = str(p.get("name", "?"))
        md = p.get("metadata") if isinstance(p.get("metadata"), dict) else {}
        ln = json_line(d.text, "name", name)
        public = tb(md.get("public")) is True or tb(p.get("public")) is True
        reg_id = p.get("registry_id")
        is_cache = reg_id not in (None, 0, "", "0")
        if public:
            ff.append(d.f("OHX-062", name, line=ln))
            pushers = list(push_ns.get(name, [])) + list(push_ns.get("*", []))
            broad = [str(m.get("entity_name")) for m in by_proj.get(name, [])
                     if _role(m).lower() in _PUSH_ROLES and
                     (str(m.get("entity_name", "")).lower() in _BROAD_GROUPS or
                      str(m.get("entity_type", "")).lower() in ("g", "group"))]
            if pushers or broad:
                ff.append(d.f("OHX-060", name + " public; push by " + ", ".join((pushers + broad)[:4]), line=ln))
            if tb(md.get("auto_scan")) is not True or tb(md.get("prevent_vul")) is not True:
                ff.append(d.f("OHX-061", name + " auto_scan=" + str(md.get("auto_scan", "unset")) +
                              " prevent_vul=" + str(md.get("prevent_vul", "unset")), line=ln))
            if tb(md.get("enable_content_trust")) is not True and tb(md.get("enable_content_trust_cosign")) is not True:
                ff.append(d.f("OHX-068", name + " content trust off", line=ln))
            if is_cache:
                ff.append(d.f("OHX-092", name + " proxy-cache (registry_id " + str(reg_id) + ") is public", line=ln))
        if is_cache and str(reg_id) in registries:
            registries[str(reg_id)][1].setdefault("_caches", []).append(name)
    for key, (rd, rr) in registries.items():
        url = str(rr.get("url", ""))
        rln = json_line(rd.text, "url", url)
        sch, host, _pt = parse_url(url)
        caches = rr.get("_caches") or []
        who = ("cache " + ",".join(caches) + " ← " if caches else str(rr.get("name", key)) + " ") + url
        if tb(rr.get("insecure")) is True:
            ff.append(rd.f("OHX-090", who + " insecure: true", line=rln))
        if sch == "http":
            ff.append(rd.f("OHX-091", who, line=rln))
        if caches and host and not any(host == w or host.endswith("." + w) for w in _WELL_KNOWN_UPSTREAMS) \
                and host_scope(host) not in ("private", "loopback") and not host.endswith((".local", ".internal", ".corp", ".lan")):
            ff.append(rd.f("OHX-093", who, line=rln))
        cred = rr.get("credential") if isinstance(rr.get("credential"), dict) else {}
        sec = cred.get("access_secret")
        if sec and not is_reference(sec) and str(sec) not in ("*****", "****"):
            ff.append(rd.f("OHX-066", str(rr.get("name", key)) + " access_secret=" + mask_secret(sec), line=rln))
    return ff

# ═══════════════════════════════════════════════════════════════
# /data AND /data/secret — OFFLINE PERMISSION WALK
# ═══════════════════════════════════════════════════════════════

def audit_data_dir(base: Path, ctx: Ctx) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    disp = ctx.display(base)
    mk = lambda rid, ev, p: finding(rid, evidence=ev, file=ctx.display(p))  # noqa: E731
    if is_world_writable(base):
        ff.append(mk("OHX-140", disp + " mode " + mode_str(base), base))
    sec = base / "secret"
    checked = 0
    bad_files = 0
    if sec.is_dir():
        dirs_flagged = 0
        for root, dnames, fnames in os.walk(sec):
            rp = Path(root)
            m = file_mode(rp)
            if m is not None and m & (stat.S_IROTH | stat.S_IXOTH) and dirs_flagged < 5:
                ff.append(mk("OHX-143", ctx.display(rp) + " mode " + mode_str(rp), rp))
                dirs_flagged += 1
            for fn in fnames:
                fp = rp / fn
                if fp.is_symlink():
                    continue
                checked += 1
                if checked > int(CONFIG.get("max_files", 400)):
                    break
                fm = file_mode(fp)
                if fm is None:
                    continue
                if fm & stat.S_IWOTH:
                    ff.append(mk("OHX-142", ctx.display(fp) + " mode " + mode_str(fp), fp))
                    bad_files += 1
                elif fn.endswith((".crt", ".pem")) and "key" not in fn and fn != "private_key.pem" and "secret" not in fn:
                    continue   # public certificates may be world-readable
                elif fm & (stat.S_IRGRP | stat.S_IROTH):
                    ff.append(mk("OHX-141", ctx.display(fp) + " mode " + mode_str(fp), fp))
                    bad_files += 1
        sk = sec / "keys" / "secretkey"
        if sk.is_file():
            try:
                n = len(sk.read_bytes().strip())
                if n != 16:
                    ff.append(mk("OHX-144", ctx.display(sk) + " is " + str(n) + " bytes", sk))
            except OSError:
                pass
        if checked and not bad_files:
            ff.append(mk("OHX-183", str(checked) + " secret file(s) owner-only", sec))
    db = base / "database"
    if db.is_dir():
        m = file_mode(db)
        if m is not None and m & (stat.S_IRGRP | stat.S_IROTH):
            ff.append(mk("OHX-145", ctx.display(db) + " mode " + mode_str(db), db))
    reg = base / "registry"
    if reg.is_dir() and is_world_writable(reg):
        ff.append(mk("OHX-146", ctx.display(reg) + " mode " + mode_str(reg), reg))
    return ff
