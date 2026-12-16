from __future__ import annotations

import difflib
import re
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .document_model import Doc, Target
from .knowledge_base import HARBOR_KEYS, _DANGEROUS_CAPS, _DEFAULT_ADMIN_PW, _DEFAULT_DB_PW, _INTERNAL_SERVICES, _KNOWN_CSRF_KEYS, _LEGACY_PROTO_RE, _PLACEHOLDER_PW, _SECRET_ENV_RE, _SEC_KEYS, _WEAK_CIPHER_RE
from .parsers import json_unwrap
from .path_helpers import is_group_readable, is_world_readable, is_world_writable, mode_str
from .value_helpers import as_list, dget, host_scope, is_reference, mask_secret, out_of_range, parse_url, password_weak, port_mappings, tb, to_int, version_tuple

# ═══════════════════════════════════════════════════════════════
# AUTH CHECKS (harbor.yml blocks and /configurations exports)
# ═══════════════════════════════════════════════════════════════

_AUTH_FLAT_KEYS: Tuple[str, ...] = (
    "auth_mode", "self_registration", "project_creation_restriction", "oidc_endpoint", "oidc_client_secret",
    "oidc_verify_cert", "oidc_scope", "oidc_client_id", "ldap_url", "ldap_search_dn", "ldap_search_password",
    "ldap_verify_cert", "ldap_filter", "ldap_scope", "ldap_base_dn", "uaa_verify_cert", "uaa_endpoint",
    "token_expiration", "robot_token_duration", "audit_log_forward_endpoint", "read_only",
)

def harbor_auth_flat(d: Doc) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """Map harbor.yml auth blocks (oidc:, ldap:, uaa:) onto the flat API key names."""
    data = d.data if isinstance(d.data, dict) else {}
    flat: Dict[str, Any] = {}
    src: Dict[str, str] = {}
    for k in _AUTH_FLAT_KEYS:
        if k in data:
            flat[k] = json_unwrap(data[k])
            src[k] = k
    for blk, prefix in (("oidc", "oidc_"), ("ldap", "ldap_"), ("uaa", "uaa_"), ("uaa_settings", "uaa_")):
        b = data.get(blk)
        if isinstance(b, dict):
            for k, v in b.items():
                fk = k if k.startswith(prefix) else prefix + k
                if fk == "ldap_search_pwd":
                    fk = "ldap_search_password"
                if fk not in flat:
                    flat[fk] = json_unwrap(v)
                    src[fk] = blk + "." + k
    return flat, src

def check_auth(d: Doc, flat: Dict[str, Any], src: Dict[str, str], is_export: bool) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    k = lambda name: src.get(name, name)  # noqa: E731
    mode = str(flat.get("auth_mode") or "").lower()
    if mode == "db_auth":
        ff.append(d.f("OHX-040", "auth_mode: db_auth", k("auth_mode")))
    oidc = mode == "oidc_auth" or bool(flat.get("oidc_endpoint"))
    if oidc:
        if tb(flat.get("oidc_verify_cert")) is False:
            ff.append(d.f("OHX-041", "oidc verify_cert: false", k("oidc_verify_cert")))
        sec = flat.get("oidc_client_secret")
        if sec and not is_reference(sec):
            ff.append(d.f("OHX-047", "oidc_client_secret = " + mask_secret(sec), k("oidc_client_secret")))
        ep = str(flat.get("oidc_endpoint") or "")
        if ep and parse_url(ep)[0] == "http":
            ff.append(d.f("OHX-048", "oidc_endpoint = " + ep, k("oidc_endpoint")))
    url = str(flat.get("ldap_url") or "")
    if url or mode == "ldap_auth":
        if tb(flat.get("ldap_verify_cert")) is False:
            ff.append(d.f("OHX-042", "ldap verify_cert: false", k("ldap_verify_cert")))
        pw = flat.get("ldap_search_password")
        if pw and not is_reference(pw):
            ff.append(d.f("OHX-043", "ldap_search_password = " + mask_secret(pw), k("ldap_search_password")))
        if url.lower().startswith("ldap://") or (url and "://" not in url and not url.endswith(":636")):
            ff.append(d.f("OHX-044", "ldap_url = " + url, k("ldap_url")))
    if tb(flat.get("uaa_verify_cert")) is False:
        ff.append(d.f("OHX-051", "uaa_verify_cert: false", k("uaa_verify_cert")))
    if tb(flat.get("self_registration")) is True:
        ff.append(d.f("OHX-045", "self_registration: on", k("self_registration")))
    if str(flat.get("project_creation_restriction") or "").lower() == "everyone":
        ff.append(d.f("OHX-046", "project_creation_restriction: everyone", k("project_creation_restriction")))
    rtd = flat.get("robot_token_duration")
    if out_of_range(rtd, 0, "max_robot_days", 365):
        n = to_int(rtd) or 0
        ff.append(d.f("OHX-049", "robot_token_duration = " + str(n) + (" (never)" if n < 0 else " days"),
                      k("robot_token_duration")))
    te = flat.get("token_expiration")
    if out_of_range(te, -10**9, "max_token_minutes", 60):
        ff.append(d.f("OHX-050", "token_expiration = " + str(te) + " min", k("token_expiration")))
    return ff

# ═══════════════════════════════════════════════════════════════
# harbor.yml
# ═══════════════════════════════════════════════════════════════

def _secret_values(data: Dict[str, Any]) -> List[Tuple[str, Any]]:
    out: List[Tuple[str, Any]] = []
    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, (path + "." if path else "") + str(k))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, path + "[" + str(i) + "]")
        elif node not in (None, "") and re.search(r"(password|secret|secretkey|accountkey|token|pwd)$",
                                                   path.split(".")[-1], re.I):
            if not is_reference(node):
                out.append((path, node))
    walk(data, "")
    return out

def check_trivy_block(d: Doc, t: Target, blk: Dict[str, Any], prefix: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t.state["trivy"] = True
    key = lambda n: (prefix + "." + n) if prefix else n  # noqa: E731
    if tb(blk.get("ignore_unfixed")) is True:
        ff.append(d.f("OHX-080", key("ignore_unfixed") + ": true", key("ignore_unfixed")))
    su = tb(blk.get("skip_update"))
    if su is True:
        ff.append(d.f("OHX-081", key("skip_update") + ": true", key("skip_update")))
    if tb(blk.get("insecure")) is True:
        ff.append(d.f("OHX-082", key("insecure") + ": true", key("insecure")))
    tok = blk.get("github_token")
    if tok and not is_reference(tok):
        ff.append(d.f("OHX-010", key("github_token") + " = " + mask_secret(tok), key("github_token")))
    if su is not True and tb(blk.get("ignore_unfixed")) is not True:
        ff.append(d.f("OHX-182", "trivy enabled, skip_update false"))
    return ff

def check_harbor_creds(d: Doc, t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    data = d.data
    if "harbor_admin_password" in data:
        pw = data.get("harbor_admin_password")
        spw = "" if pw is None else str(pw)
        if spw.lower() in _DEFAULT_ADMIN_PW:
            ff.append(d.f("OHX-001", "harbor_admin_password = " + mask_secret(spw), "harbor_admin_password"))
        elif spw.strip().lower() in _PLACEHOLDER_PW:
            ff.append(d.f("OHX-002", "harbor_admin_password = " + (mask_secret(spw) if spw else "(empty)"),
                          "harbor_admin_password"))
        elif not is_reference(spw):
            why = password_weak(spw, int(CONFIG.get("min_password_len", 12)))
            if why:
                ff.append(d.f("OHX-003", "harbor_admin_password " + mask_secret(spw) + " — " + why,
                              "harbor_admin_password"))
            else:
                ff.append(d.f("OHX-180", "harbor_admin_password " + mask_secret(spw)))
    dbpw = dget(data, "database.password")
    if dbpw is not None and str(dbpw).lower() in _DEFAULT_DB_PW:
        ff.append(d.f("OHX-004", "database.password = " + mask_secret(dbpw), "database.password"))
    ext_db = data.get("external_database")
    if isinstance(ext_db, dict):
        for name, blk in ext_db.items():
            if not isinstance(blk, dict):
                continue
            pw = blk.get("password")
            kp = "external_database." + name + ".password"
            if pw is not None and str(pw).lower() in _DEFAULT_DB_PW:
                ff.append(d.f("OHX-004", kp + " = " + mask_secret(pw), kp))
            elif pw and not is_reference(pw):
                ff.append(d.f("OHX-007", kp + " = " + mask_secret(pw), kp))
            sm = str(blk.get("ssl_mode") or blk.get("sslmode") or "").lower()
            if sm == "disable" and host_scope(str(blk.get("host", ""))) not in ("loopback",):
                ff.append(d.f("OHX-027", "external_database." + name + ".ssl_mode: disable (host " +
                              str(blk.get("host", "?")) + ")", "external_database." + name + ".ssl_mode"))
    er = data.get("external_redis")
    if isinstance(er, dict) and (er.get("host") or "external_redis" in d.lines):
        pw = er.get("password")
        if pw in (None, ""):
            ff.append(d.f("OHX-006", "external_redis.host=" + str(er.get("host", "?")) + " password empty",
                          "external_redis"))
    st = data.get("storage_service")
    if isinstance(st, dict):
        for drv, blk in st.items():
            if not isinstance(blk, dict):
                continue
            for sk in ("secretkey", "accountkey", "password", "keyfile_content", "secret"):
                v = blk.get(sk)
                if v and not is_reference(v):
                    kp = "storage_service." + drv + "." + sk
                    ff.append(d.f("OHX-009", kp + " = " + mask_secret(v), kp))
            if tb(blk.get("skipverify")) is True:
                kp = "storage_service." + drv + ".skipverify"
                ff.append(d.f("OHX-122", kp + ": true", kp))
    secrets = _secret_values(data)
    if secrets and CONFIG.get("check_perms", True):
        if is_world_readable(d.path):
            ff.append(d.f("OHX-005", "mode " + mode_str(d.path) + ", " + str(len(secrets)) +
                          " inline secret(s): " + ", ".join(p for p, _ in secrets[:4])))
        elif is_group_readable(d.path):
            ff.append(d.f("OHX-005", "mode " + mode_str(d.path) + " (group-readable), " + str(len(secrets)) +
                          " inline secret(s)", severity="medium"))
    if CONFIG.get("check_perms", True) and is_world_writable(d.path):
        ff.append(d.f("OHX-147", d.display + " mode " + mode_str(d.path)))
    return ff

def check_harbor_transport(d: Doc, t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    data = d.data
    ext = str(data.get("external_url") or "")
    if ext and parse_url(ext)[0] == "http":
        ff.append(d.f("OHX-020", "external_url: " + ext, "external_url"))
    hs = data.get("https")
    ext_https = parse_url(ext)[0] == "https" if ext else False
    https_on = isinstance(hs, dict)
    t.state["https"] = https_on or ext_https
    if not https_on and not ext_https:
        ff.append(d.f("OHX-021", "no https block" + (", external_url " + ext if ext else ""), "http"))
    if https_on:
        base = d.path.parent
        for key, rid in (("certificate", "OHX-022"), ("private_key", "OHX-023")):
            v = hs.get(key)
            if not v:
                ff.append(d.f(rid, "https." + key + " not set", "https"))
                continue
            rp = d.ctx.real(str(v), base)
            if CONFIG.get("check_perms", True) and (d.ctx.root or rp.is_absolute()):
                if not rp.exists():
                    ff.append(d.f("OHX-024", "https." + key + " → " + str(v) + " not found", "https." + key))
                elif key == "private_key" and is_world_readable(rp):
                    ff.append(d.f("OHX-149", str(v) + " mode " + mode_str(rp), "https." + key))
    itls = data.get("internal_tls")
    enabled = tb(dget(data, "internal_tls.enabled")) if isinstance(itls, dict) else None
    t.state["internal_tls"] = bool(enabled)
    if not enabled:
        ff.append(d.f("OHX-025", "internal_tls.enabled: " + ("false" if enabled is False else "absent (default false)"),
                      "internal_tls.enabled" if enabled is False else ""))
    if enabled and (https_on or ext_https):
        ff.append(d.f("OHX-181", "https + internal_tls"))
    host = str(data.get("hostname") or "")
    if host:
        hsc = host_scope(host)
        if host.lower() in ("reg.mydomain.com", "localhost", "127.0.0.1", "your.domain.com") or hsc != "hostname":
            ff.append(d.f("OHX-028", "hostname: " + host, "hostname"))
    return ff

def check_harbor_services(d: Doc, t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    data = d.data
    tv = data.get("trivy")
    if isinstance(tv, dict):
        ff.extend(check_trivy_block(d, t, tv, "trivy"))
    if "clair" in data:
        ff.append(d.f("OHX-084", "clair block present", "clair"))
    if "chart" in data or "chartmuseum" in data:
        key = "chartmuseum" if "chartmuseum" in data else "chart"
        ff.append(d.f("OHX-162", key + " configured", key))
    if "notary" not in data or tb(dget(data, "notary.enabled")) is False:
        ff.append(d.f("OHX-161", "no notary / signing configuration in harbor.yml"))
    mw = dget(data, "jobservice.max_job_workers")
    if out_of_range(mw, 1, "max_job_workers", 50):
        ff.append(d.f("OHX-124", "jobservice.max_job_workers = " + str(mw), "jobservice.max_job_workers"))
    if tb(dget(data, "notification.enabled")) is False:
        ff.append(d.f("OHX-133", "notification.enabled: false", "notification.enabled"))
    lv = str(dget(data, "log.level") or "").lower()
    if lv == "debug":
        ff.append(d.f("OHX-130", "log.level: debug", "log.level"))
    ee = dget(data, "log.external_endpoint")
    if isinstance(ee, dict) and str(ee.get("protocol", "")).lower() in ("tcp", "udp"):
        ff.append(d.f("OHX-131", "log.external_endpoint " + str(ee.get("protocol")) + "://" + str(ee.get("host", "?")) +
                      ":" + str(ee.get("port", "")), "log.external_endpoint"))
    if tb(dget(data, "metric.enabled")) is True:
        port = dget(data, "metric.port") or 9090
        t.state["metric_port"] = int(port) if str(port).isdigit() else 9090
        ff.append(d.f("OHX-134", "metric.enabled: true port " + str(port) + " path " + str(dget(data, "metric.path") or "/metrics"),
                      "metric.enabled"))
    px = data.get("proxy")
    if isinstance(px, dict) and (px.get("http_proxy") or px.get("https_proxy")):
        np = str(px.get("no_proxy") or "")
        missing = [c for c in ("core", "registry", "jobservice", "postgresql", "redis") if c not in np]
        if missing:
            ff.append(d.f("OHX-094", "proxy set, no_proxy lacks " + ",".join(missing), "proxy"))
    if dget(data, "registry.relativeurls") is not None:
        ff.append(d.f("OHX-126", "registry.relativeurls = " + str(dget(data, "registry.relativeurls")),
                      "registry.relativeurls"))
    ver = data.get("_version")
    if ver:
        ff.extend(version_findings(d, str(ver), "_version", t))
    return ff

def version_findings(d: Doc, ver: str, key: str, t: Target, line: int = 0) -> List[Dict[str, Any]]:
    vt = version_tuple(ver)
    if not vt:
        return []
    t.state["versions"].append(".".join(str(x) for x in vt))
    if vt[0] < 2:
        return [d.f("OHX-160", key + " = " + ver + " (Harbor 1.x — long end-of-life)", key, line)]
    if vt < (2, 11, 0):
        return [d.f("OHX-160", key + " = " + ver + " (older than the supported 2.x window)", key, line)]
    return []

def check_harbor_hygiene(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for k, ln in d.dups[:10]:
        ff.append(d.f("OHX-194", k, line=ln))
    if d.bad:
        ff.append(d.f("OHX-193", str(len(d.bad)) + " line(s), first: " + d.bad[0][0], line=d.bad[0][1]))
    if d.kind == "harbor" and isinstance(d.data, dict):
        for k in d.data:
            if k not in HARBOR_KEYS:
                sug = difflib.get_close_matches(k, sorted(_SEC_KEYS | HARBOR_KEYS), n=1, cutoff=0.8)
                ff.append(d.f("OHX-195", k + ((" → did you mean " + sug[0] + "?") if sug else ""), k))
    return ff

def audit_harbor_yml(d: Doc, t: Target) -> List[Dict[str, Any]]:
    t.state["harbor_yml"] = True
    if not isinstance(d.data, dict):
        return []
    ff: List[Dict[str, Any]] = []
    ff.extend(check_harbor_creds(d, t))
    ff.extend(check_harbor_transport(d, t))
    ff.extend(check_harbor_services(d, t))
    flat, src = harbor_auth_flat(d)
    ff.extend(check_auth(d, flat, src, is_export=False))
    ff.extend(check_harbor_hygiene(d))
    dv = d.data.get("data_volume")
    if dv and CONFIG.get("check_data_dir", True):
        rp = d.ctx.real(str(dv), d.path.parent)
        if rp.is_dir() and rp not in t.data_dirs:
            t.data_dirs.append(rp)
    return ff

# ═══════════════════════════════════════════════════════════════
# docker-compose.yml (Harbor stack)
# ═══════════════════════════════════════════════════════════════

def _svc_base(name: str) -> str:
    n = name.lower()
    return n[len("harbor-"):] if n.startswith("harbor-") and n not in _INTERNAL_SERVICES else n

def _env_items(env: Any) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(env, dict):
        for k, v in env.items():
            out.append((str(k), "" if v is None else str(v)))
    elif isinstance(env, list):
        for x in env:
            s = str(x)
            if "=" in s:
                k, v = s.split("=", 1)
                out.append((k.strip(), v.strip()))
    return out

def audit_compose(d: Doc, t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    svcs = d.data.get("services") if isinstance(d.data, dict) else None
    if not isinstance(svcs, dict):
        return check_harbor_hygiene(d)
    for name, sv in svcs.items():
        if not isinstance(sv, dict):
            continue
        kp = "services." + name
        base = _svc_base(name)
        img = str(sv.get("image") or "")
        if "goharbor/" in img:
            tag = img.rsplit(":", 1)[1] if ":" in img.split("/")[-1] else "latest"
            if tag in ("latest", "dev") or not version_tuple(tag):
                ff.append(d.f("OHX-160", name + " image " + img + " (unpinned tag)", kp + ".image", severity="low"))
            elif not t.state.get("harbor_yml") or not t.state["versions"]:
                ff.extend(version_findings(d, tag, kp + ".image", t))
            elif version_tuple(tag) and version_tuple(tag)[0] < 2:
                ff.extend(version_findings(d, tag, kp + ".image", t))
        if "trivy" in base:
            t.state["trivy"] = True
        if "clair" in base:
            ff.append(d.f("OHX-084", "service " + name + " (" + img + ")", kp))
        if "chartmuseum" in base:
            ff.append(d.f("OHX-162", "service " + name, kp))
        is_proxy = base in ("proxy", "nginx") or "nginx-photon" in img
        for hip, hport, cport in port_mappings(sv.get("ports")):
            if host_scope(hip) not in ("wildcard",):
                continue
            cp = to_int(cport.split("-")[0])
            if cp is None:
                continue
            if cp == int(t.state.get("metric_port", 9090)) or cp in (9090, 9091) and not is_proxy:
                ff.append(d.f("OHX-115", name + " publishes " + (hport or "?") + ":" + cport + " on 0.0.0.0",
                              kp + ".ports"))
                continue
            if is_proxy:
                continue
            if base in _INTERNAL_SERVICES or cp in (5432, 6379, 5000, 5001):
                ff.append(d.f("OHX-110", name + " publishes " + (hport or "random") + ":" + cport + " on 0.0.0.0",
                              kp + ".ports"))
        if tb(sv.get("privileged")) is True:
            ff.append(d.f("OHX-111", name + " privileged: true", kp + ".privileged"))
        for vol in as_list(sv.get("volumes")):
            vs = str(vol.get("source", "")) if isinstance(vol, dict) else str(vol)
            if "docker.sock" in vs:
                ff.append(d.f("OHX-112", name + " mounts " + vs, kp + ".volumes"))
                continue
            host = vs.split(":", 1)[0]
            if host.startswith("/") and CONFIG.get("check_perms", True):
                rp = d.ctx.real(host)
                if rp.is_dir() and is_world_writable(rp):
                    ff.append(d.f("OHX-140", name + " bind-mount " + host + " mode " + mode_str(rp), kp + ".volumes"))
        caps = [str(c).upper().replace("CAP_", "") for c in as_list(sv.get("cap_add"))]
        bad = sorted(set(caps) & _DANGEROUS_CAPS)
        if bad:
            ff.append(d.f("OHX-113", name + " cap_add " + ",".join(bad), kp + ".cap_add"))
        if str(sv.get("network_mode") or "").lower() == "host":
            ff.append(d.f("OHX-114", name + " network_mode: host", kp + ".network_mode"))
        for so in as_list(sv.get("security_opt")):
            if "unconfined" in str(so).lower():
                ff.append(d.f("OHX-116", name + " security_opt " + str(so), kp + ".security_opt"))
        for k, v in _env_items(sv.get("environment")):
            if _SECRET_ENV_RE.search(k) and v and not is_reference(v):
                if v.lower() in _DEFAULT_DB_PW:
                    ff.append(d.f("OHX-004", name + " " + k + "=" + mask_secret(v), kp + ".environment"))
                else:
                    ff.append(d.f("OHX-011", name + " " + k + "=" + mask_secret(v), kp + ".environment"))
            if k.upper() == "LOG_LEVEL" and v.lower() == "debug":
                ff.append(d.f("OHX-130", name + " LOG_LEVEL=debug", kp + ".environment"))
    ff.extend(check_harbor_hygiene(d))
    return ff

# ═══════════════════════════════════════════════════════════════
# common/config/*/env
# ═══════════════════════════════════════════════════════════════

_INTERNAL_SECRETS: Tuple[str, ...] = ("CORE_SECRET", "JOBSERVICE_SECRET", "REGISTRY_CREDENTIAL_PASSWORD",
                                      "CSRF_KEY", "SECRET_KEY", "REGISTRY_HTTP_SECRET")

def audit_env(d: Doc, t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    env: Dict[str, str] = d.data if isinstance(d.data, dict) else {}
    comp = d.comp
    has_secret = False
    for k, v in env.items():
        ku = k.upper()
        if _SECRET_ENV_RE.search(ku) and v and not is_reference(v):
            has_secret = True
        if ku in _INTERNAL_SECRETS:
            if v.lower() in _KNOWN_CSRF_KEYS or len(v) < 16 or re.fullmatch(r"(.)\1+", v or "x"):
                ff.append(d.f("OHX-008", k + "=" + (mask_secret(v) if v else "(empty)") + " (len " + str(len(v)) + ")", k))
        if ku in ("POSTGRESQL_PASSWORD", "POSTGRES_PASSWORD", "DATABASE_PASSWORD") and v.lower() in _DEFAULT_DB_PW:
            ff.append(d.f("OHX-004", k + "=" + mask_secret(v), k))
        if ku == "LOG_LEVEL" and v.lower() == "debug":
            ff.append(d.f("OHX-130", k + "=debug", k))
        if ku.startswith("_REDIS_URL") or ku == "REDIS_URL" or ku.endswith("_REDIS_URL"):
            sch, host, _p = parse_url(v)
            if host and host not in ("redis", "localhost", "127.0.0.1") and "@" not in v and "password" not in v:
                ff.append(d.f("OHX-006", k + "=" + re.sub(r"//[^@]*@", "//***@", v), k))
        if ku == "EXT_ENDPOINT" and parse_url(v)[0] == "http" and not t.state.get("harbor_yml"):
            ff.append(d.f("OHX-020", k + "=" + v, k))
        if ku == "INTERNAL_TLS_ENABLED" and tb(v) is False and not t.state.get("harbor_yml"):
            ff.append(d.f("OHX-025", k + "=" + v, k))
        tv = ku.replace("SCANNER_TRIVY_", "") if ku.startswith("SCANNER_TRIVY_") else ""
        if tv:
            t.state["trivy"] = True
            if tv == "IGNORE_UNFIXED" and tb(v) is True:
                ff.append(d.f("OHX-080", k + "=" + v, k))
            elif tv == "SKIP_UPDATE" and tb(v) is True:
                ff.append(d.f("OHX-081", k + "=" + v, k))
            elif tv == "INSECURE" and tb(v) is True:
                ff.append(d.f("OHX-082", k + "=" + v, k))
            elif tv == "GITHUB_TOKEN" and v and not is_reference(v):
                ff.append(d.f("OHX-010", k + "=" + mask_secret(v), k))
        if ku == "ROBOT_TOKEN_DURATION" and out_of_range(v, 0, "max_robot_days", 365):
            ff.append(d.f("OHX-049", k + "=" + v, k))
        if ku == "MAX_JOB_WORKERS" and out_of_range(v, 1, "max_job_workers", 50):
            ff.append(d.f("OHX-124", k + "=" + v, k))
    if CONFIG.get("check_perms", True):
        if is_world_writable(d.path):
            ff.append(d.f("OHX-147", d.display + " mode " + mode_str(d.path)))
        elif has_secret and is_world_readable(d.path):
            ff.append(d.f("OHX-148", comp + "/env mode " + mode_str(d.path)))
    return ff

# ═══════════════════════════════════════════════════════════════
# common/config/*/config.yml (registry, jobservice, registryctl, trivy, clair)
# ═══════════════════════════════════════════════════════════════

def audit_svc_yaml(d: Doc, t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    data = d.data if isinstance(d.data, dict) else {}
    comp = d.comp
    if comp == "registry":
        dbg = dget(data, "http.debug.addr")
        if dbg:
            h = str(dbg).rsplit(":", 1)[0] if ":" in str(dbg) else ""
            if host_scope(h) not in ("loopback",):
                ff.append(d.f("OHX-120", "http.debug.addr: " + str(dbg), "http.debug.addr"))
        realm = str(dget(data, "auth.token.realm") or "")
        if realm and parse_url(realm)[0] == "http" and not re.match(r"^http://(core|harbor-core)(:|/)", realm):
            ff.append(d.f("OHX-121", "auth.token.realm: " + realm, "auth.token.realm"))
        st = data.get("storage")
        if isinstance(st, dict):
            for drv, blk in st.items():
                if not isinstance(blk, dict):
                    continue
                if tb(blk.get("skipverify")) is True:
                    ff.append(d.f("OHX-122", "storage." + drv + ".skipverify: true", "storage." + drv + ".skipverify"))
                for sk in ("secretkey", "accountkey", "password"):
                    v = blk.get(sk)
                    if v and not is_reference(v):
                        ff.append(d.f("OHX-009", "storage." + drv + "." + sk + " = " + mask_secret(v),
                                      "storage." + drv + "." + sk))
        ru = str(dget(data, "proxy.remoteurl") or "")
        if ru and parse_url(ru)[0] == "http":
            ff.append(d.f("OHX-095", "proxy.remoteurl: " + ru, "proxy.remoteurl"))
        if str(dget(data, "log.level") or "").lower() == "debug":
            ff.append(d.f("OHX-130", "log.level: debug", "log.level"))
        if dget(data, "http.relativeurls") is not None:
            ff.append(d.f("OHX-126", "http.relativeurls = " + str(dget(data, "http.relativeurls")), "http.relativeurls"))
    elif comp == "jobservice":
        w = dget(data, "worker_pool.workers")
        if out_of_range(w, 1, "max_job_workers", 50):
            ff.append(d.f("OHX-124", "worker_pool.workers = " + str(w), "worker_pool.workers"))
        for lg in as_list(data.get("loggers")) + as_list(dget(data, "job_loggers")):
            if isinstance(lg, dict) and str(lg.get("level", "")).upper() == "DEBUG":
                ff.append(d.f("OHX-130", "logger " + str(lg.get("name", "?")) + " level DEBUG", "loggers"))
                break
        if str(data.get("protocol") or "").lower() == "http" and not t.state.get("internal_tls"):
            ff.append(d.f("OHX-125", "jobservice protocol: http port " + str(data.get("port", "?")), "protocol"))
    elif comp == "registryctl":
        if str(data.get("protocol") or "").lower() == "http" and not t.state.get("internal_tls"):
            ff.append(d.f("OHX-125", "registryctl protocol: http port " + str(data.get("port", "?")), "protocol"))
        lvl = str(data.get("log_level") or dget(data, "log.level") or "").lower()
        if lvl == "debug":
            ff.append(d.f("OHX-130", "registryctl log_level: debug", "log_level"))
    elif comp == "trivy":
        blk = data.get("trivy") if isinstance(data.get("trivy"), dict) else data
        ff.extend(check_trivy_block(d, t, blk, "trivy" if blk is not data else ""))
    elif comp in ("clair", "clair-adapter"):
        ff.append(d.f("OHX-084", d.display))
    ff.extend(check_harbor_hygiene(d))
    return ff

# ═══════════════════════════════════════════════════════════════
# nginx / portal
# ═══════════════════════════════════════════════════════════════

def _nginx_servers(dirs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    servers: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    depth = 0
    for x in dirs:
        if x["name"] == "__block__" and x["args"] == "server" and cur is None:
            cur = {"line": x["line"], "listen": [], "ssl": False, "hsts": False, "redirect": False,
                   "proxy_pass": [], "verify": False, "depth": len(x["path"])}
            continue
        if cur is None:
            continue
        if x["name"] == "__end__" and len(x["path"]) == cur["depth"] and x["args"] == "server":
            servers.append(cur)
            cur = None
            continue
        n, a = x["name"], x["args"]
        if n == "listen":
            cur["listen"].append(a)
            if re.search(r"\bssl\b", a) or a.split()[0].endswith("443"):
                cur["ssl"] = True
        elif n in ("ssl_certificate",):
            cur["ssl"] = True
        elif n == "add_header" and "strict-transport-security" in a.lower():
            cur["hsts"] = True
        elif n == "return" and re.match(r"^30[1278]\s+https://", a):
            cur["redirect"] = True
        elif n == "rewrite" and "https://" in a:
            cur["redirect"] = True
        elif n == "proxy_pass":
            cur["proxy_pass"].append(a)
        elif n == "proxy_ssl_verify" and a.strip().lower() == "on":
            cur["verify"] = True
    return servers

def audit_nginx(d: Doc, t: Target) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    dirs = d.directives
    portal = d.comp == "portal"
    tokens_set = False
    global_verify = any(x["name"] == "proxy_ssl_verify" and x["args"].strip() == "on" and
                        not any(p == "server" for p in x["path"]) for x in dirs)
    for x in dirs:
        n, a = x["name"], x["args"]
        if n == "ssl_protocols":
            bad = sorted({m.group(1) for m in _LEGACY_PROTO_RE.finditer(a)})
            if bad:
                ff.append(d.f("OHX-100", "ssl_protocols " + a, line=x["line"]))
        elif n == "ssl_ciphers":
            toks = [c for c in re.split(r"[:\s'\"]+", a) if c]
            weak = [c for c in toks if not c.startswith("!") and not c.startswith("-") and _WEAK_CIPHER_RE.search(c)]
            if weak or (a.strip("'\" ").upper() in ("ALL", "DEFAULT", "HIGH:MEDIUM")):
                ff.append(d.f("OHX-101", "ssl_ciphers " + ":".join(weak[:6] or toks[:3]), line=x["line"]))
        elif n == "server_tokens":
            tokens_set = True
            if a.strip().lower() in ("on", "build"):
                ff.append(d.f("OHX-102", "server_tokens " + a, line=x["line"]))
    if not tokens_set and not portal and dirs:
        ff.append(d.f("OHX-102", "server_tokens not set (nginx default on)"))
    servers = _nginx_servers(dirs)
    has_ssl = any(s["ssl"] for s in servers)
    for s in servers:
        if s["ssl"] and not s["hsts"] and not portal:
            ff.append(d.f("OHX-103", "server listen " + ", ".join(s["listen"][:2]), line=s["line"]))
        if not s["ssl"] and not portal and s["proxy_pass"] and not s["redirect"]:
            ff.append(d.f("OHX-104", "plain listen " + ", ".join(s["listen"][:2]) + " → " + s["proxy_pass"][0] +
                          ("" if has_ssl else " (no TLS server at all)"), line=s["line"]))
        tls_up = [p for p in s["proxy_pass"] if p.startswith("https://")]
        if tls_up and not s["verify"] and not global_verify:
            ff.append(d.f("OHX-105", "proxy_pass " + tls_up[0] + " without proxy_ssl_verify on", line=s["line"]))
    return ff
