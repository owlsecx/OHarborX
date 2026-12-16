from __future__ import annotations

import time
from typing import Any, Dict, List, Set, Tuple

from .auth_checks import audit_compose, audit_env, audit_harbor_yml, audit_nginx, audit_svc_yaml, harbor_auth_flat
from .colour_design_system import C
from .config import CONFIG
from .document_model import Target
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK
from .json_exports import audit_data_dir, audit_exports
from .knowledge_base import _DEFAULT_ADMIN_PW
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# TARGET AUDIT
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OHX-191", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

_ORDER: Tuple[str, ...] = ("harbor", "compose", "env", "svc", "nginx", "export")

def target_summary(t: Target) -> Dict[str, Any]:
    hy = next((d for d in t.of("harbor") if isinstance(d.data, dict)), None)
    s: Dict[str, Any] = {"role": "Harbor installation" if hy else "Harbor config set"}
    if hy:
        data = hy.data
        s["hostname"] = data.get("hostname", "-")
        s["external_url"] = data.get("external_url") or ("https" if isinstance(data.get("https"), dict) else "http only")
        s["internal_tls"] = "enabled" if t.state.get("internal_tls") else "disabled"
        s["admin_password"] = "default" if str(data.get("harbor_admin_password", "")).lower() in _DEFAULT_ADMIN_PW else "set"
        s["data_volume"] = data.get("data_volume", "-")
        flat, _src = harbor_auth_flat(hy)
        if flat.get("auth_mode"):
            s["auth_mode"] = flat["auth_mode"]
    if t.state["versions"]:
        s["version"] = ", ".join(sorted(set(t.state["versions"])))
    s["scanner"] = "trivy" if t.state.get("trivy") else "none"
    kinds: Dict[str, int] = {}
    for d in t.docs:
        k = d.kind.split(":")[0]
        kinds[k] = kinds.get(k, 0) + 1
    s["files"] = " ".join(k + "=" + str(v) for k, v in sorted(kinds.items()))
    if t.data_dirs:
        s["data_dirs"] = ", ".join(t.ctx.display(p) for p in t.data_dirs)
    return s

def audit_target(t: Target) -> Dict[str, Any]:
    t0 = time.time()
    ff: List[Dict[str, Any]] = []
    for d in t.docs:
        if not d.text and not d.read_error:
            d.load()
    t.docs.sort(key=lambda d: _ORDER.index(d.kind.split(":")[0]) if d.kind.split(":")[0] in _ORDER else 9)
    for d in t.docs:
        if d.read_error:
            ff.append(finding("OHX-192", file=d.display, evidence=d.read_error))
            continue
        k = d.kind.split(":")[0]
        fn = {"harbor": audit_harbor_yml, "compose": audit_compose, "env": audit_env,
              "svc": audit_svc_yaml, "nginx": audit_nginx}.get(k)
        if fn:
            _safe_run(ff, lambda fn=fn, d=d: fn(d, t), d.display)
    if t.of("export"):
        _safe_run(ff, lambda: audit_exports(t), t.name)
    if CONFIG.get("check_data_dir", True) and CONFIG.get("check_perms", True):
        for dd in t.data_dirs:
            _safe_run(ff, lambda dd=dd: audit_data_dir(dd, t.ctx), t.ctx.display(dd))
    if (t.state.get("harbor_yml") or t.of("compose")) and not t.state.get("trivy"):
        src = (t.of("harbor") or t.of("compose"))[0]
        ff.append(src.f("OHX-085", "no trivy block / trivy-adapter service"))
    summary: Dict[str, Any] = {}
    try:
        summary = target_summary(t)
    except Exception as e:
        ff.append(finding("OHX-191", file=t.name, evidence=type(e).__name__ + ": " + str(e)))
    ff.append(finding("OHX-190", file=t.name, evidence=summary.get("role", "?") + ", " + str(len(t.docs)) +
                      " file(s), " + str(len(t.data_dirs)) + " data dir(s)"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": t.name, "path": t.name, "kind": "harbor", "role": summary.get("role", "Harbor"),
        "summary": summary, "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }
