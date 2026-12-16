from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .config import CONFIG
from .document_model import Doc, Target, classify_path
from .finding_model import _SEV_RANK, sev_at_least
from .identity_constants import __version__
from .path_helpers import Ctx
from .target_audit import audit_target, compute_score
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "tmp", "node_modules", ".git", "__pycache__",
                        "database", "registry", "redis", "job_logs", "trivy-adapter", "docker", "overlay2",
                        "snap", "lost+found", "cache"}

def collect_dir(base: Path, ctx: Ctx, depth: int = 0, out: Optional[List[Doc]] = None) -> List[Doc]:
    """Collect classifiable Harbor files below an installation directory."""
    out = [] if out is None else out
    if depth > int(CONFIG.get("max_depth", 6)) or len(out) >= int(CONFIG.get("max_files", 400)):
        return out
    try:
        entries = sorted(base.iterdir())
    except OSError:
        return out
    for e in entries:
        try:
            if e.is_symlink():
                continue
            if e.is_dir():
                if (e.name in _SKIP_DIRS and e.parent.name != "config") or e.name == "secret":
                    continue
                collect_dir(e, ctx, depth + 1, out)
            elif e.is_file():
                k = classify_path(e)
                if k == "export" and depth > 2:
                    continue
                if k:
                    d = Doc(e, k, ctx)
                    if k in ("compose", "export"):
                        d.load()
                        if k == "compose" and "goharbor" not in d.text and "harbor" not in d.text.lower():
                            continue
                        if k == "export" and not d.export_type and not d.bad:
                            continue
                    out.append(d)
        except OSError:
            continue
    return out

def build_target(p: Path, ctx: Ctx, data_dirs: Optional[List[Path]] = None,
                 exports: Optional[List[Path]] = None) -> Target:
    t = Target(ctx.display(p), ctx)
    if p.is_dir():
        t.docs = collect_dir(p, ctx)
        for cand in (p / "data", p / "harbor-data"):
            if (cand / "secret").is_dir():
                t.data_dirs.append(cand)
        if (p / "secret").is_dir() and p not in t.data_dirs:
            t.data_dirs.append(p)
    else:
        k = classify_path(p) or ("harbor" if p.suffix in (".yml", ".yaml", ".tmpl") else "export"
                                 if p.suffix == ".json" else "env:core")
        t.docs = [Doc(p, k, ctx)]
    for e in exports or []:
        t.docs.append(Doc(e, "export", ctx))
    for dd in data_dirs or []:
        if dd not in t.data_dirs:
            t.data_dirs.append(dd)
    return t

def discover(base: Path, ctx: Ctx) -> List[Path]:
    """Find Harbor installation directories (containing harbor.yml or common/config) under base."""
    found: List[Path] = []
    starts = [base / s for s in ("etc", "opt", "srv", "home", "root", "usr/local", "data")] if str(base) in ("/",) or \
        (ctx.root and base == ctx.root) else [base]
    seen: Set[str] = set()
    for st in starts:
        if not st.is_dir():
            continue
        for root, dnames, fnames in os.walk(st):
            rp = Path(root)
            depth = len(rp.relative_to(st).parts)
            dnames[:] = [x for x in dnames if x not in _SKIP_DIRS and x != "secret" and depth < 6]
            if any(f in ("harbor.yml", "harbor.yaml", "harbor.yml.tmpl") for f in fnames) or \
                    (rp.name == "config" and rp.parent.name == "common" and (rp / "core").is_dir()):
                inst = rp.parent.parent if rp.name == "config" and rp.parent.name == "common" else rp
                if str(inst) not in seen and not any(str(inst).startswith(s + os.sep) for s in seen):
                    seen.add(str(inst))
                    found.append(inst)
                dnames[:] = []
            if len(found) >= 50:
                break
    return found

def audit_targets(targets: List[Target], ctx: Ctx) -> Dict[str, Any]:
    reports = [audit_target(t) for t in targets]
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OHarborX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
