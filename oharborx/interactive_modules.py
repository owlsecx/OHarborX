from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo import run_demo
from .discovery import audit_targets, build_target, discover, filter_min
from .document_model import Doc, Target
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .identity_constants import __author__, __edition__, __license__, __website__
from .path_helpers import Ctx
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = True) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: List[Target], ctx: Ctx, label: str = "") -> None:
    if not targets:
        warn("Nothing to audit.")
        return
    for i, t in enumerate(targets, 1):
        print(progress_bar(i, len(targets), label=t.name[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_install() -> None:
    print_header("Audit a Harbor installation directory or single file")
    hint("A directory holding harbor.yml, docker-compose.yml and common/config (e.g. /opt/harbor), or one file:")
    hint("harbor.yml / harbor.yml.tmpl, docker-compose.yml, common/config/*/env|config.yml, nginx.conf.")
    p = _ask_path("Installation directory or file")
    if not p:
        return
    ctx = Ctx(None)
    t = build_target(p, ctx)
    ok(str(len(t.docs)) + " Harbor file(s) collected")
    _run_and_show([t], ctx, _safe_name(str(p)))

def module_audit_exports() -> None:
    print_header("Audit JSON exports (projects / members / robots / registries / configurations)")
    hint("Export with e.g. curl -u admin https://harbor/api/v2.0/robots?page_size=100 > robots.json")
    p = _ask_path("Export file or directory of exports")
    if not p:
        return
    ctx = Ctx(None)
    files = sorted(p.glob("*.json")) if p.is_dir() else [p]
    t = Target(ctx.display(p), ctx)
    t.docs = [Doc(f, "export", ctx) for f in files]
    _run_and_show([t], ctx, _safe_name(str(p)))

def module_data_walk() -> None:
    print_header("/data and /data/secret permission walk (offline)")
    hint("Point at Harbor's data_volume (default /data). Only metadata is read — secretkey length excepted.")
    p = _ask_path("Data directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(None)
    t = Target(ctx.display(p), ctx)
    t.data_dirs = [p]
    _run_and_show([t], ctx, "data")

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Harbor installations under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base, ctx), "discovering")
    if not found:
        warn("No Harbor installation found under " + str(base))
        return
    for f in found:
        ok("installation " + ctx.display(f))
    _run_and_show([build_target(f, ctx) for f in found], ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted VM image or backup — absolute paths (data_volume, certificates) resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /opt, /srv, /home, /root, /usr/local, /data ... Read-only, no network.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Component", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OHX-001 or 1)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "harbor.yml", "2": "docker-compose.yml excerpt", "3": "nginx.conf excerpt",
            "4": "/data permission script"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "harbor", "2": "compose", "3": "nginx", "4": "data"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OHarborX")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Scope: Harbor server configuration (harbor.yml, common/config, compose, /data, API exports).")
    hint("Not covered here: generic registry trust, MinIO, Dockerfiles, container runtime (sibling tools).")
    hint("Secrets (admin / DB / Redis / S3 / LDAP / OIDC / robot) are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
