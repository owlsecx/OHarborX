from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from typing import List, Optional

from .colour_design_system import set_no_color
from .config import CONFIG
from .demo import run_demo
from .discovery import audit_targets, build_target, discover, filter_min, worst_severity
from .document_model import Doc, Target
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .identity_constants import __edition__, __website__
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OHarborX /opt/harbor                                  audit an installation dir (harbor.yml, compose, common/config)
  OHarborX --harbor /opt/harbor/harbor.yml              audit one harbor.yml / harbor.yml.tmpl
  OHarborX /opt/harbor --data /data                     add the /data + /data/secret permission walk
  OHarborX --export robots.json --export projects.json  audit API exports (JSON)
  OHarborX --root /mnt/image                            discover & audit an offline tree
  OHarborX --scan                                       discover Harbor installs on this host
  OHarborX /opt/harbor --sarif -o oharborx.sarif --min-severity medium --fail-on high
  OHarborX --list-rules --format md
  OHarborX --explain OHX-001
  OHarborX --template harbor > harbor-hardened.yml
  OHarborX --demo                                       self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(8) +
                 r["category"].ljust(13) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OHarborX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OHarborX — offline, read-only Harbor registry server configuration auditor")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Harbor installation directory or individual config file(s)")
    parser.add_argument("--harbor", metavar="FILE", action="append", help="harbor.yml / harbor.yml.tmpl (repeatable)")
    parser.add_argument("--compose", metavar="FILE", action="append", help="Harbor docker-compose.yml (repeatable)")
    parser.add_argument("--export", metavar="FILE/DIR", action="append",
                        help="JSON export: projects, members, robots, registries, configurations (repeatable)")
    parser.add_argument("--data", metavar="DIR", action="append",
                        help="Harbor data_volume to permission-walk (default: taken from harbor.yml)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover installs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover Harbor installs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / data-dir permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OHX-001)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OHarborX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)

    def resolve_all(vals: Optional[List[str]]) -> List[Path]:
        out: List[Path] = []
        for c in vals or []:
            p = _resolve_input(ctx, c)
            if p is None:
                raise FileNotFoundError(c)
            out.append(p)
        return out

    try:
        main_paths, harbor_files, compose_files, exports, data_dirs = (
            resolve_all(v) for v in (args.paths, args.harbor, args.compose, args.export, args.data))
    except FileNotFoundError as e:
        print(f"[ERROR] not found: {e}", file=sys.stderr)
        return 1
    exp_files = [f for e in exports for f in (sorted(e.glob("*.json")) if e.is_dir() else [e])]
    if any(not dd.is_dir() for dd in data_dirs):
        print("[ERROR] --data must be a directory", file=sys.stderr)
        return 1
    targets: List[Target] = [build_target(p, ctx) for p in main_paths]
    if harbor_files or compose_files:
        t = Target(", ".join(ctx.display(p) for p in harbor_files + compose_files), ctx)
        t.docs = [Doc(p, "harbor", ctx) for p in harbor_files] + [Doc(p, "compose", ctx) for p in compose_files]
        targets.append(t)
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base, ctx)
        known = {str(p.resolve()) for p in main_paths}
        targets.extend(build_target(p, ctx) for p in found if str(p.resolve()) not in known)
        if not found:
            print(f"[!] no Harbor installation discovered under {base}", file=sys.stderr)
    if exp_files or data_dirs:
        if not targets:
            targets.append(Target(", ".join(ctx.display(p) for p in (exp_files + data_dirs)[:3]), ctx))
        targets[0].docs.extend(Doc(e, "export", ctx) for e in exp_files)
        targets[0].data_dirs.extend(dd for dd in data_dirs if dd not in targets[0].data_dirs)
    if not targets:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(targets, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
