from __future__ import annotations

import sys
import time

from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .identity_constants import __website__
from .interactive_modules import module_about, module_audit_exports, module_audit_install, module_audit_root, module_category_view, module_data_walk, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Installation",   "install dir (harbor.yml, compose, common/config) or one file"),
    ("2",  C.GREEN,   "Audit JSON Exports",   "projects / robots / members / registries / configurations"),
    ("3",  C.GREEN,   "Data Permission Walk", "/data and /data/secret modes"),
    ("4",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("5",  C.GREEN,   "Scan This Host",       "find Harbor installs locally (read-only)"),
    ("6",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("7",  C.MAGENTA, "Hardened Templates",   "harbor.yml / compose / nginx / perms"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened installation"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_audit_install,
    "2": module_audit_exports,
    "3": module_data_walk,
    "4": module_audit_root,
    "5": module_scan_local,
    "6": module_category_view,
    "7": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
