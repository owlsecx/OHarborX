from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .parsers import json_line, parse_env, parse_nginx, parse_yaml_lite
from .path_helpers import Ctx
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# DOCUMENT & TARGET MODEL
# ═══════════════════════════════════════════════════════════════

_SVC_DIRS: Set[str] = {"core", "jobservice", "registry", "registryctl", "trivy-adapter", "db", "redis",
                       "log", "exporter", "portal", "nginx", "clair", "clair-adapter", "notary", "chartserver"}

def classify_path(p: Path) -> Optional[str]:
    n = p.name.lower()
    par = p.parent.name.lower()
    if n in ("harbor.yml", "harbor.yaml", "harbor.yml.tmpl", "harbor.yaml.tmpl"):
        return "harbor"
    if n in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        return "compose"
    if n == "env" and par in _SVC_DIRS:
        return "env:" + par
    if re.fullmatch(r"(trivy|trivy-adapter)[\w.-]*\.env", n):
        return "env:trivy-adapter"
    if n in ("config.yml", "config.yaml") and par in _SVC_DIRS:
        return "svc:" + par
    if re.fullmatch(r"trivy[\w.-]*\.ya?ml", n):
        return "svc:trivy"
    if re.fullmatch(r"clair[\w.-]*\.ya?ml", n):
        return "svc:clair"
    if n == "nginx.conf" or (n.endswith(".conf") and par in ("conf.d", "nginx", "portal")):
        return "nginx:" + (par if par in ("portal",) else "nginx")
    if n.endswith(".json") and not n.startswith("."):
        return "export"
    return None

class Doc:
    def __init__(self, path: Path, kind: str, ctx: Ctx) -> None:
        self.path = path
        self.kind = kind
        self.ctx = ctx
        self.display = ctx.display(path)
        self.text = ""
        self.data: Any = {}
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []
        self.bad: List[Tuple[str, int]] = []
        self.directives: List[Dict[str, Any]] = []
        self.read_error = ""
        self.export_type = ""

    @property
    def comp(self) -> str:
        return self.kind.split(":", 1)[1] if ":" in self.kind else self.kind

    def load(self) -> None:
        try:
            if self.path.stat().st_size > 8 * 1024 * 1024:
                self.read_error = "file larger than 8 MiB — skipped"
                return
            self.text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_error = str(e)
            return
        k = self.kind
        if k in ("harbor", "compose") or k.startswith("svc:"):
            self.data, self.lines, self.dups, self.bad = parse_yaml_lite(self.text)
        elif k.startswith("env:"):
            self.data, self.lines = parse_env(self.text)
        elif k.startswith("nginx:"):
            self.directives = parse_nginx(self.text)
        elif k == "export":
            try:
                self.data = json.loads(self.text)
            except ValueError as e:
                self.bad = [("invalid JSON: " + str(e)[:50], 0)]
                self.data = None
            from .json_exports import detect_export
            self.export_type = detect_export(self.data)

    def ln(self, key: str) -> int:
        if self.kind == "export":
            return json_line(self.text, key.split(".")[-1])
        return self.lines.get(key, 0)

    def f(self, rid: str, evidence: str = "", key: str = "", line: int = 0, **kw: Any) -> Dict[str, Any]:
        return finding(rid, evidence=evidence, file=self.display, line=line or (self.ln(key) if key else 0), **kw)

class Target:
    """One Harbor installation: harbor.yml + compose + common/config + exports + data dirs."""

    def __init__(self, name: str, ctx: Ctx) -> None:
        self.name = name
        self.ctx = ctx
        self.docs: List[Doc] = []
        self.data_dirs: List[Path] = []
        self.state: Dict[str, Any] = {"trivy": False, "harbor_yml": False, "versions": [],
                                      "internal_tls": None, "https": None, "metric_port": 9090}

    def of(self, prefix: str) -> List[Doc]:
        return [d for d in self.docs if d.kind == prefix or d.kind.startswith(prefix + ":")]
