from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Dict, List

from .config import CONFIG
from .discovery import audit_targets, build_target
from .exports import EXPORTERS
from .hardened_templates import HARDENED_TEMPLATES
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section
from .value_helpers import mask_secret

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = [
    # public defaults (Harbor12345 / root123) appear in rule titles and are not counted as leaks
    "S3cr3tAccessKeyDemo0000111122223333", "ldapBindPassw0rdDemo!",
    "oidcClientSecretDemo-9f8e7d6c5b4a", "owlsec_demo_gh_token_not_secret", "robotSecretDemoXyZ0123456789abc",
    "redisPlainDemo4567", "replAccessSecretDemo-7777",
]

_DEMO_HARBOR_WEAK = """# OHarborX demo — deliberately insecure harbor.yml
hostname: 192.168.10.20
http: {port: 80}
# https: {port: 443, certificate: /your/certificate/path, private_key: /your/private/key/path}
internal_tls:
  enabled: false
external_url: http://192.168.10.20
harbor_admin_password: Harbor12345
database:
  password: root123
data_volume: @D@/data
storage_service:
  s3: {accesskey: AKIADEMO0000, secretkey: S3cr3tAccessKeyDemo0000111122223333, bucket: harbor, skipverify: true}
trivy:
  ignore_unfixed: true
  skip_update: true
  insecure: true
  github_token: owlsec_demo_gh_token_not_secret
clair: {updaters_interval: 12}
jobservice: {max_job_workers: 500}
notification: {enabled: false, webhook_job_max_retry: 3}
chart: {absolute_url: disabled}
log:
  level: debug
  local: {rotate_count: 1, rotate_size: 200M, location: /var/log/harbor}
  external_endpoint: {protocol: udp, host: syslog.example.net, port: 514}
_version: 1.10.0
external_redis:
  host: redis.example.net:6379
  password:
proxy: {http_proxy: "http://proxy.example.net:3128", https_proxy: "http://proxy.example.net:3128", no_proxy: 127.0.0.1}
metric: {enabled: true, port: 9090, path: /metrics}
upload_purging: {enabled: false}
registry: {relativeurls: true}
auth_mode: ldap_auth
self_registration: on
project_creation_restriction: everyone
token_expiration: 600
robot_token_duration: -1
ldap:
  url: ldap://ldap.example.net
  search_dn: cn=admin,dc=example,dc=net
  search_password: ldapBindPassw0rdDemo!
  verify_cert: false
oidc:
  endpoint: http://idp.example.net/auth/realms/harbor
  client_secret: oidcClientSecretDemo-9f8e7d6c5b4a
  verify_cert: false
internl_tls: {enabled: true}
"""

_DEMO_COMPOSE_WEAK = """# OHarborX demo — insecure Harbor docker-compose.yml
version: '2.3'
services:
  log: {image: "goharbor/harbor-log:v1.10.0", ports: ["1514:10514"]}
  registry:
    image: goharbor/registry-photon:v1.10.0
    ports: ["5000:5000"]
    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]
  postgresql:
    image: goharbor/harbor-db:v1.10.0
    ports: ["5432:5432"]
    environment:
      POSTGRES_PASSWORD: root123
  redis: {image: "goharbor/redis-photon:latest", ports: ["0.0.0.0:6379:6379"]}
  core:
    image: goharbor/harbor-core:v1.10.0
    privileged: true
    cap_add: [SYS_ADMIN]
    security_opt: ["seccomp:unconfined"]
    environment: ["LOG_LEVEL=debug", "CORE_SECRET=changeme"]
  jobservice: {image: "goharbor/harbor-jobservice:v1.10.0", network_mode: host}
  exporter: {image: "goharbor/harbor-exporter:v1.10.0", ports: ["9090:9090"]}
  clair: {image: "goharbor/clair-photon:v1.10.0"}
  proxy: {image: "goharbor/nginx-photon:v1.10.0", ports: ["80:8080"]}
"""

_DEMO_CORE_ENV_WEAK = """CONFIG_PATH=/etc/core/app.conf
CORE_SECRET=secret
JOBSERVICE_SECRET=short123
CSRF_KEY=changeme
POSTGRESQL_PASSWORD=root123
LOG_LEVEL=debug
_REDIS_URL_CORE=redis://redis.example.net:6379?idle_timeout_seconds=30
"""

_DEMO_TRIVY_ENV_WEAK = """SCANNER_TRIVY_IGNORE_UNFIXED=true
SCANNER_TRIVY_SKIP_UPDATE=true
SCANNER_TRIVY_INSECURE=true
"""

_DEMO_REGISTRY_WEAK = """version: 0.1
log: {level: debug}
storage:
  s3: {accesskey: AKIADEMO0000, secretkey: S3cr3tAccessKeyDemo0000111122223333, skipverify: true}
http:
  addr: :5000
  debug: {addr: "0.0.0.0:5001"}
auth:
  token: {issuer: harbor-token-issuer, realm: "http://192.168.10.20/service/token"}
proxy: {remoteurl: "http://mirror.example.org"}
"""

_DEMO_JOBSERVICE_WEAK = """protocol: "http"
port: 8080
worker_pool: {workers: 500, backend: redis}
loggers:
  - name: "STD_OUTPUT"
    level: "DEBUG"
"""

_DEMO_REGISTRYCTL_WEAK = """protocol: "http"
port: 8080
log_level: debug
"""

_DEMO_NGINX_WEAK = """worker_processes auto;
events { worker_connections 1024; }
http {
  server_tokens on;
  server {
    listen 8443 ssl;
    ssl_certificate /etc/cert/server.crt;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers 'RC4-SHA:DES-CBC3-SHA:ECDHE-RSA-AES128-GCM-SHA256';
    location / { proxy_pass https://portal:8443/; }
  }
  server { listen 8080; location / { proxy_pass http://core/; } }
}
"""

_DEMO_PROJECTS = """[
  {"project_id": 1, "name": "library", "registry_id": null,
   "metadata": {"public": "true", "auto_scan": "false", "prevent_vul": "false"},
   "members": [{"entity_name": "everyone", "entity_type": "g", "role_id": 1}]},
  {"project_id": 2, "name": "dockerhub-cache", "registry_id": 7,
   "metadata": {"public": "true", "auto_scan": "true", "prevent_vul": "true", "enable_content_trust_cosign": "true"}},
  {"project_id": 3, "name": "internal", "metadata": {"public": "false"}}
]
"""

_DEMO_ROBOTS = """[
  {"id": 1, "name": "robot$ci-everything", "level": "system", "duration": -1, "expires_at": -1,
   "secret": "robotSecretDemoXyZ0123456789abc",
   "permissions": [{"kind": "project", "namespace": "*",
                    "access": [{"resource": "*", "action": "*"}]}]},
  {"id": 2, "name": "robot$pusher", "level": "system", "duration": 30, "expires_at": 1700000000, "disable": false,
   "permissions": [{"kind": "project", "namespace": "*",
                    "access": [{"resource": "repository", "action": "push"},
                               {"resource": "repository", "action": "pull"}]}]}
]
"""

_DEMO_REGISTRIES = """[
  {"id": 7, "name": "hub-mirror", "type": "docker-hub", "url": "http://mirror.untrusted-cdn.example", "insecure": true,
   "credential": {"type": "basic", "access_key": "user", "access_secret": "replAccessSecretDemo-7777"}}
]
"""

_DEMO_CONFIGS = """{
  "auth_mode": {"value": "oidc_auth", "editable": false},
  "oidc_endpoint": {"value": "https://idp.example.net/realms/harbor", "editable": true},
  "oidc_verify_cert": {"value": false, "editable": true},
  "uaa_verify_cert": {"value": false, "editable": true},
  "self_registration": {"value": true, "editable": true},
  "robot_token_duration": {"value": 3650, "editable": true}
}
"""

_DEMO_EXPECT: List[str] = """
OHX-001 OHX-004 OHX-005 OHX-006 OHX-008 OHX-009 OHX-010 OHX-011 OHX-020 OHX-021 OHX-025 OHX-028
OHX-041 OHX-042 OHX-043 OHX-044 OHX-045 OHX-046 OHX-047 OHX-048 OHX-049 OHX-050 OHX-051
OHX-060 OHX-061 OHX-063 OHX-064 OHX-065 OHX-066 OHX-067 OHX-070 OHX-080 OHX-081 OHX-082
OHX-084 OHX-090 OHX-091 OHX-092 OHX-093 OHX-094 OHX-095 OHX-100 OHX-101 OHX-102 OHX-103 OHX-104
OHX-105 OHX-110 OHX-111 OHX-112 OHX-113 OHX-114 OHX-115 OHX-116 OHX-120 OHX-121 OHX-122
OHX-124 OHX-125 OHX-126 OHX-130 OHX-131 OHX-133 OHX-134 OHX-140 OHX-141
OHX-142 OHX-143 OHX-144 OHX-145 OHX-146 OHX-148 OHX-160 OHX-161 OHX-162 OHX-195
""".split()

_DEMO_EXPECT_PASS: List[str] = ["OHX-180", "OHX-181", "OHX-182", "OHX-183"]

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build(tmp: Path) -> Dict[str, Path]:
    w, h = tmp / "weak", tmp / "hard"
    sub = lambda s, base: s.replace("@D@", str(base))  # noqa: E731
    # ── weak installation
    _demo_write(w / "harbor.yml", sub(_DEMO_HARBOR_WEAK, w), 0o644)
    _demo_write(w / "docker-compose.yml", _DEMO_COMPOSE_WEAK, 0o644)
    cc = w / "common" / "config"
    for rel, text, mode in (("core/env", _DEMO_CORE_ENV_WEAK, 0o644), ("trivy-adapter/env", _DEMO_TRIVY_ENV_WEAK, 0o640),
                            ("registry/config.yml", _DEMO_REGISTRY_WEAK, 0o644),
                            ("jobservice/config.yml", _DEMO_JOBSERVICE_WEAK, 0o644),
                            ("registryctl/config.yml", _DEMO_REGISTRYCTL_WEAK, 0o644),
                            ("nginx/nginx.conf", _DEMO_NGINX_WEAK, 0o644)):
        _demo_write(cc / rel, text, mode)
    for name, text in (("projects", _DEMO_PROJECTS), ("robots", _DEMO_ROBOTS), ("registries", _DEMO_REGISTRIES),
                       ("configurations", _DEMO_CONFIGS)):
        _demo_write(w / "exports" / (name + ".json"), text, 0o644)
    dd = w / "data"
    _demo_write(dd / "secret" / "keys" / "secretkey", "tooShortKey\n", 0o644)
    _demo_write(dd / "secret" / "core" / "private_key.pem", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o666)
    (dd / "database").mkdir(parents=True, exist_ok=True)
    (dd / "registry").mkdir(parents=True, exist_ok=True)
    for sub_dir, mode in (("secret/core", 0o755), ("secret/keys", 0o755), ("secret", 0o755), ("database", 0o755),
                          ("registry", 0o777), ("", 0o777)):
        os.chmod(dd / sub_dir if sub_dir else dd, mode)
    # ── hardened installation
    _demo_write(h / "tls" / "harbor.example.com.crt", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(h / "tls" / "harbor.example.com.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    (h / "internal_tls").mkdir(parents=True, exist_ok=True)
    hy = HARDENED_TEMPLATES["harbor"][1].replace("/etc/harbor/tls", str(h / "tls")) \
        .replace("/etc/harbor/internal_tls", str(h / "internal_tls")).replace("/data\n", str(h / "data") + "\n") \
        .replace("<generate: openssl rand -base64 24>", "Zr8#qLw2!vTn6pXe9sKd") \
        .replace("<generate: openssl rand -base64 32>", "${HARBOR_DB_PASSWORD}")
    _demo_write(h / "harbor.yml", hy, 0o600)
    _demo_write(h / "docker-compose.yml", HARDENED_TEMPLATES["compose"][1], 0o644)
    _demo_write(h / "common" / "config" / "nginx" / "nginx.conf", HARDENED_TEMPLATES["nginx"][1], 0o644)
    hd = h / "data"
    _demo_write(hd / "secret" / "keys" / "secretkey", "0123456789abcdef", 0o600)
    _demo_write(hd / "secret" / "core" / "private_key.pem", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    for sdir in (hd / "secret" / "keys", hd / "secret" / "core", hd / "secret"):
        os.chmod(sdir, 0o700)
    (hd / "database").mkdir(parents=True, exist_ok=True)
    os.chmod(hd / "database", 0o700)
    os.chmod(hd, 0o755)
    return {"weak": w, "hard": h}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oharborx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ctx = Ctx(None)
        res_w = audit_targets([build_target(built["weak"], ctx)], ctx)
        res_h = audit_targets([build_target(built["hard"], ctx)], ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        section("weak Harbor installation")
        got = {f["rule"] for r in res_w["reports"] for f in r["findings"]}
        for rid in _DEMO_EXPECT:
            why = RULES[rid]["title"]
            if rid in got:
                ok(rid + "  detected — " + why)
            else:
                err(rid + "  MISSED   — " + why)
                missed.append(rid)
        g = res_w["reports"][0]["score"]["grade"]
        if g != "F":
            err("weak installation graded " + g + " (expected F)")
            missed.append("grade-weak")
        else:
            ok("weak installation graded F")
        section("hardened installation")
        r = res_h["reports"][0]
        bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
        for f in bad:
            err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
        if bad:
            missed.append("hardened-fp")
        else:
            ok("hardened installation: no medium/high/critical findings (grade " + r["score"]["grade"] + ")")
        hgot = {f["rule"] for f in r["findings"]}
        for rid in _DEMO_EXPECT_PASS:
            if rid in hgot:
                ok(rid + "  recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  not recognised — " + RULES[rid]["title"])
                missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — " + str(len(_DEMO_EXPECT)) + " expected detections present, hardened set clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
