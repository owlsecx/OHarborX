from __future__ import annotations

import re
from typing import Set, Tuple

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

_DEFAULT_ADMIN_PW: Set[str] = {"harbor12345"}
_DEFAULT_DB_PW: Set[str] = {"root123"}
_PLACEHOLDER_PW: Set[str] = {"", "changeme", "change_me", "change-me", "admin", "password", "passw0rd",
                             "harbor", "secret", "xxxxxx", "123456", "12345678", "<password>", "todo",
                             "your_password", "yourpassword", "p@ssw0rd"}
_KNOWN_CSRF_KEYS: Set[str] = {"", "changeme", "secret", "csrf_key", "harbor"}

HARBOR_KEYS: Set[str] = set("""
hostname http https internal_tls external_url harbor_admin_password database data_volume storage_service
trivy jobservice notification chart log _version external_database external_redis uaa proxy metric
upload_purging cache clair notary chartmuseum registry core portal redis cluster
auth_mode self_registration project_creation_restriction oidc ldap uaa_settings password_policy
token_expiration robot_token_duration audit_log_forward_endpoint
""".split())

_SEC_KEYS: Set[str] = {"internal_tls", "external_url", "harbor_admin_password", "https", "trivy",
                       "self_registration", "project_creation_restriction", "auth_mode", "external_redis",
                       "external_database", "notification", "metric", "upload_purging"}

_INTERNAL_SERVICES: Set[str] = set("""postgresql harbor-db redis registry registryctl core harbor-core jobservice
harbor-jobservice trivy-adapter portal harbor-portal exporter harbor-exporter chartmuseum notary-server notary-signer
clair harbor-log log""".split())

_DANGEROUS_CAPS: Set[str] = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH",
                             "SYS_RAWIO", "SYS_BOOT", "BPF", "PERFMON", "SYS_TIME", "MAC_ADMIN"}

_WELL_KNOWN_UPSTREAMS: Tuple[str, ...] = (
    "registry-1.docker.io", "docker.io", "index.docker.io", "hub.docker.com", "ghcr.io", "quay.io",
    "gcr.io", "registry.k8s.io", "k8s.gcr.io", "mcr.microsoft.com", "public.ecr.aws", "nvcr.io",
    "registry.gitlab.com", "docker.elastic.co", "pkg.dev", "amazonaws.com", "azurecr.io",
    "registry.redhat.io", "registry.access.redhat.com", "cgr.dev",
)

_BROAD_GROUPS: Set[str] = {"all", "everyone", "users", "staff", "domain users", "authenticated", "employees",
                           "all-users", "allusers", "developers", "dev", "*"}

_WEAK_CIPHER_RE = re.compile(r"(NULL|EXPORT|RC4|(?<![A-Z])DES|3DES|MD5|aNULL|eNULL|ADH|AECDH|IDEA|SEED|PSK)",
                             re.I)
_LEGACY_PROTO_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?:\.0)?|TLSv1\.1)(?![.\d])")

_SECRET_ENV_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|_KEY$|TOKEN|CREDENTIAL)", re.I)
