# OHarborX — Harbor Container Registry Server Configuration Auditor
# Audits Harbor registry server configuration off disk (read-only): stdlib
# YAML-lite / env / nginx.conf / JSON parsers build a document model from
# harbor.yml, common/config, docker-compose and JSON exports, then check admin
# and DB secrets, TLS and internal TLS, auth (DB / LDAP / OIDC / UAA), Trivy
# policy, robot accounts, projects, proxy-cache upstreams and /data/secret file
# permissions. Findings map to CWE / MITRE ATT&CK with a score, an A–F grade,
# hardened templates and TXT / MD / JSON / CSV / SARIF export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
