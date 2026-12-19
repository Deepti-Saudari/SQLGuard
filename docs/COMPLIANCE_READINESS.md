# Compliance Readiness Matrix

> **Notice:** SQLGuard is **not** SOC 2 certified, ISO 27001 certified, or independently penetration-tested. This matrix tracks implemented technical controls versus remaining organizational/audit work.

| Framework / Domain | Control Requirement | Implemented Technical Control | Remaining Requirement for Audit |
| --- | --- | --- | --- |
| **SOC 2 CC6 (Logical Access)** | Authenticated, least-privilege access | OIDC login gate, SAML 2.0 assertion parser, SCIM 2.0 provisioning, RBAC (`admin`, `analyst`, `auditor`, `viewer`), hashed workspace API keys, per-user PostgreSQL URLs | Live IdP/SAML XML signature verification (`xmlsec`), periodic access reviews, MFA enforced at IdP |
| **SOC 2 CC6.6 / CC6.7 (Boundary & Data Protection)** | Prevent unauthorized data modification & exposure | Recursive AST DML/DDL/function blocker, read-only DB transactions, statement timeouts, no result rows sent to LLMs, `allow_external_llm` policy flag, log secret redaction | Managed TLS termination, KMS/Secrets Manager rotation, third-party penetration test |
| **SOC 2 CC7 (Monitoring & Audit)** | Durable activity logging & incident visibility | `sqlguard_audit.events` `INSERT`-only schema, workspace `audit_events` + CSV export, JSON logs with correlation IDs, `/metrics` & `/ready` | Centralized SIEM ingestion (Datadog/Splunk), alerting runbooks, uptime SLAs |
| **ISO 27001 A.8 / A.12** | Asset/configuration & vulnerability management | Pinned dependency manifests, CI `pip check` + automated security test suite (`test_security.py`) | SBOM generation, container image scanning (Trivy/Snyk), formal change-management approvals |
| **GDPR / Data Minimization** | Minimize PII egress & enforce retention | SHA-256 SQL hashing in audit records, zero result-row LLM egress, `apply_retention()` purge API/UI | Formal DPA with LLM subprocessors, automated scheduled retention cron, DSAR workflow |
