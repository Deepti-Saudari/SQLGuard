# SQLGuard Product Roadmap & Commercial Assessment

## 1. Product Positioning

**Category:** Semantic SQL Firewall & AI Query Governance Layer  
**Positioning:** SQLGuard sits between Text-to-SQL AI agents / BI assistants and enterprise databases. Traditional SQL proxies check syntax and RBAC; SQLGuard checks **semantic intent alignment, structural risk, and execution safety** at low cost via local ML + selective LLM routing.

## 2. Target Customer Segments

1. **Enterprises deploying internal "Chat with your Data" / Text-to-SQL copilots** (Finance, Healthcare, Operations, BI teams).
2. **AI Analytics & SaaS Vendors** embedding natural-language querying for end customers (need tenant isolation + policy guardrails).
3. **Data Platform / Governance Teams** wanting visibility into AI-generated SQL latency, failures, and sensitive column exposure.

## 3. Competitive Landscape & Differentiation

| Category | Examples | Gap SQLGuard Addresses |
| --- | --- | --- |
| Warehouse RBAC & Proxies | Snowflake RBAC, PostgreSQL RLS, Cyral, StrongDM | Enforce *who* can query *what*, not *whether* an LLM-written query answers the user's question accurately. |
| BI Semantic Layers | dbt MetricFlow, Cube, Looker LookML | Constrain metrics inside BI tools, but do not inspect ad-hoc Text-to-SQL outputs from arbitrary agents. |
| Plain LLM Self-Evaluation | Prompting GPT-4/Claude on every SQL query | Expensive, slow, and prone to false confidence; on a 161-query synthetic benchmark, calibrated ML routed `11.8%` (original labels) / `1.9%–5.0%` (corrected labels) in `[0.30, 0.70]`, though without rule flags non-rule routing rises to `45%–49%` and real-world routing rates remain unmeasured. |

## 4. Packaging & Pricing Model Options (Proposed)

- **Open-Source Core (`sqlguard-ai` on PyPI, MIT):** Python SDK, AST security guard, SQLite/PostgreSQL adapters, heuristic + baseline model, agent wrappers.
- **Team / Self-Hosted Pro (Per-workspace or Seat + Volume Tier):** Warehouse connectors (Snowflake/BigQuery/Databricks/Redshift), SAML/SCIM, Governance UI, custom calibrated models.
- **Enterprise Private Cloud / VPC License:** Multi-workspace RBAC, SIEM audit streaming, dedicated semantic-layer (`dbt`) integration, SLA & compliance documentation.

## 5. Adoption Barriers & Evidence Needed for Enterprise Deals

- **Technical Barriers:** Multi-replica governance DB (currently single-node SQLite default for governance store), live driver testing on Snowflake/BigQuery/Databricks, Spider/BIRD-scale trained weights, `dbt`/catalog metadata ingestion.
- **Commercial Evidence Needed:** Zero fabricated claims — before enterprise pricing, SQLGuard needs 3–5 design partners running shadow-mode validation on real warehouse logs to measure **caught silent errors per 1,000 queries** and **LLM cost saved**.

## 6. Engineering Roadmap

- **Next (v0.3):** Migrate `GovernanceStore` backend to support PostgreSQL cleanly alongside SQLite; add Redis-backed distributed rate limiting; train and publish Spider + BIRD benchmark artifacts.
- **Later (v0.4+):** `dbt` manifest / LookML semantic context loader; automated live warehouse integration CI; Slack/Teams approval workflow for flagged queries; OpenTelemetry tracing export.
