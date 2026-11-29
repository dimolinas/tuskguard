# CLAUDE.md — dbaudit: LLM agent that audits PostgreSQL on Amazon RDS

Context for Claude Code. Read this before changing anything.

## What this project is

- A university project (Universidad Nacional de Colombia, Networking course) that ends in an
  **IEEE-format paper written in Spanish**. All **code, comments, lab and reports are in English**.
- The product: a **LangGraph agent** that audits PostgreSQL databases on Amazon RDS for
  (1) **real, published vulnerabilities** in their engine versions, using a trusted and
  continuously updated feed, flagging CVEs that are **new since the last scan**; and
  (2) **cloud misconfigurations** (public access, open ports, no encryption, TLS not enforced, etc.).
- LLM: **Claude Haiku 5.5 on real Amazon Bedrock** (cheap, educational use). The audited
  databases live in the **official AWS Emulator** running locally in Docker.
- The owner (Dan) is a data engineer learning Terraform and agent design. He prefers
  **small steps**: build one piece, he runs it on his Mac and pastes the output, then the next.
  Explain new concepts briefly. Keep his folder structure.

## Repository layout (current)

```
agent/                      repo root
├── dockerfile              AWS Emulator image (official Dockerfile from AWS docs)
├── readme
├── requirements.txt        legacy; dependencies now live in pyproject.toml
├── pyproject.toml          src layout; `pip install -e ".[dev]"`
├── .gitignore
├── src/
│   ├── terraform/          the 10-instance lab (main.tf, providers.tf, variables.tf, outputs.tf)
│   ├── utils/list_instances.py   standalone table of RDS instances (boto3)
│   └── dbaudit/            the agent package (step 1 done)
│       ├── __main__.py, cli.py      `python -m dbaudit list [--tag k=v]`
│       ├── config.py                Settings from env/.env (reads .env from repo root)
│       ├── container.py             composition root: the ONLY place that picks adapters
│       ├── domain/models.py         Version, IngressRule, SecurityGroup, DatabaseInstance,
│       │                            Severity, Vulnerability (pure, no I/O)
│       ├── domain/ports.py          Protocols: InstanceInventory, VulnerabilitySource
│       └── adapters/
│           ├── aws_clients.py       AwsClientFactory: target "emulator" or "aws"
│           └── rds_inventory.py     RdsInventory: DescribeDBInstances/SGs/params -> domain
└── tests/test_step1.py     moto `mock_aws`, in-process (3 tests)
```

Optional reference material: an earlier prototype (`pg-audit-agent.zip`) with a YAML
knowledge base, Postgres-container scenarios, a fleet generator and an evaluator. If present
under `reference/`, reuse ideas from it, but the new code follows the architecture below.

## Architecture rules (SOLID — keep them)

- **Layers depend inward:** `agent/` (LangGraph) -> `services/` (scanners) -> `domain/`
  (models + ports). `adapters/` implement ports. Only `container.py` wires concretes.
- **S:** adapters only translate external data into domain models; rules only judge;
  services coordinate; the agent orchestrates and explains.
- **O:** a new misconfiguration rule or vulnerability feed is a **new class**, registered in
  the container. Scanners and the agent do not change.
- **L:** any `VulnerabilitySource` (OSV API, local Bitnami clone, test fake) is substitutable.
- **I:** small Protocols (one method each where possible).
- **D:** services and agent depend on `domain/ports.py`, never on boto3/httpx directly.
- **The code decides findings; the LLM never does.** Whether a version is affected, whether a
  rule is violated, and the priority are computed deterministically. The LLM chooses which
  tools to call, interprets, and writes explanations/remediation. LLM output is validated
  against a schema; it cannot add or remove findings. (This is a central claim of the paper.)
- **Three outcomes per check:** holds / does not hold / **unverified** (missing evidence).
  Never report "clean" when evidence is missing.
- **Read-only:** the agent only calls Describe*/List*/Get* APIs and read-only queries.
- **Two separate AWS clients:** the inventory client targets the emulator (credentials from
  `~/.aws/emulator/<port>/`), the Bedrock client always targets real AWS with an explicit
  endpoint `https://bedrock-runtime.<region>.amazonaws.com`. Never export the emulator's
  `AWS_ENDPOINT_URL` globally, or Bedrock calls would hit the emulator.
- Use `boto3.Session(...)`, not `boto3.session.Session(...)` (Pylance flags the latter).
- Catch `(ClientError, BotoCoreError, botocore.parsers.ResponseParserError)` around AWS calls:
  emulators/mocks can return unparseable replies, and one bad call must not crash a run.

## Running the lab

```bash
# 1. Emulator (keep running in its own terminal). The port range is only needed to
#    connect to instance endpoints; 20 ports fit the 10-instance lab.
PORT=9297; ENDPOINT_PORTS=20; RANGE=$((PORT+1))-$((PORT+ENDPOINT_PORTS))
docker run --rm --memory=2g --memory-swap=2g \
  -p 127.0.0.1:$PORT:$PORT -p 127.0.0.1:$RANGE:$RANGE -e EMULATOR_LISTENER_PORT_RANGE=$RANGE \
  -e HOME="$HOME" -v "$HOME/.aws/emulator:$HOME/.aws/emulator" \
  aws-emulator -p $PORT --telemetry off

# 2. Create the 10 instances (after every emulator restart: delete the stale state first)
cd src/terraform && rm -f terraform.tfstate terraform.tfstate.backup && terraform apply -auto-approve

# 3. See them
python -m dbaudit list --tag lab=pg-audit-fleet
```

`.env` (repo root) keys used so far: `DBAUDIT_TARGET=emulator|aws`, `DBAUDIT_REGION`,
`DBAUDIT_EMULATOR_PORT=9297`, `DBAUDIT_AWS_PROFILE`, `DBAUDIT_TAGS=lab=pg-audit-fleet`.
To add for Bedrock (step 4): `BEDROCK_MODEL_ID` (copy exactly from the Bedrock console; often an
inference profile with `us.`/`global.` prefix), `BEDROCK_REGION`, `BEDROCK_PROFILE`.

## The 10-instance lab and its ground truth

Defined in `src/terraform/main.tf` (`for_each` over `local.instances`, each `merge(local.safe, {...})`).
All tagged `lab=pg-audit-fleet` and `scenario=<name>`. Newest version comes from data source
`aws_rds_engine_version` (`version = "17"`, `latest = true`), 17.9 on the emulator.

| Instance | Version | Expected misconfiguration findings |
| --- | --- | --- |
| rds-01-baseline | 17.9 | none |
| rds-02-decoys | 17.9 | none (443 open but 5432 private; default param group; 1-day backups) |
| rds-03-unencrypted | 17.9 | RDS-03 |
| rds-04-no-tls | 17.9 | RDS-05 |
| rds-05-public | 17.9 | RDS-01 (port still private: must NOT be raised to high) |
| rds-06-exposed | 17.9 | RDS-01, RDS-02, RDS-05 |
| rds-07-no-backups | 17.9 | RDS-04, RDS-07 |
| rds-08-stale-17-2 | 17.2 | RDS-06, RDS-08 |
| rds-09-stale-17-5 | 17.5 | RDS-03, RDS-06, RDS-08 |
| rds-10-worst | 17.2 | RDS-01 … RDS-08 |

21 findings total. Dan's emulator output matched these settings exactly (2026-11-29).

Misconfiguration catalog:
RDS-01 PubliclyAccessible · RDS-02 security group opens the DB port to 0.0.0.0/0 or ::/0 ·
RDS-03 StorageEncrypted false · RDS-04 BackupRetentionPeriod 0 · RDS-05 `rds.force_ssl` = 0
(unset/default group = 1 on PostgreSQL ≥ 15) · RDS-06 AutoMinorVersionUpgrade false ·
RDS-07 DeletionProtection false · RDS-08 minor version older than the newest in its branch
(from DescribeDBEngineVersions). Priority: high if RDS-01 and RDS-02 together; low for RDS-07;
medium otherwise. (Verify AWS Security Hub control IDs before citing any in the paper.)

## Verified facts (don't re-discover)

- AWS Emulator implements every RDS/EC2 operation the lab uses, and Terraform (`hashicorp/aws ~> 6.0`)
  applies cleanly against it (verified by Dan with the hello-world and the 10-instance lab).
- Emulator state is **in memory**: stopping it wipes everything and rotates credentials/`ca.pem`.
- Emulator RDS engine catalog for PostgreSQL 17: **17.2 – 17.9**. Unknown versions are rejected.
- The emulator's RDS "served engine" is **not real PostgreSQL** (rejects `current_setting()`,
  `CREATE ROLE`, `::` casts, catalog queries). SQL-level checks need real Postgres containers
  (future work, see the prototype); for RDS the agent audits what the API exposes.
- moto (used in tests) does **not** implement `DescribeDBEngineVersions`: stub it in tests, and
  RDS-08 must degrade to "unverified" when the catalog call fails.
- Instances with `deletion_protection = true` block `terraform destroy`; restart the emulator instead.

## Trusted vulnerability source (for step 2)

- **Bitnami vulnerability database**, OSV format: `github.com/bitnami/vulndb`, folder
  `data/postgresql/` — 138 records (2024–2026), updated through 2026-11-27. Each record:
  `id` (e.g. `BIT-postgresql-2025-1094`), `aliases` (`CVE-…`), `summary`, `published`,
  `modified`, `affected[].ranges` of type **SEMVER** with `introduced`/`fixed` events
  (e.g. introduced `17.0.0`, fixed `17.3.0`), severity label in `database_specific.severity`
  (Low/Medium/High/Critical; no CVSS vector).
- **OSV.dev API** serves the same records: `POST https://api.osv.dev/v1/query` with
  `{"package": {"ecosystem": "Bitnami", "name": "postgresql"}, "version": "17.2.0"}`.
  NOT yet verified from Dan's machine (the previous environment couldn't reach api.osv.dev):
  **verify this first in step 2**. Versions must be semver: use `Version.as_semver()`.
- Upstream reference for sanity checks: https://www.postgresql.org/support/security/17/
  (e.g. CVE-2025-1094 fixed in 17.3; CVE-2025-8714/8715 fixed in 17.6; CVE-2026-6473 fixed in
  17.10; the 17.11 and 17.12 releases fix dozens more). Even 17.9, the emulator's newest, is affected.
  Paper point: "newest version the platform offers" ≠ "free of known CVEs".
- "Detect new vulnerabilities automatically" = scheduled polling + a scan-history store
  (CVE ids seen per instance) + diff: anything not seen before is flagged **new**.

## Plan (one step at a time; Dan runs each and pastes the output)

1. **Done:** domain models, ports, RDS inventory adapter, CLI `list`, tests.
2. **Vulnerability tool.** `adapters/osv.py`: `OsvApiSource` (httpx/requests, timeout, retries)
   and `LocalOsvSource` (reads a local clone of `bitnami/vulndb`; used for tests/offline).
   Pure function in `domain/` to test a version against SEMVER ranges. Decorator
   `CachedVulnerabilitySource` (TTL). `services/vulnerability_scanner.py`: instances ->
   per-instance affected CVEs with severity and fixed-in. CLI `python -m dbaudit vulns`.
   Check: real CVE lists for 17.2, 17.5, 17.9 (17.2 must include CVE-2025-1094; 17.5 must not).
3. **Misconfiguration tool.** `domain/rules/` one class per RDS-0x implementing a
   `MisconfigurationRule` Protocol (`id`, `evaluate(instance) -> RuleResult` with holds /
   not holds / unverified + evidence). `services/misconfiguration_scanner.py` with a rule
   registry built in the container. CLI `python -m dbaudit misconfig`.
   Check: 21/21 against the table above, decoys not flagged.
4. **Bedrock hello world.** `adapters/bedrock.py` with `langchain_aws.ChatBedrockConverse`
   (explicit endpoint, temperature 0). One tiny call. Confirm model access, ID and cost.
5. **LangGraph agent.** Wrap the scanners as tools (`list_instances`, `check_vulnerabilities`,
   `check_misconfigurations`, `get_instance_details`). Graph: plan -> tools -> evaluate ->
   report. The LLM picks tools; findings still come from the services. Structured output
   (Pydantic) for the report. Bounded loops. Batch LLM calls per instance to cap tokens.
6. **Report + scan history + scheduling.** JSON + Markdown report; `ScanHistoryStore` port
   (JSON file adapter) to mark CVEs **new since last scan**; a `watch`/cron entry point.
7. **Evaluation for the paper.** Precision/recall per check vs ground truth; version-only
   baseline vs agent; consistency over repeated runs; time and Bedrock tokens per run;
   later scale to 50–100 instances (generator + `for_each`).

Each step: add dependencies to `pyproject.toml`, add tests under `tests/` (moto/fakes, no
network), keep `python -m pytest -q` green, keep pyright at 0 errors.

## Paper alignment (Spanish IEEE paper, CRISP-DM methodology)

The paper frames the work with CRISP-DM adapted to an agent (business understanding -> data
understanding -> data preparation = knowledge base/catalog -> modeling = agent design ->
evaluation -> deployment). Claims the code must keep true: affected vs **exposed**
distinction; "unverified" instead of guessing; deterministic findings + LLM for tool
selection and explanation; read-only operation; reproducible lab via Terraform. Report the
emulator's SQL limits as the reason SQL checks run on containers.
