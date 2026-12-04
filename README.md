<h1 align="center">TuskGuard</h1>

<p align="center">
  An LLM agent that audits PostgreSQL on Amazon RDS — locally, offline, with findings decided by code.<br>
  <sub>Python 3.12 · LangGraph · Ollama · Terraform · AWS Emulator · package and CLI: <code>dbaudit</code></sub>
</p>

---

## How it works

```mermaid
flowchart LR
  E[(AWS Emulator<br/>RDS · VPC · ACLs)] --> S[Scanners<br/>CVEs · RDS-01…09 · network path]
  F[(OSV.dev / vulndb)] --> S
  S --> R[Findings<br/>decided by code]
  L{{Local LLM<br/>gpt-oss · qwen3}} -. chooses tools · explains .-> R
  R --> O[Report<br/>JSON · Markdown]
```

The LLM picks which checks to run and writes the explanations. It never adds, drops or changes a
finding: every answer is validated against the scanners' results, and the scans it skips run anyway.
Asked to judge the same facts on its own, a local model reached F1 0.64–0.76, against 0.92 for the
rules ([Results](#results)).

## Architecture

```mermaid
flowchart TB
  subgraph clients["Clients"]
    direction LR
    cli["CLI · dbaudit"]
    nb["Notebooks"]
    ev["Evaluation runner"]
  end

  root["container.py · composition root<br/>the only place that picks concrete adapters"]

  subgraph agent["agent/ · LangGraph"]
    flow["inventory → plan ⇄ tools → ensure_coverage<br/>→ prioritize → explain ⇄ validate → report"]
  end

  subgraph services["services/"]
    direction LR
    vs["VulnerabilityScanner"]
    ms["MisconfigurationScanner"]
  end

  subgraph domain["domain/ · pure, no I/O"]
    direction LR
    core["models · rules RDS-01…10<br/>network · matching · findings · history"]
    ports["ports · Protocols"]
  end

  subgraph adapters["adapters/"]
    direction LR
    rds["RDS inventory<br/>engine catalog"]
    osv["OSV API · vulndb<br/>TTL cache"]
    llm["ChatOllama<br/>LlmGuard"]
    hist["JSON scan history"]
  end

  subgraph outside["Outside the package"]
    direction LR
    emu[("AWS Emulator<br/>Docker · Terraform")]
    feed[("OSV.dev · vulndb")]
    oll[("Ollama<br/>gpt-oss · qwen3")]
    fs[("reports/")]
  end

  clients --> root --> agent --> services --> domain
  adapters -. implement .-> ports
  rds --> emu
  osv --> feed
  llm --> oll
  hist --> fs
```

Dependencies point inward: the domain knows no AWS, HTTP or LLM library, and `container.py` wires
the adapters in. Swapping the emulator for real AWS, or one model for another, is a setting.

## Agent graph

```mermaid
flowchart TD
  start([start]) --> inventory
  inventory["inventory<br/><sub>instances in scope</sub>"] --> plan
  plan["plan<br/><sub>LLM chooses tool calls</sub>"] -- "tool calls, steps left" --> tools
  tools["tools<br/><sub>runs the scanners</sub>"] --> plan
  plan -- "done, or step limit" --> ensure_coverage
  ensure_coverage["ensure_coverage<br/><sub>runs what the LLM skipped</sub>"] --> prioritize
  prioritize["prioritize<br/><sub>high · medium · low</sub>"] --> explain
  explain["explain<br/><sub>LLM writes JSON per instance</sub>"] --> validate
  validate["validate<br/><sub>same ids and priority?</sub>"] -- "rejected, one retry" --> explain
  validate -- "valid, or retried" --> report
  report["report<br/><sub>templates where the LLM failed</sub>"] --> finish([end])

  classDef llm fill:#ede7f6,stroke:#7e57c2,color:#311b92
  classDef code fill:#e8f5e9,stroke:#43a047,color:#1b5e20
  class plan,explain llm
  class inventory,tools,ensure_coverage,prioritize,validate,report code
```

Purple nodes call the LLM; green nodes are code and decide every finding. The plan loop is
bounded (2 × instances + 4 steps), and if the model is refused or down the run still completes
with template text.

## Results

Measured on an Apple M4 Pro with 24 GB. Method and every table: [`paper/paper_v2.pdf`](paper/paper_v2.pdf)
(Spanish, IEEE format); [`paper/paper.pdf`](paper/paper.pdf) is the first version, without D6.

- **The RDS rules are exact.** Over 72 instances (the lab, a generated fleet of 40, the injection pairs and
  D5's hard cases) and 10 rules there were no false positives or false negatives, and the CVEs match all 436
  version–CVE pairs in PostgreSQL's official tables. On D5, simpler checks miss open ports (recall
  0.50–0.80) or flag unreachable instances (precision 0.20–0.67); RDS-02 and RDS-10 score 1.00 on both.
- **The LLM is not a reliable planner.** gpt-oss:20b and qwen3:8b left scans unrequested in 13 of 30 runs;
  `ensure_coverage` ran them, so the findings were right in all 30. The choice of model is about speed,
  memory and wording: gpt-oss is the default (57–58 tokens/s, 12.8 GB), qwen3 without thinking the
  low-memory option (43–46 tokens/s, 7.0 GB), and thinking made qwen3 3–3.5× slower without better coverage.
- **The LLM is a worse detector.** On D6 the model alone judges the same facts as the rules:

| Detector | Precision | Recall | F1 | False clean¹ | Same verdict² | s / server |
|---|---:|---:|---:|---:|---:|---:|
| Rules (code) | 0.95 | 0.90 | 0.92 | 0.00 | 1.00 | < 0.01 |
| gpt-oss:20b, reasoning low | 0.80 | 0.60 | 0.68 | 0.56 | 0.76 | 16 |
| gpt-oss:20b, reasoning medium³ | 0.87 | 0.68 | 0.76 | 0.60 | 0.87 | 41 |
| qwen3:8b, thinking off | 0.54 | 0.78 | 0.64 | 0.42 | 0.63 | 11 |
| qwen3:8b, thinking on | 0.62 | 0.65 | 0.64 | 0.32 | 0.59 | 61 |

<sub>Mean of seeds 1–5 at temperature 0.7 (³ seeds 1–3); the positive class is *present*. ¹ Share of the
decisions the facts could not settle (10 of 180) that the detector called clean; the rules answer
*unverified*. ² Share of decisions with the same verdict in seeds 1–3.</sub>

gpt-oss stays silent (it missed about 27 of the 68 present problems per run) and qwen3 raises false alarms
(4 in 10 absences); more reasoning helped gpt-oss, not qwen3. The rules err only where they cannot see,
`psql -W` inside `su -c` and function bodies, and [`tests/test_step9_internals.py`](tests/test_step9_internals.py)
pins exactly those errors. Hence the design: the LLM chooses and explains, the code decides.

## Quick start

> macOS on Apple silicon, 24 GB RAM · Docker Desktop · Terraform ≥ 1.6 · Python 3.12 · Ollama

**1 · Install**

```sh
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env_example .env
```

**2 · Start the emulator** <sub>(own terminal)</sub>

```sh
docker build -t aws-emulator . && mkdir -p ~/.aws/emulator
PORT=9297; RANGE=$((PORT+1))-$((PORT+20))
docker run --rm --memory=2g --memory-swap=2g \
  -p 127.0.0.1:$PORT:$PORT -p 127.0.0.1:$RANGE:$RANGE -e EMULATOR_LISTENER_PORT_RANGE=$RANGE \
  -e HOME="$HOME" -v "$HOME/.aws/emulator:$HOME/.aws/emulator" \
  aws-emulator -p $PORT --telemetry off
```

**3 · Create the lab**

```sh
cd src/terraform && terraform init && rm -f terraform.tfstate* && terraform apply -auto-approve && cd ../..
python -m dbaudit list --tag lab=pg-audit-fleet
```

**4 · Pull a model**

```sh
ollama pull gpt-oss:20b            # ~14 GB   ·   qwen3:8b ~5 GB for the comparison
python src/utils/ollama_smoke.py
```

**5 · Audit**

```sh
python -m dbaudit audit --markdown report.md
```

## Commands

| | |
|---|---|
| `dbaudit list` | Instances the inventory sees |
| `dbaudit vulns [--list]` | Published CVEs per instance |
| `dbaudit misconfig [--list]` | Rules RDS-01 … RDS-10 per instance (RDS-10: path from the internet) |
| `dbaudit scan` | Every scanner, no LLM |
| `dbaudit audit` | The agent on the local model |
| `dbaudit watch --once` | Flags CVEs new since the last scan |
| `dbaudit eval --dataset d1` | Evaluation runs |
| `dbaudit detect` | The model alone judging D6's facts (evaluation only) |
| `dbaudit bench` | Inference speed of a model on the agent's prompts |

Run them as `python -m dbaudit …`. Reports and the scan history go to `reports/`.

<details>
<summary><b>Scheduled scans</b></summary>

```
0 * * * * cd /path/to/agent && .venv/bin/python -m dbaudit watch --once --quiet
```

`--quiet` prints only when something is new or unverified, so cron mails only what matters.
</details>

<details>
<summary><b>Tests</b></summary>

```sh
python -m pytest -q      # 180 tests: no emulator, model, network or Docker
pyright
```
</details>

<details>
<summary><b>Notebooks</b></summary>

```sh
pip install -e ".[dev,notebook]"
python -m ipykernel install --user --name dbaudit --display-name "dbaudit (.venv)"
```

`01_llm_hello` model hello world · `02_agent_graph` the graph, offline by default · `03_evaluation` paper tables ·
`04_paper_figures` the paper's figures · `05_detector` the model alone as a detector (D6)

Pick the **dbaudit (.venv)** kernel and run from the top (*Restart & Run All*): the first cells
define the flags and imports the others use.
</details>

<details>
<summary><b>Evaluation</b></summary>

```sh
git clone --depth 1 --filter=blob:none --sparse https://github.com/bitnami/vulndb
git -C vulndb sparse-checkout set data/postgresql

python -m dbaudit eval --dataset d1 --fake --runs 1                                   # pipeline check
python -m dbaudit eval --dataset d1 --model gpt-oss:20b --runs 5 --temperature 0.7 [--no-coverage]
python -m dbaudit bench --model gpt-oss:20b --runs 5                                  # tokens/s, load time, memory
```

Repeat for `d3`, `d5` and `qwen3:8b`, then open `03_evaluation`. Datasets live in `eval/`
(`python src/utils/generate_datasets.py d1|d2|d3|d5`); results in `results/eval_runs.jsonl` and, for
`bench`, `results/inference.jsonl`.
D5 holds the hard cases (disguised exposure, the network path, old majors), each next to a decoy twin.
To audit it on the emulator: restart it, then
`terraform apply -var-file=../../eval/d5_hard/hard.tfvars.json` and add `--source emulator`.

D6 looks inside the engine: checks PG-01..PG-06 (Angelakos, ch. 8: `psql -W`, `listen_addresses`, `trust` in
`pg_hba.conf`, superuser-owned objects, `SECURITY DEFINER`, `search_path`) on 30 real PostgreSQL 17 servers, whose
answer is observed by attacking them. It asks the model alone to judge the same facts as the rules (evaluation only;
the agent does not run these checks yet):

```sh
python src/utils/build_d6.py              # rebuilds eval/d6_internals/cases.json: Docker, one server at a time, ~4 min
python -m dbaudit detect --fake --runs 1 --out results/detect_fake.jsonl   # pipeline check
python -m dbaudit detect --model gpt-oss:20b --runs 5 --temperature 0.7   # also --reasoning medium; qwen3:8b --reasoning false|low
```

Records go to `results/detect_runs.d6.jsonl`, which `05_detector` reads (`DBAUDIT_DETECT_RESULTS` for another file).
</details>

## Layout

```
src/dbaudit/   domain · adapters · services · agent · evaluation
src/terraform/ the 10-instance lab, D5's network (internet gateway, public and ACL-blocked subnets)
src/utils/     dataset builders (D1–D5; D6 on Docker), model smoke test, instance table
eval/          datasets D1–D6 (D5: hard cases; D6: real PostgreSQL servers)
notebooks/     experiments and figures
paper/         paper_v2 (with D6) and the first version: LaTeX, PDF and figures, in Spanish
results/       run records (gitignored)
tests/         pytest suite
```

## References

**Models**
- gpt-oss-20b — [model card (Hugging Face)](https://huggingface.co/openai/gpt-oss-20b) · [paper](https://arxiv.org/abs/2508.10925) · [announcement](https://openai.com/index/introducing-gpt-oss/) · [Ollama](https://ollama.com/library/gpt-oss)
- Qwen3-8B — [model card (Hugging Face)](https://huggingface.co/Qwen/Qwen3-8B) · [technical report](https://arxiv.org/abs/2505.09388) · [Ollama](https://ollama.com/library/qwen3)

**Agent and runtime**
- [LangGraph](https://docs.langchain.com/oss/python/langgraph/overview) · [ChatOllama (LangChain)](https://docs.langchain.com/oss/python/integrations/chat/ollama)
- [Ollama API](https://docs.ollama.com/api) · [Ollama structured outputs](https://ollama.com/blog/structured-outputs)

**Vulnerability data**
- [OSV.dev API](https://google.github.io/osv.dev/api/) · [OSV schema](https://ossf.github.io/osv-schema/) · [Bitnami vulndb](https://github.com/bitnami/vulndb)
- [PostgreSQL security information](https://www.postgresql.org/support/security/)

**Inside PostgreSQL (D6)**
- J. Angelakos, *PostgreSQL Mistakes and How to Avoid Them*, Manning, 2025, ch. 8
- [pg_hba.conf](https://www.postgresql.org/docs/17/auth-pg-hba-conf.html) · [Writing SECURITY DEFINER functions safely](https://www.postgresql.org/docs/17/sql-createfunction.html) · [Schema usage patterns](https://www.postgresql.org/docs/17/ddl-schemas.html)

**AWS, RDS and Terraform**
- [Security Hub controls for RDS](https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html) · [SSL/TLS with RDS for PostgreSQL](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html)
- [Terraform `aws_db_instance`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance)
- [Prowler](https://github.com/prowler-cloud/prowler) — its `rds_instance_no_public_access` (public address, group and subnet, no NACL) is one of the baselines on D5

**LLM security**
- [OWASP LLM01: Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) — the attack dataset D3 tests

**LLMs as detectors (D6)**
- X. Lian et al., *Large Language Models as Configuration Validators*, ICSE 2025 — [arXiv](https://arxiv.org/abs/2310.09690)
- S. Ullah et al., *LLMs Cannot Reliably Identify and Reason About Security Vulnerabilities (Yet?)*, IEEE S&P 2024 — [arXiv](https://arxiv.org/abs/2312.12575)

## Notes

- The emulator keeps state in memory: stopping it wipes the lab (restart, then step 3).
- Deletion-protected instances block `terraform destroy`: restart the emulator instead.
- Exit code 137 from `docker run` is the 2 GB limit. The Dockerfile uses aarch64 (x86_64 on Intel).
- One model in memory at a time. Everything listens on `127.0.0.1` only.
- Design, decisions and status: [`CLAUDE.md`](CLAUDE.md).
