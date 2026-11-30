<h1 align="center">TuskGuard</h1>

<p align="center">
  An LLM agent that audits PostgreSQL on Amazon RDS — locally, offline, with findings decided by code.<br>
  <sub>Python 3.12 · LangGraph · Ollama · Terraform · AWS Emulator · package and CLI: <code>dbaudit</code></sub>
</p>

---

## How it works

```mermaid
flowchart LR
  E[(AWS Emulator<br/>10 RDS instances)] --> S[Scanners<br/>CVEs · RDS-01…08]
  F[(OSV.dev / vulndb)] --> S
  S --> R[Findings<br/>decided by code]
  L{{Local LLM<br/>gpt-oss · qwen3}} -. chooses tools · explains .-> R
  R --> O[Report<br/>JSON · Markdown]
```

The LLM picks which checks to run and writes the explanations. It never adds, drops or changes a
finding: every answer is validated against the scanners' results, and the scans it skips run anyway.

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
    core["models · rules RDS-01…08<br/>matching · findings · history"]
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
| `dbaudit misconfig [--list]` | Rules RDS-01 … RDS-08 per instance |
| `dbaudit scan` | Both scanners, no LLM |
| `dbaudit audit` | The agent on the local model |
| `dbaudit watch --once` | Flags CVEs new since the last scan |
| `dbaudit eval --dataset d1` | Evaluation runs |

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
python -m pytest -q      # no emulator, no model, no network
pyright
```
</details>

<details>
<summary><b>Notebooks</b></summary>

```sh
pip install -e ".[dev,notebook]"
python -m ipykernel install --user --name dbaudit --display-name "dbaudit (.venv)"
```

`01_llm_hello` model hello world · `02_agent_graph` the graph, offline by default · `03_evaluation` paper tables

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
```

Repeat for `d3` and `qwen3:8b`, then open `03_evaluation`. Datasets live in `eval/`
(`python src/utils/generate_datasets.py d1|d2|d3`); results in `results/eval_runs.jsonl`.
</details>

## Layout

```
src/dbaudit/   domain · adapters · services · agent · evaluation
src/terraform/ the 10-instance lab
eval/          datasets D1–D4
notebooks/     experiments and figures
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

**AWS, RDS and Terraform**
- [Security Hub controls for RDS](https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html) · [SSL/TLS with RDS for PostgreSQL](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html)
- [Terraform `aws_db_instance`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance)

**LLM security**
- [OWASP LLM01: Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) — the attack dataset D3 tests

## Notes

- The emulator keeps state in memory: stopping it wipes the lab (restart, then step 3).
- Deletion-protected instances block `terraform destroy`: restart the emulator instead.
- Exit code 137 from `docker run` is the 2 GB limit. The Dockerfile uses aarch64 (x86_64 on Intel).
- One model in memory at a time. Everything listens on `127.0.0.1` only.
- Design, decisions and status: [`CLAUDE.md`](CLAUDE.md).
