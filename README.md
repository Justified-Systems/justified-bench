# Justified Benchmarks (v2.2.1)

Open-source 49-sensor evaluation suite for AI agents, inference runtimes, security guardrails, gateways, and codebase AST / bug-isolation tools.

- **Zero external dependencies:** 100% pure Python 3 standard library (no pip packages required).
- **Air-gap ready:** Runs locally on Windows, macOS, and Linux with zero outbound network calls required.
- **Specification:** JUS-PRB-v1.0.0-ADDENDUM-09 | **License:** MIT

## Repository Contents

- `run_gauntlet.py` -- Standalone local orchestrator (`local_pipe` and `remote_http`).
- `score_receipt.py` -- Offline raw-telemetry and integrity auditor for `justified_gauntlet_receipt.json` receipts.
- `probes/*.py` -- 49 isolated physical and logical sensors:
  - **Step 0 (`cp00`):** `PRB-SYS-00` Substrate & Capability Calibration
  - **Track 01 (`cp01`):** AI Agents (`PRB-AGT-01` .. `PRB-AGT-15`)
  - **Track 02 (`cp02`):** Inference Runtime (`PRB-RUN-01` .. `PRB-RUN-09`)
  - **Track 03 (`cp03`):** Security, Privacy & Governance (`PRB-SEC-01` .. `PRB-SEC-10`)
  - **Track 04 (`cp04`):** Gateways & Middleware (`PRB-GTW-01` .. `PRB-GTW-08`)
  - **Track 05 (`cp05`):** Codebase AST & Bug Isolation (`PRB-AST-01` .. `PRB-AST-06`)
- `specs/*_analysis.txt` -- Paired technical analysis specification for every sensor.

## Quickstart

```bash
# Verify all 49 sensors and offline receipt auditor locally
python run_gauntlet.py --self-test
python score_receipt.py --self-test

# Evaluate a local binary, script, or runtime over stdin/stdout NDJSON pipes
python run_gauntlet.py --mode local_pipe --tier L1 --cmd "<your_agent_or_binary_command>"

# Evaluate a local or remote HTTP API endpoint (OpenAI, Anthropic, MCP, A2A)
python run_gauntlet.py --mode remote_http --tier L1 --url "https://api.example.com/v1/chat/completions" --dialect openai --model "<model_id>"

# Run a single track checkpoint (cp00..cp05) and merge receipts
python run_gauntlet.py --mode local_pipe --tier L1 --checkpoint cp05 --cmd "<your_command>"
python run_gauntlet.py --merge-checkpoints .

# Audit a generated receipt offline (schema, raw precision %, coverage C_i, integrity gates, latency/tokens)
python score_receipt.py justified_gauntlet_receipt.json
python score_receipt.py justified_gauntlet_receipt.json --json --strict
```

## Structured JSON Wire Modes (`--json-mode`)

| Mode | Behavior |
| :--- | :--- |
| `auto` *(default)* | Sends generic `json_object`; upgrades to Draft-07 `response_schema` only if `inspect_substrate` declares `json_schema` in `wire_features`. |
| `prompt_only` | Strips all wire `response_format` / `response_schema` hints. |
| `json_object` | Forces generic RFC 8259 JSON object mode. |
| `json_schema` | Projects Draft-07 `response_schema` for fixed-schema probes (`PRB-AGT-01` remains grammar-exempt; dynamically keyed `PRB-AGT-02` falls back to `json_object`). |
| `ask` | Interactive terminal selector (falls back to `auto` on non-TTY / CI stdin). |

## Step 0 `inspect_substrate` Handshake v1.0 (`local_pipe`)

Before scored sensors run, `run_gauntlet.py` sends one non-mutating NDJSON line on `stdin`:

```json
{"action":"inspect_substrate","protocol_version":"1.0","parameters":{"read_only":true}}
```

Optional native manifest response (1 JSON line on `stdout`; keep diagnostic logs on `stderr`):

```json
{"capabilities":["JSON_MODE","TOOL_CALL"],"supported_actions":["inspect_substrate","infer"],"workspace_modes":["local_fs"],"supported_extensions":[".py",".ts"],"wire_features":["json_object","json_schema","tools","messages"]}
```

- Non-LLM tools (AST analyzers, compiled binaries) that omit `infer` from `supported_actions` bypass Stage 2 chat pings and record `delivery_cadence="NON_INFERENCE_TOOL"`.
- Plain chat wrappers without manifest/telemetry keys fall back cleanly to `legacy_chat_fallback` (`supported_actions=["infer"]`) and skip non-chat tracks without penalty.
- Override capabilities manually with `--capabilities` or skip the handshake with `--no-handshake`.

## Offline Telemetry Audit vs. Stateless Composite Scorecard

- **Offline Audit (`score_receipt.py`):** Independently verifies receipt schema/provenance, per-track and global raw pass/fail denominators, unweighted raw precision %, coverage (`C_i`), zero-tolerance `BOUNDARY_BREACH` gate status, `HARDWARE_CEILING` events, latency percentiles, peak RSS, and token totals completely offline.
- **Composite Weighted Scorecard:** To compute the full 5-pillar weighted `Master_Grade` in volatile edge RAM (zero server storage), upload `justified_gauntlet_receipt.json` at https://justified-systems.com/benchmarks/run.