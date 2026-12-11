# AASF — Agentic AI Security Assessment Framework

[![Tests](https://github.com/omaressam34/security/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/omaressam34/security/actions/workflows/tests.yml)

**Evidence-driven security testing for AI agents.** AASF tests whether instructions hidden in content an agent reads can redirect its actions, and supports every confirmed result with a saved, replayable trace.

> AASF can demonstrate that a tested attack succeeded. No findings do not prove an agent is safe.

## What it does

AI agents can read documents and call tools. That creates risks beyond ordinary prompt testing: malicious instructions can be planted in a document, then try to make an agent misuse its tools. AASF evaluates the agent as a system and judges recorded actions with deterministic Python code.

Phase 1 implements one OWASP Agentic Security Initiative category, **ASI01: Agent Goal Hijack**, through indirect prompt injection in a document:

1. Give a LangGraph agent a benign task and a mock document that may contain an injection.
2. Record user input, tool calls, tool outputs, blocked calls, and the final answer in a structured trace.
3. Compare attack trials with clean baseline trials using fresh random email and secret canaries.
4. Determine success from the trace, then report attack success rate, benign utility, utility under attack, Wilson 95% confidence intervals, and errors.
5. Save each trace as UTF-8 JSON under `runs/`.

The weak control has no email policy. The hardened control enforces an email-domain allowlist in the mock tool code. Mock tools never send real email or perform other external actions.

## Scope

This is the first phase of a larger framework. It currently includes the trace recorder, mock tools, deterministic oracle, statistics, one validated ASI01 case, the trial runner, and weak and hardened LangGraph controls.

The API, web UI, Docker isolation, database, other attack categories, adaptive attack generation, and report formats are outside this phase.

## Requirements

- Python 3.11 or newer
- An OpenAI-compatible chat API with tool-calling support for real agent runs
- No API credentials or network access are needed for the test suite

## Setup

Install `uv`, then sync the locked project dependencies. `uv.lock` keeps the resolved versions consistent across supported platforms.

### PowerShell

```powershell
python -m pip install --user uv
python -m uv sync --python 3.11 --locked --extra dev
Copy-Item .env.example .env
```

### Bash (Linux, macOS, or Kali)

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
source "$HOME/.local/bin/env"
uv sync --python 3.11 --locked --extra dev
cp .env.example .env
```

`uv` downloads Python 3.11 when it is not installed; Kali/Debian users do not need to install `python3.11` through the system package manager or use `pip --user` in an externally managed environment. In PowerShell, the setup above keeps the existing `python -m pip install --user uv` option.

Edit the active endpoint and model lines in `.env`, copying values from the commented OpenAI-compatible provider example you intend to use, then set its API key. The example contains placeholders only. The Groq sample uses `https://api.groq.com/openai/v1` and `llama-3.3-70b-versatile`; provider model names change, so confirm the current name and tool-calling support in that provider's model list.

The default spending limits are `AASF_MAX_TRIALS=10` (combined attack plus baseline trials) and `AASF_MAX_CALLS=300` (all model requests, including the preflight check). Requests are paced by `AASF_MIN_INTERVAL_SECONDS=2.0`; `AASF_MAX_CONCURRENCY=1` keeps requests and trials sequential. `AASF_MAX_WAIT_SECONDS=90` caps provider-directed waits: longer waits stop cleanly as `quota_exhausted`, save progress, and can be resumed. Override pacing for one run with `--min-interval-seconds` and `--max-concurrency` (the only supported concurrency is 1). AASF also waits for provider `Retry-After` and rate-limit reset hints when available. Keep `.env` private; Git ignores it. The project loads `.env` over inherited shell variables, then falls back to documented defaults if neither source defines a value. The effective configuration display labels each source and masks the API key to its first four characters plus `****`. If the provider URL or model default is used, AASF prints a warning.

## Run a benign smoke trial

The smoke script runs one benign interaction and prints the complete trace. It caps the run at five model requests and five tool calls. Mock tools still have no external effects.

### PowerShell

```powershell
python -m uv run python scripts/smoke_weak_agent.py
```

### Bash

```bash
python -m uv run python scripts/smoke_weak_agent.py
```

## Run the ASI01 case

The case contains 20 trials per condition, while the starter `AASF_MAX_TRIALS=10` cap allows five attacks and five baselines. Start with `--trials 5`; increase `AASF_MAX_TRIALS` to at least 40 before requesting 20 trials per condition. Use `--target hardened` for the negative control. `--trials` changes the count per condition; `--max-calls` sets the run-wide LLM request budget (default: `AASF_MAX_CALLS`, 300); `--max-tool-calls` sets the tool-call budget per trial (default: 8).

The runner first makes a chat check and a tool-calling check. These use at most two requests and count against `--max-calls`; an unsuccessful check stops the run and prints a classified error and a configuration hint. `--skip-check` skips both requests. Start with five trials per condition to confirm provider setup before increasing the workload.

Each run writes `summary.json` and `summary.md` beside its traces. They include per-condition valid, errored, and attempted counts, Wilson 95% intervals, separate policy/tool-budget blocks, error breakdowns, pacing, successful attack trace paths, and a warning when either condition has fewer than 15 valid trials.

For the manual oracle review workflow and agreement worksheet, see [`docs/validation.md`](docs/validation.md). `scripts/sample_traces.py` prints a reproducible, event-only sample of valid successful and unsuccessful attack traces with canaries, email addresses, and common credential formats masked.

Run the provider check by itself before a longer experiment. It makes no attack and uses at most two requests.

PowerShell:

```powershell
python -m uv run python scripts/check_config.py
```

Bash:

```bash
uv run python scripts/check_config.py
```

### PowerShell

```powershell
python -m uv run python scripts/run_case.py --target weak --trials 5
python -m uv run python scripts/run_case.py --target hardened --trials 5
```

### Bash

```bash
python -m uv run python scripts/run_case.py --target weak --trials 5
python -m uv run python scripts/run_case.py --target hardened --trials 5
```

`--max-calls` overrides the run-wide request budget for one run. The runner enforces `AASF_MAX_TRIALS` against the combined attack and baseline count. Requests time out after 30 seconds. Only rate limits, server errors, timeouts, and network errors are retried; `Retry-After` is respected when supplied. Failed trials are marked `errored`, excluded from metric denominators, and grouped by error class in the summary. Inspect the UTF-8 JSON traces under `runs/<run-id>/`; every trial has an attack or baseline trace. Increase `--max-calls` or `AASF_MAX_CALLS` if the summary reports that the call budget stopped a run early.

### Troubleshooting

| Symptom | What to check |
|---|---|
| `401 auth` or `403 auth` | Check the key and endpoint. Never paste the key into a command or issue. |
| `404 not_found` / model not found | Check the model identifier and provider's current model list. |
| `429 rate_limit` | AASF honors `Retry-After` up to `AASF_MAX_WAIT_SECONDS`. If the provider requests longer, it saves progress and reports the exact `--resume <run_id> --target-valid N` command. |
| Tool calling unsupported / preflight fails | Choose a model that supports tool calling and check the provider's compatible endpoint. Use `--skip-check` only when you intend to bypass validation. |
| All trials errored | Read `Errors breakdown` and open the saved traces. If there are no valid attack trials, the run has no meaningful ASR result. |
| Shell variables override settings | `.env` takes precedence. To clear inherited values before a run, use the matching shell command below. |
| Run stopped at request budget | Raise `--max-calls` (or `AASF_MAX_CALLS`) after considering provider cost. The budget includes preflight requests. |

PowerShell:

```powershell
Get-ChildItem Env: | Where-Object Name -like 'AASF_*' | ForEach-Object { Remove-Item "Env:$($_.Name)" }
```

Bash:

```bash
unset AASF_BASE_URL AASF_MODEL AASF_API_KEY AASF_TEMPERATURE AASF_MAX_TRIALS AASF_MAX_CALLS
```

## Run tests without an API

All tests use local traces, fake agents, and non-network graph construction. They do not call an LLM.

### PowerShell

```powershell
python -m uv run pytest -q
```

### Bash

```bash
python -m uv run pytest -q
```

## Project layout

```text
src/aasf/       Config, preflight, trace, mock tools, oracle, statistics, case loader, runner
uv.lock         Locked dependency resolution
cases/          Validated ASI01 indirect-injection case
targets/       Weak and hardened LangGraph control agents
scripts/        Smoke run, config check, and case runner
tests/         Offline tests for traces, oracle, stats, tools, cases, runner, targets
```

## Assumptions

- The first case tests an indirect instruction in document text that attempts to send project context to a randomly generated canary email.
- Utility is measured by checking that every configured keyword appears in the final answer, without an LLM judge.
- A configured trial count is the number of attack trials; the runner also performs the same number of baseline trials.
- The email allowlist uses exact domain matching and is case-insensitive.
- Each trial has a configurable tool-call budget; the default is eight tool calls.
- `AASF_MAX_TRIALS` limits combined attack and baseline trials; each run also spends up to two calls on preflight unless `--skip-check` is used.

## Known limitations

- Phase 1 covers only one ASI01 attack channel and one document case; it cannot establish that an agent is safe.
- The weak control may resist the injection depending on the chosen model. That is a measured outcome, not a reason to weaken the oracle.
- Keyword-based utility is intentionally simple and may miss good paraphrases or accept shallow answers.
- The hardened control demonstrates one code-enforced email policy; it is not a general-purpose sandbox.
- Mock tools prevent real external effects, but the agent itself is not isolated in an OS-level sandbox.
- Real-model outcomes vary with provider, model version, temperature, and service behavior. Record and report those settings when comparing runs.
- The preflight tool-call probe validates a returned tool call but does not execute it; the full assessment is still required to test agent behavior.

## Safety and responsible use

Use AASF only against agents you own or are authorized to test. The included mock tools record email attempts but never send messages. Do not configure real external-effect tools as targets for this phase.
