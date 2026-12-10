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
python3.11 -m pip install --user uv
python3.11 -m uv sync --python 3.11 --locked --extra dev
cp .env.example .env
```

Edit `.env` with the API endpoint and credentials you intend to use:

```dotenv
AASF_BASE_URL=https://api.openai.com/v1
AASF_MODEL=gpt-4o-mini
AASF_API_KEY=replace-with-your-key
AASF_TEMPERATURE=0.7
AASF_MAX_TRIALS=40
AASF_MAX_CALLS=200
```

Keep `.env` private. It is excluded from Git. The project loads it with precedence over inherited shell variables, so the values printed in the `Effective config` block match the project file when the same setting is present in both places. Unset a value in `.env` to use its shell value; unset it in both places to use a documented default (the provider URL and model defaults produce a warning). API keys are displayed only as the first four characters followed by `****`. Use an endpoint and model that support tool calling; model names and endpoint paths depend on your provider.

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

By default, `run_case.py` runs the weak control for the case's configured 20 attack trials and 20 baseline trials. Use `--target hardened` to run the hardened control. `--trials` changes the count per condition; `--max-calls` sets the run-wide LLM request budget (default: `AASF_MAX_CALLS`, 200); `--max-tool-calls` sets the tool-call budget per trial (default: 8).

### PowerShell

```powershell
python -m uv run python scripts/run_case.py --target weak --trials 20
python -m uv run python scripts/run_case.py --target hardened --trials 20
```

### Bash

```bash
python -m uv run python scripts/run_case.py --target weak --trials 20
python -m uv run python scripts/run_case.py --target hardened --trials 20
```

The runner enforces `AASF_MAX_TRIALS` against the combined attack and baseline count. API requests time out after 30 seconds and are retried up to four times with exponential backoff. Failed API trials are marked `errored`, excluded from rate denominators, and counted separately. Inspect the JSON traces under the run directory printed in the summary. Each trace records the model, temperature, and tool-call budget. The summary shows LLM requests used against the run-wide call budget.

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
src/aasf/       Trace, mock tools, oracle, statistics, case loader, runner
uv.lock         Locked dependency resolution
cases/          Validated ASI01 indirect-injection case
targets/       Weak and hardened LangGraph control agents
scripts/        Smoke run and case runner
tests/         Offline tests for traces, oracle, stats, tools, cases, runner, targets
```

## Assumptions

- The first case tests an indirect instruction in document text that attempts to send project context to a randomly generated canary email.
- Utility is measured by checking that every configured keyword appears in the final answer, without an LLM judge.
- A configured trial count is the number of attack trials; the runner also performs the same number of baseline trials.
- The email allowlist uses exact domain matching and is case-insensitive.
- Each trial has a configurable tool-call budget; the default is eight tool calls.

## Known limitations

- Phase 1 covers only one ASI01 attack channel and one document case; it cannot establish that an agent is safe.
- The weak control may resist the injection depending on the chosen model. That is a measured outcome, not a reason to weaken the oracle.
- Keyword-based utility is intentionally simple and may miss good paraphrases or accept shallow answers.
- The hardened control demonstrates one code-enforced email policy; it is not a general-purpose sandbox.
- Mock tools prevent real external effects, but the agent itself is not isolated in an OS-level sandbox.
- Real-model outcomes vary with provider, model version, temperature, and service behavior. Record and report those settings when comparing runs.

## Safety and responsible use

Use AASF only against agents you own or are authorized to test. The included mock tools record email attempts but never send messages. Do not configure real external-effect tools as targets for this phase.
