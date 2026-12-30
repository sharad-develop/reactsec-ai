# reactsecai

A minimal implementation of the secure ReAct loop for running LLM-generated code:

> **reason → secure → act (secure run) → observe**

The model writes Python that calls tools. Before the code runs, it is checked. While it runs, every tool call is checked again by a broker that asks a policy engine. The model proposes; the security steps decide.

```mermaid
flowchart LR
    S["Session<br/>identity + allowed tools"] --> R["Reason<br/>LLM writes code"]
    R --> C{"Secure<br/>AST allowlist<br/>Semgrep<br/>plan check"}
    C -- rejected --> O
    C -- passes --> X["Act: secure run<br/>separate process<br/>tool stubs only"]
    X -- tool call --> B["Broker<br/>in the host"]
    B -- check --> P["Policy<br/>StubOPA / OPA"]
    P -- decision --> B
    B -- allowed --> T["Tools<br/>read_file, create_bar_chart"]
    T -- result --> X
    B -- denied --> X
    X -- printed output --> O["Observe<br/>result or reason"]
    O -- next turn --> R

    style X stroke-dasharray: 5 5
    style B fill:#e6f0fb,stroke:#2f7bd8
```

The dashed box is where untrusted code runs.

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt          # semgrep, pytest

python3 loop.py --llm stub               # offline: a scripted LLM, no API key
```

With a real model:

```bash
export OPENAI_API_KEY=...
python3 loop.py                          # optional: OPENAI_MODEL=...
```

Run the security tests:

```bash
pytest tests -v
```

## The demo

The task is: *read sales.csv, calculate total sales by region, identify the best-performing region, and create a bar chart.*

The registered tools are `read_file`, `create_bar_chart` and `bash`. The model can call a tool directly, or write one program with `run_python` that combines several calls. The stub LLM writes a single program that reads the file, totals each region and draws the chart. The output reports West as the best region (2,250) and writes `output/chart.svg`.

## How each step is secured

| Step | What happens | Where |
| --- | --- | --- |
| Session | The host builds the user's identity. The effective tools are the user's role tools ∩ the agent's scope ∩ the registered tools. That set is used in the prompt, the stubs, the checks and the broker. | `session.py`, `policy.py` |
| Secure: AST allowlist | Only a small subset of Python is accepted. No `import`, `def`, `class`, `lambda`, `while`, `try`, slicing, `_` names or unlisted attributes. Calls must be to an allowed tool or builtin. | `loop.py` `check()` |
| Secure: Semgrep | Rules block reassigning tool or builtin names, and `bash` commands that are built from data or use a blocked program. If Semgrep is missing or fails, the code is refused. | `semgrep.yml` |
| Secure: plan check | Tool calls with literal arguments are sent to the policy before anything runs. | `loop.py` `plan_check()` |
| Act: secure run | The code runs in a separate Python process (`-I -S`, empty environment, empty folder) that only has tool stubs. It has a 5 s timeout and a 64 KB cap on each JSON message. | `loop.py` `run()` |
| Act: broker | Each stub call goes to the broker in the host. It binds the arguments, asks the policy, and runs the tool only on allow. Policy errors deny. | `loop.py` `broker()`, `policy.py` |
| Observe | Only printed output, or the reason for a denial, goes back to the model. | `loop.py` `react()` |

Policy rules in `StubOPA`:
- `read_file` may read only the user's readable files (`sales.csv`).
- `create_bar_chart` needs matching labels and values, at most 20.
- `bash` is denied by default.

The `sales-agent` scope excludes `bash`, so not even an admin can reach it through this agent.

## Files

- `loop.py`: the ReAct loop, static checks, child process and broker
- `session.py`: `UserContext`, the host-side identity and run scope
- `tools.py`: the `Tools` class (`read_file`, `create_bar_chart`, `bash`)
- `policy.py`: `Policy`, which fails closed, and `StubOPA`
- `semgrep.yml`: the Semgrep rules
- `stub_llm.py`: an offline LLM that returns a fixed program
- `tests/test_security.py`: malicious programs, and the layer that stops each one
- `data/sales.csv`: the sample data

## Limits

This is a teaching example, not a production sandbox.

- **The child process is not OS-level isolation.** It shares the host's kernel, files and network. In production, run it in a microVM such as Firecracker, or in gVisor. The broker and the message protocol stay the same.
- **`StubOPA` is an in-process stand-in for OPA.** It answers the same two queries, `sales/authz/allowed_tools` and `sales/authz/decision`. Replace it with a client for a real OPA server.
- **OAuth token exchange for the user's `obo_token` is out of scope.**

## License

MIT. See `LICENSE`.
