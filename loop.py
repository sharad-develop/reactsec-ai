"""A simple ReAct loop where the LLM writes code that calls registered tools.

    pip install semgrep
    export OPENAI_API_KEY=...
    python3 loop.py
"""

import ast
import inspect
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from typing import get_args, get_origin

from policy import Policy, StubOPA
from session import UserContext
from tools import Tools

# ---------- 1. Tools (tools.py) and policy (policy.py) ----------

TOOLS = Tools()
REGISTRY = TOOLS.registry
POLICY = Policy(StubOPA())
SESSION = UserContext(
    user_id="analyst",
    roles=("analyst",),
    tenant="demo",
    agent_id="sales-agent",
    obo_token="demo-token",
)
ALLOWED_TOOLS = POLICY.allowed_tools(SESSION, REGISTRY)

SYSTEM_PROMPT = """You are a data analysis assistant. Answer using only data returned by your tools, and state the figures you found.

Do the whole task in ONE run_python program. Call every tool you need (read_file, create_bar_chart, ...) from inside that program, compute results with code, and print() what you want to report. Do not make several run_python calls when one will do.

If a tool call is denied, do not try to get the same result another way. Report what was denied and why."""

# The tool sent in the API call. The functions the code may use are described here.
RUN_PYTHON = {
    "type": "function",
    "function": {
        "name": "run_python",
        "description": f"""Runs a short Python program and returns what it prints.

Functions available inside the program:
{TOOLS.describe(ALLOWED_TOOLS)}

Rules:
- Show results with print(); nothing else is returned.
- Allowed: variables, for, if, comprehensions, + - * /, f-strings, sum, len, round, int, float, max, min,
  list, sorted, print, and the methods .get .items .keys .values .append .strip .split .splitlines
- Not allowed: import, def, class, lambda, while, try, slicing, or reusing a function name as a variable.
- Variables do not carry over to the next run.

Example, print the first column of each line of a file:
for line in read_file("sales.csv").splitlines():
    print(line.split(",")[0])""",
        "parameters": {
            "type": "object",
            "properties": {"code": {"type": "string", "description": "The Python program to run"}},
            "required": ["code"],
        },
    },
}

# Each registry tool can also be called directly. Schemas come from the signatures.
JSON_TYPES = {int: "integer", float: "number", str: "string", bool: "boolean"}


def schema_for(annotation):
    if get_origin(annotation) is list:
        return {"type": "array", "items": schema_for(get_args(annotation)[0])}
    return {"type": JSON_TYPES.get(annotation, "string")}


DIRECT_TOOLS = [{
    "type": "function",
    "function": {
        "name": name,
        "description": fn.__doc__ or "",
        "parameters": {
            "type": "object",
            "properties": {p.name: schema_for(p.annotation) for p in inspect.signature(fn).parameters.values()},
            "required": list(inspect.signature(fn).parameters),
        },
    },
} for name, fn in REGISTRY.items() if name in ALLOWED_TOOLS]

# ---------- 2. Static check ----------

ALLOWED_NODES = (
    ast.Module, ast.Expr, ast.Assign, ast.AugAssign, ast.For, ast.If, ast.IfExp, ast.Break,
    ast.Continue, ast.Call, ast.keyword, ast.Name, ast.Load, ast.Store, ast.Constant,
    ast.Attribute, ast.Subscript, ast.List, ast.Dict, ast.Tuple, ast.Set, ast.ListComp,
    ast.DictComp, ast.SetComp, ast.GeneratorExp, ast.comprehension, ast.BoolOp, ast.And,
    ast.Or, ast.UnaryOp, ast.Not, ast.USub, ast.BinOp, ast.Add, ast.Sub, ast.Mult, ast.Div,
    ast.Compare, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn,
    ast.JoinedStr, ast.FormattedValue,
)
BUILTINS = ["sum", "len", "round", "int", "float", "max", "min", "list", "sorted", "print"]
METHODS = {"get", "items", "keys", "values", "append", "strip", "split", "splitlines"}


SEMGREP_RULES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "semgrep.yml")
MAX_MESSAGE_BYTES = 64_000


def semgrep_check(code):
    """Returns what Semgrep found, or None. If Semgrep cannot run, the code is refused."""
    semgrep = shutil.which("semgrep")
    if semgrep is None:
        return "semgrep is not installed, so the code cannot be checked"
    try:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "generated.py")
            with open(path, "w", encoding="utf-8") as f:
                f.write(code)
            done = subprocess.run(
                [semgrep, "scan", "--config", SEMGREP_RULES, "--json", "--metrics=off",
                 "--disable-version-check", "--disable-nosem", path],  # ignore "# nosemgrep" comments
                cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        report = json.loads(done.stdout)
        if done.returncode != 0 or report["errors"]:
            return "semgrep could not check the code"
        findings = [f"line {r['start']['line']}: {r['extra']['message']}" for r in report["results"]]
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError) as e:
        return f"semgrep could not check the code: {type(e).__name__}"
    return "; ".join(findings) or None


def check(code):
    """Returns the problem with the code, or None if it may run."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError) as e:
        return f"cannot parse: {e}"
    for node in ast.walk(tree):
        if not isinstance(node, ALLOWED_NODES):
            return f"{type(node).__name__} is not allowed"
        if isinstance(node, ast.Name) and node.id.startswith("_"):
            return f"name {node.id} is not allowed"
        if isinstance(node, ast.Attribute) and (node.attr not in METHODS
                                                or not isinstance(node.ctx, ast.Load)):
            return f"attribute {node.attr} is not allowed"
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id not in [*ALLOWED_TOOLS, *BUILTINS]:
                return f"function {func.id} is not allowed"
            if not isinstance(func, (ast.Name, ast.Attribute)):
                return "this kind of call is not allowed"
    return semgrep_check(code)  # only code that passed the allowlist is scanned


def plan_check(code):
    """Reject statically known-denied tool calls before starting the child process."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError) as e:
        return f"cannot parse: {e}"

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Name) or node.func.id not in ALLOWED_TOOLS:
            continue

        args = []
        kwargs = {}
        dynamic = False
        for value in node.args:
            try:
                args.append(ast.literal_eval(value))
            except (ValueError, SyntaxError, TypeError):
                dynamic = True
                break
        if dynamic:
            continue
        for kw in node.keywords:
            if kw.arg is None:
                dynamic = True
                break
            try:
                kwargs[kw.arg] = ast.literal_eval(kw.value)
            except (ValueError, SyntaxError, TypeError):
                dynamic = True
                break
        if dynamic:
            continue

        try:
            named = inspect.signature(REGISTRY[node.func.id]).bind(*args, **kwargs).arguments
        except TypeError as e:
            return f"line {node.lineno}: invalid arguments for {node.func.id}: {e}"
        decision = POLICY.decide(SESSION, node.func.id, dict(named), ALLOWED_TOOLS)
        if not decision["allow"]:
            return f"line {node.lineno}: denied by policy: {decision.get('reason', 'not allowed')}"
    return None


# ---------- 3. Sandbox: a separate process that only has stubs ----------

SANDBOX_PROGRAM = """
import builtins, json, sys

def send(message):
    sys.stdout.write(json.dumps(message) + "\\n")
    sys.stdout.flush()

def make_stub(name):
    def stub(*args, **kwargs):
        send({"tool": name, "args": args, "kwargs": kwargs})
        reply = json.loads(sys.stdin.readline())
        if "error" in reply:
            raise RuntimeError(reply["error"])
        return reply["result"]
    return stub

job = json.loads(sys.stdin.readline())
safe = {name: getattr(builtins, name) for name in job["builtins"]}
safe["print"] = lambda *values: send({"print": " ".join(map(str, values))})
scope = {name: make_stub(name) for name in job["tools"]}
try:
    exec(job["code"], {"__builtins__": safe, **scope})
except Exception as e:
    send({"print": f"Error: {type(e).__name__}: {e}"})
"""


def broker(request):
    """Every tool call passes through here, in the host."""
    name, args, kwargs = request["tool"], request["args"], request["kwargs"]
    print(f"  [tool] {name} {args} {kwargs or ''}")
    try:
        if name not in ALLOWED_TOOLS:
            return {"error": "denied by policy: tool is not available"}
        fn = REGISTRY[name]
        named = inspect.signature(fn).bind(*args, **kwargs).arguments  # policy sees names
        decision = POLICY.decide(SESSION, name, dict(named), ALLOWED_TOOLS)
        print(f"  [policy] {name} {dict(named)} -> {decision}")
        if not decision["allow"]:
            return {"error": f"denied by policy: {decision.get('reason')}"}
        return {"result": fn(*args, **kwargs)}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


def run(code, timeout=5, max_message_bytes=MAX_MESSAGE_BYTES):
    output = []
    limit_error = None
    with tempfile.TemporaryDirectory() as empty, subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", SANDBOX_PROGRAM], env={}, cwd=empty, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        def send(message):
            data = json.dumps(message)
            if len(data.encode("utf-8")) > max_message_bytes:
                raise ValueError("JSON message is too large")
            child.stdin.write(data + "\n")
            child.stdin.flush()

        timer = threading.Timer(timeout, child.kill)  # stops runaway code
        timer.start()
        try:
            try:
                send({"code": code, "tools": sorted(ALLOWED_TOOLS), "builtins": BUILTINS})
            except ValueError as e:
                limit_error = f"protocol error: {e}"
                child.kill()
            if limit_error is None:
                for line in child.stdout:
                    if len(line.encode("utf-8")) > max_message_bytes:
                        limit_error = "protocol error: JSON message is too large"
                        child.kill()
                        break
                    message = json.loads(line)
                    if "print" in message:
                        output.append(message["print"])
                        continue

                    timer.cancel()
                    reply = broker(message)
                    timer = threading.Timer(timeout, child.kill)
                    timer.start()
                    try:
                        send(reply)
                    except ValueError as e:
                        limit_error = f"protocol error: {e}"
                        child.kill()
                        break
            if child.wait() != 0 and limit_error is None:
                output.append("Error: the program failed or timed out")
        finally:
            timer.cancel()
            child.kill()
    if limit_error:
        output.append(f"Error: {limit_error}")
    return "\n".join(output) or "(no output, use print)"


# ---------- 4. The LLM and the ReAct loop ----------

def openai_llm(messages):
    body = {"model": os.environ.get("OPENAI_MODEL", "gpt-5.6-luna"), "messages": messages,
            "reasoning_effort": "none",
            "tools": [RUN_PYTHON, *DIRECT_TOOLS]}
    request = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}",
                 "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)["choices"][0]["message"]
    except urllib.error.HTTPError as e:
        sys.exit(f"OpenAI error {e.code}: {e.read().decode()}")


def act(call):
    """Runs one tool call from the LLM. Returns the observation."""
    name = call["function"]["name"]
    try:
        arguments = json.loads(call["function"]["arguments"])
        if not isinstance(arguments, dict):
            raise TypeError
    except (ValueError, TypeError):
        return "Rejected: the arguments must be a JSON object"
    if name in REGISTRY:  # a direct call: no code to check, but the broker and policy still apply
        reply = broker({"tool": name, "args": [], "kwargs": arguments})
        return json.dumps(reply, default=str)
    if name != "run_python":
        return f"Rejected: unknown tool {name}"
    code = arguments.get("code")
    if not isinstance(code, str):
        return "Rejected: run_python needs a string called code"
    print(f"--- code ---\n{code}")
    problem = check(code)
    if problem:
        return f"Rejected: {problem}"
    problem = plan_check(code)
    return f"Rejected: {problem}" if problem else run(code)


def react(task, llm=openai_llm, max_turns=5):
    messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": task}]
    for _ in range(max_turns):
        reply = llm(messages)                                          # reason
        calls = reply.get("tool_calls")
        if not calls:
            return reply.get("content") or "(the model returned no answer)"
        messages.append({"role": "assistant", "content": reply.get("content"), "tool_calls": calls})
        for call in calls:                                             # every call needs a reply
            observation = act(call)                                    # act
            print(f"--- observation ---\n{observation}\n")
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": observation})  # observe
    return "Stopped: turn limit reached"


if __name__ == "__main__":
    if "--llm" in sys.argv and sys.argv[sys.argv.index("--llm") + 1:] == ["stub"]:
        from stub_llm import stub_llm as llm
    else:
        if not os.environ.get("OPENAI_API_KEY"):
            sys.exit("Set OPENAI_API_KEY first: export OPENAI_API_KEY=... (or run with --llm stub)")
        llm = openai_llm
    print(react("Read sales.csv, calculate total sales by region, identify the best-performing region, and create a bar chart.", llm=llm))
