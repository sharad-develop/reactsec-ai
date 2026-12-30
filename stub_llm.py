"""An offline stand-in for the LLM. Same shape as openai_llm: messages in, one assistant message out.

Turn 1 it "writes" one program that clubs read_file and create_bar_chart. Turn 2 it reports the result.
The code goes through the same checks, sandbox and policy as code from a real model.
"""

import json

CODE = """data = read_file('sales.csv')
regions = {}
for line in data.splitlines():
    parts = line.split(',')
    if parts[0].strip() == 'region':
        continue
    regions[parts[0].strip()] = regions.get(parts[0].strip(), 0) + float(parts[1].strip())
best = max(regions, key=regions.get)
chart = create_bar_chart(list(regions.keys()), list(regions.values()), 'Total Sales by Region')
print(f'Total sales by region: {regions}')
print(f'Best-performing region: {best} ({regions[best]})')
print(f'Bar chart: {chart}')"""


def make_stub(code=CODE):
    """An LLM that writes the given program on turn 1 and reports what came back on turn 2."""
    def stub(messages):
        observations = [m["content"] for m in messages if m["role"] == "tool"]
        if not observations:
            call = {"id": "call_stub_1", "type": "function",
                    "function": {"name": "run_python", "arguments": json.dumps({"code": code})}}
            return {"role": "assistant", "content": None, "tool_calls": [call]}
        return {"role": "assistant", "content": observations[-1]}
    return stub


stub_llm = make_stub()
