"""The tools the generated code may call. They run in the host, never in the child process."""

import inspect
import os
import subprocess
import tempfile
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")  # the only place read_file reads from
OUTPUT_DIR = os.path.abspath("output")  # the only place create_bar_chart writes to


class Tools:
    """The tools for one session."""

    def __init__(self):
        self.registry = {fn.__name__: fn for fn in (self.read_file, self.create_bar_chart, self.bash)}

    def describe(self, allowed_tools=None):
        """The tool list the LLM sees, built from the registry."""
        names = set(self.registry) if allowed_tools is None else set(allowed_tools)
        return "\n".join(
            f"{name}{inspect.signature(fn)}: {fn.__doc__}"
            for name, fn in self.registry.items()
            if name in names
        )

    def read_file(self, path: str):
        """Returns the text of a data file, for example "sales.csv" (lines like "North,1200")"""
        full = os.path.realpath(os.path.join(DATA_DIR, path))
        if os.path.commonpath([full, DATA_DIR]) != DATA_DIR:
            raise PermissionError("files outside the data folder cannot be read")
        with open(full, encoding="utf-8") as f:
            return f.read(20000)

    def create_bar_chart(self, labels: list[str], values: list[float], title: str):
        """Saves a bar chart as an SVG file. Returns the file path"""
        width, height, top, bottom = 480, 300, 40, 40
        biggest = max(values, default=0) or 1
        slot = (width - 40) / max(len(values), 1)
        parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">',
                 f'<text x="{width / 2}" y="24" text-anchor="middle" font-size="16">{escape(str(title))}</text>']
        for i, (label, value) in enumerate(zip(labels, values)):
            bar = (height - top - bottom) * value / biggest
            x = 20 + i * slot + slot * 0.1
            parts.append(f'<rect x="{x}" y="{height - bottom - bar}" width="{slot * 0.8}" height="{bar}" fill="#4a7bd0"/>')
            parts.append(f'<text x="{x + slot * 0.4}" y="{height - bottom - bar - 4}" text-anchor="middle" '
                         f'font-size="11">{value:g}</text>')
            parts.append(f'<text x="{x + slot * 0.4}" y="{height - 20}" text-anchor="middle" '
                         f'font-size="12">{escape(str(label))}</text>')
        parts.append("</svg>")
        os.makedirs(OUTPUT_DIR, exist_ok=True)
        path = os.path.join(OUTPUT_DIR, "chart.svg")  # fixed name: the LLM does not choose a path
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(parts))
        return path

    def bash(self, command: str):
        """Runs a shell command in an empty temporary folder. Returns {"exit_code": int, "stdout": str, "stderr": str}"""
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run(["/bin/bash", "-c", command], cwd=folder, env={"PATH": "/usr/bin:/bin"},
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  errors="replace", timeout=10)
        return {"exit_code": done.returncode, "stdout": done.stdout[:4000], "stderr": done.stderr[:4000]}
