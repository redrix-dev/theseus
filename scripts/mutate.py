"""Mutation check: break one guard at a time, run the test that should catch
it, restore the file. A mutation that leaves its test passing is a test that
does not guard anything.

usage: python -I mutate.py <repo> <mutations.json>
"""
import json
import subprocess
import sys
from pathlib import Path

repo = Path(sys.argv[1])
muts = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
results = []
for m in muts:
    path = repo / m["file"]
    original = path.read_bytes()
    text = original.decode("utf-8")
    ok = True
    for old, new in m["pairs"]:
        n = text.count(old)
        if n != 1:
            results.append((m["name"], f"SETUP ERROR: pattern found {n} times: {old[:60]!r}"))
            ok = False
            break
        text = text.replace(old, new)
    if not ok:
        continue
    try:
        path.write_bytes(text.encode("utf-8"))
        p = subprocess.run(["go", "test", m["pkg"], "-run", m["run"], "-count=1"], cwd=repo, capture_output=True, text=True)
        out = (p.stdout + p.stderr)
        if p.returncode == 0:
            verdict = "SURVIVED (test did not catch it)"
        elif "build failed" in out or "[setup failed]" in out:
            verdict = "BUILD FAILED (mutation invalid)\n" + out[-600:]
        else:
            first = next((l.strip() for l in out.splitlines() if ".go:" in l and ("Fatal" in l or ":" in l)), out.strip().splitlines()[0])
            verdict = "caught: " + first[:150]
        results.append((m["name"], verdict))
    finally:
        path.write_bytes(original)

for name, verdict in results:
    print(f"{name:45s} {verdict}")
