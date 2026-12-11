"""Regenerate THIRD_PARTY_NOTICES.md from the license files that actually ship.

usage (from the repository root, after `npm ci` in web/):
    python -I scripts/third_party_notices.py

What it covers, and why each is included:
  - Go modules in vendor/modules.txt: compiled into the binary.
  - The Go standard library and runtime: compiled into the binary.
  - npm packages in web/package-lock.json that are not dev-only: bundled into
    web/dist, which the binary embeds.
  - Build tools whose *output* is in web/dist (Tailwind's generated CSS,
    tw-animate-css, the shadcn component sources copied into web/src): listed
    in EXTRA with their license, because their text ends up in the bundle even
    though npm marks them dev-only.

The full license text is copied from each package, never retyped. A package
with no license file fails the run: fix the source, do not hand-edit output.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "THIRD_PARTY_NOTICES.md"
NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENSE-MIT", "COPYING", "OFL.txt", "license", "license.md")

# Dev-only npm packages whose output is included in web/dist.
EXTRA = [
    ("tailwindcss", "Generated utility CSS and preflight in the stylesheet"),
    ("tw-animate-css", "Animation CSS in the stylesheet"),
    ("shadcn", "Component sources copied into web/src/components/ui"),
]


def license_file(d: Path) -> Path | None:
    for n in NAMES:
        if (d / n).is_file():
            return d / n
    for f in sorted(d.iterdir()):
        if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING")):
            return f
    return None


def go_modules():
    mods, cur = [], None
    for line in (ROOT / "vendor/modules.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("# ") and "=>" in line and not line.split()[2:3] == ["=>"]:
            # "# path version => replacement version"
            p = line[2:].split()
            cur = (p[0], p[1], p[3] + " " + p[4])
            mods.append(cur)
        elif line.startswith("# ") and "=>" not in line:
            p = line[2:].split()
            mods.append((p[0], p[1], ""))
    out = []
    for path, ver, repl in mods:
        f = license_file(ROOT / "vendor" / path)
        if not f:
            sys.exit(f"no license file in vendor/{path}")
        out.append((path, ver + (f" (replaced by {repl})" if repl else ""), f))
    return out


def npm_packages():
    lock = json.loads((ROOT / "web/package-lock.json").read_text(encoding="utf-8"))
    shipped = {k: v for k, v in lock["packages"].items() if k and not v.get("dev")}
    for name, _ in EXTRA:
        k = f"node_modules/{name}"
        shipped[k] = lock["packages"][k]
    out = []
    for key in sorted(shipped):
        d = ROOT / "web" / key
        if not d.is_dir():
            sys.exit(f"web/{key} missing: run npm ci in web/ first")
        meta = json.loads((d / "package.json").read_text(encoding="utf-8"))
        f = license_file(d)
        if not f:
            sys.exit(f"no license file in web/{key}")
        name = key.split("node_modules/")[-1]
        note = dict(EXTRA).get(name, "")
        out.append((name, meta.get("version", ""), meta.get("license", ""), note, f))
    return out


def spdx(text: str) -> str:
    """A label for the summary table, from the license text itself."""
    t = " ".join(text.split())
    if "Apache License" in t and "Version 2.0" in t:
        return "Apache-2.0" + (" and MIT" if "Permission is hereby granted" in t else "")
    if "Permission is hereby granted, free of charge" in t:
        return "MIT"
    if "Permission to use, copy, modify, and/or distribute" in t:
        return "ISC"
    if "Redistribution and use in source and binary forms" in t:
        return "BSD-3-Clause" if "Neither the name" in t or "names of its contributors" in t else "BSD-2-Clause"
    return "see text"


def notice_file(d: Path) -> Path | None:
    for n in ("NOTICE", "NOTICE.md", "NOTICE.txt"):
        if (d / n).is_file():
            return d / n
    return None


def fence(text: str) -> str:
    return "```text\n" + text.strip().replace("```", "'''") + "\n```\n"


def main():
    goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
    gover = subprocess.check_output(["go", "env", "GOVERSION"], text=True).strip()
    gomods = go_modules()
    npms = npm_packages()

    lines = [
        "# Third-party notices",
        "",
        "THESEUS is MIT-licensed (see [LICENSE](LICENSE)). The binary it builds also",
        "contains the third-party software below, each under its own license, which",
        "is reproduced in full. These licenses apply to those components, not the",
        "MIT license. The same text is compiled into the binary: `theseus -licenses`.",
        "The container image's base (distroless static) carries its own package",
        "copyright files under /usr/share/doc. Generated by",
        "`scripts/third_party_notices.py`; do not edit by hand.",
        "",
        "## Summary",
        "",
        "| Component | Version | License | Where |",
        "|---|---|---|---|",
        "| Go standard library and runtime | toolchain that built the binary (text below from " + gover + ") | BSD-3-Clause | compiled into the binary |",
    ]
    for path, ver, f in gomods:
        lines.append(f"| `{path}` | {ver} | {spdx(f.read_text(encoding='utf-8', errors='replace'))} | compiled into the binary (`vendor/`) |")
    for name, ver, lic, note, _ in npms:
        lines.append(f"| `{name}` | {ver} | {lic} | {note or 'bundled into web/dist'} |")
    lines += ["", "## License texts", "", f"### Go standard library ({gover})", "", fence((goroot / "LICENSE").read_text(encoding="utf-8"))]
    for path, ver, f in gomods:
        lines += [f"### {path} {ver}", "", fence(f.read_text(encoding="utf-8", errors="replace"))]
        # Further license files the module ships (sqlite's own, musl-derived
        # code in libc, mmap-go in memory, ...) and any Apache NOTICE.
        extra = sorted(x for x in f.parent.iterdir() if x.is_file() and x != f
                       and x.name.upper().startswith(("LICENSE", "NOTICE")))
        for x in extra:
            lines += [f"{x.name} for {path}:", "", fence(x.read_text(encoding="utf-8", errors="replace"))]
    for name, ver, lic, _, f in npms:
        lines += [f"### {name} {ver} ({lic})", "", fence(f.read_text(encoding="utf-8", errors="replace"))]
        n = notice_file(f.parent)
        if n:
            lines += [f"NOTICE for {name}:", "", fence(n.read_text(encoding="utf-8", errors="replace"))]
    OUT.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name}: Go stdlib + {len(gomods)} Go modules + {len(npms)} npm packages")


if __name__ == "__main__":
    main()
