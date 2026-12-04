#!/usr/bin/env python3
"""Which language runtimes and server images a repository declares, and which are affected.

    python3 runtime_watch.py <repo_dir> <advisories.json> <out.json>

Runs inside the sandbox, against a checkout, with no network. Standard library only and
no imports from the product: this file is copied into the image on its own.

It reads the files that pin a runtime — ``FROM`` lines, compose ``image:`` values,
version files, ``go.mod``'s ``go`` line and literal ``actions/setup-*`` versions — and
never executes or imports anything it reads. A version is *exact* only when it names one
release (``8.3.11``); a floating tag (``8.3``, ``lts``, ``latest``), a build argument or a
digest is recorded as written and matched against nothing, because the version that
actually runs depends on when the image was built.

Exits 0 unless the output cannot be written. A missing or empty advisory file is not an
error: ``available`` is false, ``findings`` is empty, and ``runtimes`` is still written,
because "what is declared" does not depend on the advisory data.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sys
from typing import Any

#: Bumped when the output shape or the matching rules change, so a recorded result can
#: be told apart from one this file would produce today.
VERSION = "1"

MAX_FILES = 2000
MAX_FILE_BYTES = 256 * 1024

#: Directories that hold installed or generated files, not declarations. The canary
#: directory is deliberately *not* here: its Dockerfile proves this script and its
#: advisory file are loaded.
SKIP_DIRS = frozenset({"node_modules", "vendor", ".git", "dist", "build"})

#: Image name (registry and ``library/`` removed) → runtime.
IMAGES = {
    "php": "php",
    "node": "node",
    "python": "python",
    "ruby": "ruby",
    "golang": "go",
    "eclipse-temurin": "java",
    "openjdk": "java",
    "amazoncorretto": "java",
    "mcr.microsoft.com/dotnet/aspnet": "dotnet",
    "mcr.microsoft.com/dotnet/runtime": "dotnet",
    "mcr.microsoft.com/dotnet/sdk": "dotnet",
    "nginx": "nginx",
    "httpd": "httpd",
    "postgres": "postgres",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "redis": "redis",
    "mongo": "mongodb",
}

#: Version file basename → runtime.
VERSION_FILES = {
    ".php-version": "php",
    ".nvmrc": "node",
    ".node-version": "node",
    ".python-version": "python",
    "runtime.txt": "python",
    ".ruby-version": "ruby",
    ".java-version": "java",
}

#: ``.tool-versions`` first word → runtime.
TOOL_VERSIONS = {
    "php": "php",
    "nodejs": "node",
    "python": "python",
    "ruby": "ruby",
    "golang": "go",
    "java": "java",
    "dotnet": "dotnet",
}

#: Workflow action → (runtime, the ``with:`` key holding its version).
SETUP_ACTIONS = {
    "actions/setup-node": ("node", "node-version"),
    "actions/setup-python": ("python", "python-version"),
    "actions/setup-go": ("go", "go-version"),
    "actions/setup-java": ("java", "java-version"),
    "actions/setup-dotnet": ("dotnet", "dotnet-version"),
    "ruby/setup-ruby": ("ruby", "ruby-version"),
    "shivammathur/setup-php": ("php", "php-version"),
}

#: Runtimes whose releases are named with two numbers. PostgreSQL 16.2 is one release,
#: not a floating line, and calling it inexact would ask a person to check something
#: that is already pinned.
TWO_PART_RELEASES = frozenset({"postgres"})

_FROM = re.compile(r"^\s*FROM\s+(.*)$", re.IGNORECASE)
_COMPOSE = re.compile(r"^(?:docker-)?compose.*\.ya?ml$")
_IMAGE_LINE = re.compile(r"^\s*-?\s*image:\s*[\"']?([^\"'\s#]+)")
_GO_LINE = re.compile(r"^\s*go\s+(\S+)\s*$")
_USES = re.compile(r"^(\s*)-?\s*uses:\s*[\"']?([^@\"'\s]+)@?")
_VARIABLE = re.compile(r"\$\{|\$[A-Za-z_]")


# -- versions ----------------------------------------------------------------


def exactness(runtime: str, written: str | None) -> tuple[str | None, bool]:
    """``(version, exact)`` for what was written.

    Drops a leading ``v`` and any suffix starting with ``-`` (``8.3.11-apache``). Exact
    means three numeric parts (two for :data:`TWO_PART_RELEASES`). Anything else is kept
    as written and marked inexact.
    """
    if written is None or written == "":
        return None, False
    if _VARIABLE.search(written):
        return written, False
    core = written[1:] if written[:1] in {"v", "V"} else written
    core = core.split("-", 1)[0]
    parts = core.split(".")
    wanted = 2 if runtime in TWO_PART_RELEASES else 3
    if len(parts) == wanted and all(part.isdigit() for part in parts):
        return core, True
    return written, False


def _numbers(version: str | None) -> tuple[int, ...] | None:
    """Dotted numeric parts, reading each part's leading digits; ``None`` if none."""
    if version is None:
        return None
    text = version.strip()
    if text[:1] in {"v", "V"}:
        text = text[1:]
    out: list[int] = []
    for part in text.split("."):
        digits = re.match(r"\d+", part)
        if digits is None:
            break
        out.append(int(digits.group(0)))
    return tuple(out) if out else None


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a = left + (0,) * (width - len(left))
    b = right + (0,) * (width - len(right))
    return (a > b) - (a < b)


def affected(version: str, ranges: list[dict[str, Any]]) -> bool:
    """Whether ``version`` falls in any range: introduced ≤ v < fixed, v ≤ last_affected."""
    current = _numbers(version)
    if current is None:
        return False
    for window in ranges:
        if not isinstance(window, dict):
            continue
        introduced = _numbers(window.get("introduced")) or (0,)
        fixed = _numbers(window.get("fixed"))
        last = _numbers(window.get("last_affected"))
        if window.get("fixed") is not None and fixed is None:
            continue
        if window.get("last_affected") is not None and last is None:
            continue
        if _compare(current, introduced) < 0:
            continue
        if fixed is not None and _compare(current, fixed) >= 0:
            continue
        if last is not None and _compare(current, last) > 0:
            continue
        return True
    return False


# -- reading -----------------------------------------------------------------


def _image_runtime(reference: str) -> tuple[str, str | None, bool] | None:
    """``(runtime, version, exact)`` for an image reference, or ``None`` if not ours."""
    reference = reference.strip()
    if not reference or _VARIABLE.match(reference):
        return None
    # A digest pins bytes, not a release name we can compare, so it is dropped here and
    # the reference reads as untagged unless a tag was written too.
    name = reference.split("@", 1)[0]
    tag: str | None = None
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if name.startswith(prefix):
            name = name[len(prefix) :]
    if name.startswith("library/"):
        name = name[len("library/") :]
    runtime = IMAGES.get(name.lower())
    if runtime is None:
        return None
    if tag is None:
        # Digest-only, or no tag at all (``latest``): which release runs is not written.
        return runtime, None, False
    version, exact = exactness(runtime, tag)
    return runtime, version, exact


def _dockerfile(text: str) -> list[tuple[int, str, str, str | None, bool]]:
    """``(line, declared, runtime, version, exact)`` per ``FROM`` naming one of ours."""
    found: list[tuple[int, str, str, str | None, bool]] = []
    stages: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        match = _FROM.match(line)
        if match is None:
            continue
        words = [word for word in match.group(1).split() if not word.startswith("--")]
        if not words:
            continue
        reference = words[0]
        named_stage = reference.lower() == "scratch" or reference.lower() in stages
        if len(words) >= 3 and words[1].lower() == "as":
            stages.add(words[2].lower())
        if named_stage:
            continue
        resolved = _image_runtime(reference)
        if resolved is not None:
            found.append((number, reference, *resolved))
    return found


def _compose(text: str) -> list[tuple[int, str, str, str | None, bool]]:
    found: list[tuple[int, str, str, str | None, bool]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        match = _IMAGE_LINE.match(line)
        if match is None:
            continue
        resolved = _image_runtime(match.group(1))
        if resolved is not None:
            found.append((number, match.group(1), *resolved))
    return found


def _first_line(text: str) -> tuple[int, str] | None:
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("#", 1)[0].strip()
        if stripped:
            return number, stripped
    return None


def _version_file(basename: str, text: str) -> list[tuple[int, str, str, str | None, bool]]:
    runtime = VERSION_FILES[basename]
    first = _first_line(text)
    if first is None:
        return []
    number, written = first
    if basename == "runtime.txt":
        written = written.removeprefix("python-")
    version, exact = exactness(runtime, written)
    return [(number, f"{basename}: {written}", runtime, version, exact)]


def _tool_versions(text: str) -> list[tuple[int, str, str, str | None, bool]]:
    found: list[tuple[int, str, str, str | None, bool]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        words = line.split("#", 1)[0].split()
        if len(words) < 2 or words[0] not in TOOL_VERSIONS:
            continue
        runtime = TOOL_VERSIONS[words[0]]
        version, exact = exactness(runtime, words[1])
        found.append((number, f".tool-versions: {words[0]} {words[1]}", runtime, version, exact))
    return found


def _global_json(text: str) -> list[tuple[int, str, str, str | None, bool]]:
    try:
        document = json.loads(text)
    except ValueError:
        return []
    sdk = document.get("sdk") if isinstance(document, dict) else None
    written = sdk.get("version") if isinstance(sdk, dict) else None
    if not isinstance(written, str):
        return []
    line = next((n for n, row in enumerate(text.splitlines(), start=1) if '"version"' in row), 1)
    version, exact = exactness("dotnet", written)
    return [(line, f"global.json: {written}", "dotnet", version, exact)]


def _go_mod(text: str) -> list[tuple[int, str, str, str | None, bool]]:
    for number, line in enumerate(text.splitlines(), start=1):
        match = _GO_LINE.match(line)
        if match is not None:
            version, exact = exactness("go", match.group(1))
            return [(number, f"go.mod: go {match.group(1)}", "go", version, exact)]
    return []


def _workflow(text: str) -> list[tuple[int, str, str, str | None, bool]]:
    """Literal versions passed to a setup action; an expression is not a version."""
    found: list[tuple[int, str, str, str | None, bool]] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = _USES.match(line)
        if match is None or match.group(2) not in SETUP_ACTIONS:
            continue
        runtime, key = SETUP_ACTIONS[match.group(2)]
        indent = len(match.group(1))
        for offset in range(index + 1, min(index + 40, len(lines))):
            row = lines[offset]
            if row.strip() and len(row) - len(row.lstrip()) <= indent:
                break
            stripped = row.strip()
            if not stripped.startswith(f"{key}:"):
                continue
            value = stripped.split(":", 1)[1].split("#", 1)[0].strip().strip("\"'")
            if not value or "${{" in value or value.startswith("["):
                break
            version, exact = exactness(runtime, value)
            found.append((offset + 1, f"{match.group(2)} {key}: {value}", runtime, version, exact))
            break
    return found


def _reader(relative: str) -> Any:
    """The parser for a path, or ``None`` when the file declares no runtime."""
    basename = relative.rsplit("/", 1)[-1]
    lowered = basename.lower()
    if (
        lowered == "dockerfile"
        or lowered.startswith("dockerfile.")
        or lowered.endswith(".dockerfile")
    ):
        return _dockerfile
    if _COMPOSE.match(lowered):
        return _compose
    if re.match(r"^\.github/workflows/[^/]+\.ya?ml$", relative.lower()):
        return _workflow
    if lowered in VERSION_FILES:
        return lambda text: _version_file(lowered, text)
    if lowered == ".tool-versions":
        return _tool_versions
    if lowered == "global.json":
        return _global_json
    if lowered == "go.mod":
        return _go_mod
    return None


def declared(repo: str) -> list[dict[str, Any]]:
    """Every runtime the checkout pins, one row per place it is written."""
    rows: list[dict[str, Any]] = []
    seen = 0
    for directory, subdirectories, files in os.walk(repo, followlinks=False):
        subdirectories[:] = sorted(d for d in subdirectories if d not in SKIP_DIRS)
        for name in sorted(files):
            if seen >= MAX_FILES:
                return rows
            path = os.path.join(directory, name)
            relative = os.path.relpath(path, repo).replace(os.sep, "/")
            parse = _reader(relative)
            if parse is None or os.path.islink(path) or not os.path.isfile(path):
                continue
            seen += 1
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    text = handle.read(MAX_FILE_BYTES)
            except OSError:
                continue
            for line, written, runtime, version, exact in parse(text):
                rows.append(
                    {
                        "path": relative,
                        "line": line,
                        "runtime": runtime,
                        "version": version,
                        "exact": exact,
                        "declared": written[:300],
                    }
                )
    return rows


# -- matching ----------------------------------------------------------------


def _load_advisories(path: str) -> tuple[dict[str, Any], str | None]:
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return {}, None
    if not isinstance(document, dict):
        return {}, None
    products = document.get("products")
    generated = document.get("generated_at")
    return (products if isinstance(products, dict) else {}), (
        generated if isinstance(generated, str) else None
    )


def _fixed_for(runtime: str, version: str, matched: list[dict[str, Any]]) -> str | None:
    """The highest ``fixed`` among matched CVEs on the version's own release line.

    The line is the first two parts (``8.3`` for ``8.3.11``), or the first part for a
    runtime whose releases have two (PostgreSQL ``16`` for ``16.1``).
    """
    current = _numbers(version) or ()
    width = 1 if runtime in TWO_PART_RELEASES else 2
    best: tuple[tuple[int, ...], str] | None = None
    for advisory in matched:
        for window in advisory.get("ranges") or []:
            fixed = window.get("fixed") if isinstance(window, dict) else None
            numbers = _numbers(fixed) if isinstance(fixed, str) else None
            if numbers is None or numbers[:width] != current[:width]:
                continue
            if _compare(numbers, current) <= 0:
                continue
            if best is None or _compare(numbers, best[0]) > 0:
                best = (numbers, str(fixed))
    return best[1] if best else None


def findings(runtimes: list[dict[str, Any]], products: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for row in runtimes:
        if not row["exact"] or row["version"] is None:
            continue
        key = (row["path"], row["runtime"], row["version"])
        if key in seen:
            continue
        advisories = products.get(row["runtime"])
        if not isinstance(advisories, list):
            continue
        matched = [
            advisory
            for advisory in advisories
            if isinstance(advisory, dict)
            and isinstance(advisory.get("cve"), str)
            and affected(row["version"], advisory.get("ranges") or [])
        ]
        if not matched:
            continue
        seen.add(key)
        out.append(
            {
                "path": row["path"],
                "line": row["line"],
                "runtime": row["runtime"],
                "version": row["version"],
                "declared": row["declared"],
                "cves": [
                    {
                        "cve": advisory["cve"],
                        "severity": advisory.get("severity"),
                        "cvss": advisory.get("cvss"),
                        "kev": bool(advisory.get("kev")),
                    }
                    for advisory in matched
                ],
                "fixed_version": _fixed_for(row["runtime"], row["version"], matched),
            }
        )
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        sys.stderr.write("usage: runtime_watch.py <repo> <advisories.json> <out.json>\n")
        return 2
    repo, advisories_path, out = argv[1], argv[2], argv[3]
    runtimes = declared(repo)
    products, generated = _load_advisories(advisories_path)
    available = bool(products)
    document = {
        "version": VERSION,
        "available": available,
        "generated_at": generated,
        "read_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runtimes": runtimes,
        "findings": findings(runtimes, products) if available else [],
    }
    try:
        with open(out, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=1)
    except OSError as error:
        sys.stderr.write(f"could not write {out}: {error}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
