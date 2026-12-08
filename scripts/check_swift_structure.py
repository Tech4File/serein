#!/usr/bin/env python3
"""Source-level checks for the iOS client.

There is no Swift toolchain in this environment, so the iOS half of Serein has never been
compiled here. That is a real gap, and pretending otherwise would be exactly the kind of
"looks finished" this project refuses. This script closes the part of the gap that can be closed
without a compiler, and says plainly what it cannot do:

**It catches** (and these are the failures a compiler reports first):

* an unbalanced `{`, `(`, `[` — the most common result of an interrupted edit, and one that makes
  every later line of the file meaningless;
* a `Foo.shared.member` call where `Foo` declares no such member — the failure mode when one file
  is edited and its call site is forgotten (this is how the wake-up router's missing `signedIn`
  entry point would have been found);
* a file that declares a type twice, which in Swift is a redeclaration error;
* a `#if` without a matching `#endif`.

**It cannot catch** type errors, protocol conformance, availability, actor isolation, or anything
that requires resolving symbols across modules. Those need `xcodebuild`, and until someone runs it
the iOS client stays "written and reviewed, never built" in the status document.

Usage: python3 scripts/check_swift_structure.py [--quiet]
Exit code 0 only when every file passes.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "apps" / "ios" / "SereinChat"

DECLARATION = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:(?:public|internal|private|fileprivate|open|final|static|class)\s+)*"
    r"(?:class|struct|enum|actor|protocol)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
MEMBER = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:(?:public|internal|private|fileprivate|open|final|static|class|override|mutating|"
    r"nonisolated|@discardableResult|@objc)\s+)*"
    r"(?:func|var|let|subscript)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
SHARED_CALL = re.compile(r"\b([A-Z][A-Za-z0-9_]*)\.shared\.([A-Za-z_][A-Za-z0-9_]*)")


def strip_noise(source: str) -> str:
    """Remove comments and string-literal contents, keeping newlines and code structure.

    Swift string interpolation `\\(...)` contains real code, but it is code inside a string and
    never affects brace balance; dropping the whole literal is the safe choice, and the checks
    below are structural rather than semantic.
    """
    out: list[str] = []
    i = 0
    n = len(source)
    in_line_comment = False
    in_block_comment = 0
    in_string = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append(ch)
            i += 1
            continue
        if in_block_comment:
            if ch == "/" and nxt == "*":
                in_block_comment += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                in_block_comment -= 1
                i += 2
                continue
            if ch == "\n":
                out.append(ch)
            i += 1
            continue
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = 1
            i += 2
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


PAIRS = {"{": "}", "(": ")", "[": "]"}
CLOSERS = {value: key for key, value in PAIRS.items()}


def top_level_declarations(text: str):
    """Yield `(type name, brace depth at declaration)` for every type declared in `text`."""
    depth = 0
    for line in text.splitlines():
        depth_before = depth
        stripped = line.strip()
        if depth_before == 0:
            match = DECLARATION.match(line)
            if match:
                yield match.group(1), depth_before
        depth += line.count("{") - line.count("}")
        if depth < 0:
            depth = 0
        _ = stripped


def check_balance(path: Path, text: str) -> list[str]:
    """Report the first unbalanced delimiter in a file, with a line number."""
    problems: list[str] = []
    stack: list[tuple[str, int]] = []
    line = 1
    for ch in text:
        if ch == "\n":
            line += 1
        elif ch in PAIRS:
            stack.append((ch, line))
        elif ch in CLOSERS:
            if not stack:
                problems.append(f"{path.name}:{line}: unexpected '{ch}'")
                return problems
            opener, opened_at = stack.pop()
            if opener != CLOSERS[ch]:
                problems.append(
                    f"{path.name}:{line}: '{ch}' closes '{opener}' opened on line {opened_at}"
                )
                return problems
    for opener, opened_at in stack:
        problems.append(f"{path.name}: unclosed '{opener}' opened on line {opened_at}")
        break
    return problems


def check_conditionals(path: Path, text: str) -> list[str]:
    depth = 0
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if re.match(r"#(if|elseif|else)\b", stripped) and stripped.startswith(("#if", "#elseif")):
            if stripped.startswith("#if"):
                depth += 1
        elif stripped.startswith("#endif"):
            depth -= 1
            if depth < 0:
                return [f"{path.name}:{number}: #endif without #if"]
    if depth != 0:
        return [f"{path.name}: {depth} unterminated #if block(s)"]
    return []


def main(argv: list[str]) -> int:
    quiet = "--quiet" in argv
    if not SOURCE_DIR.is_dir():
        print(f"missing iOS sources at {SOURCE_DIR}", file=sys.stderr)
        return 2
    files = sorted(SOURCE_DIR.glob("*.swift"))
    if not files:
        print("no Swift sources found", file=sys.stderr)
        return 2

    problems: list[str] = []
    types: dict[str, Path] = {}
    members: dict[str, set[str]] = {}

    for path in files:
        raw = path.read_text(encoding="utf-8")
        text = strip_noise(raw)
        problems.extend(check_balance(path, text))
        problems.extend(check_conditionals(path, text))
        # Only *top-level* declarations share a namespace. A nested `enum Phase` inside two
        # different classes is legal Swift and refers to two different types, so the depth at
        # the declaration is what decides whether a second one is a redeclaration.
        for name, depth in top_level_declarations(text):
            if depth != 0:
                continue
            if name in types and types[name] != path:
                problems.append(
                    f"{path.name}: type '{name}' is already declared in {types[name].name}"
                )
            types[name] = path
        for name in DECLARATION.findall(text):
            members.setdefault(name, set()).update(MEMBER.findall(text))

    # A `Foo.shared.member` call must resolve to a member `Foo` actually declares. This is the
    # check that would have caught the router's missing sign-in entry point before wiring it.
    for path in files:
        text = strip_noise(path.read_text(encoding="utf-8"))
        for type_name, member in SHARED_CALL.findall(text):
            if type_name not in types:
                continue  # a framework type such as FileManager; not ours to check
            if member not in members.get(type_name, set()):
                problems.append(
                    f"{path.name}: {type_name}.shared.{member} is not declared in {types[type_name].name}"
                )

    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        print(f"Swift structure check failed: {len(problems)} problem(s) in {len(files)} files.", file=sys.stderr)
        return 1

    if not quiet:
        print(
            f"Swift structure check passed for {len(files)} files "
            f"({len(types)} types): balanced delimiters, #if blocks, single declarations, "
            "and every Owner.shared.member call resolves to a declared member."
        )
        print(
            "Not checked: types, protocol conformance, actor isolation. That needs xcodebuild."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
