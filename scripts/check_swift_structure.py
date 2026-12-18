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
HEADER_PATH = ROOT / "crates" / "serein-core" / "include" / "serein_core.h"
PBXPROJ_PATH = ROOT / "apps" / "ios" / "SereinChat.xcodeproj" / "project.pbxproj"

DECLARATION = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:(?:public|internal|private|fileprivate|open|final|static|class)\s+)*"
    r"(?:class|struct|enum|actor|protocol)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
TYPE_OR_EXT_BLOCK = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:(?:public|internal|private|fileprivate|open|final|static|class)\s+)*"
    r"(?:class|struct|enum|actor|protocol|extension)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{",
    re.MULTILINE,
)
MEMBER = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:(?:public|internal|private|fileprivate|open|final|static|class|override|mutating|"
    r"nonisolated(?:\(unsafe\))?|weak|unowned(?:\((?:safe|unsafe)\))?|lazy|"
    r"@discardableResult|@objc)\s+)*"
    r"(?:func|var|let|subscript)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
ENUM_CASE = re.compile(
    r"^\s*(?:indirect\s+)?case\s+([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)",
    re.MULTILINE,
)
TYPEALIAS = re.compile(
    r"^\s*(?:(?:public|internal|private|fileprivate)\s+)?typealias\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)
SHARED_CALL = re.compile(r"\b([A-Z][A-Za-z0-9_]*)\.shared\.([A-Za-z_][A-Za-z0-9_]*)")
SEREIN_TYPE_CALL = re.compile(r"\b(Serein[A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)")
FFI_CALL = re.compile(r"\b(serein_(?:core|call)_[a-z0-9_]+)\s*\(")
SYNTHESIZED_TYPE_MEMBERS = {"self", "Type", "init", "allCases", "rawValue", "shared"}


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


def extract_type_blocks(text: str):
    """Yield `(type_name, block_body)` for every type or extension block in `text`."""
    n = len(text)
    for match in TYPE_OR_EXT_BLOCK.finditer(text):
        tname = match.group(1)
        open_brace = match.end() - 1
        depth = 1
        i = open_brace + 1
        while i < n and depth > 0:
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
            i += 1
        yield tname, text[open_brace + 1 : i - 1]


def parse_c_header_arities(header_path: Path) -> dict[str, int]:
    """Return `{function_name: parameter_count}` from `serein_core.h`."""
    raw = header_path.read_text(encoding="utf-8")
    clean = re.sub(r"/\*.*?\*/", "", raw, flags=re.DOTALL)
    clean = re.sub(r"//[^\n]*", "", clean)
    funcs: dict[str, int] = {}
    for match in re.finditer(r"\b(serein_(?:core|call)_[a-z0-9_]+)\s*\(([^)]*)\)\s*;", clean):
        name = match.group(1)
        params = match.group(2).strip()
        if not params or params == "void":
            funcs[name] = 0
        else:
            funcs[name] = len([p for p in params.split(",") if p.strip()])
    return funcs


def count_call_args(text: str, open_paren_idx: int) -> int:
    """Count top-level comma-separated arguments inside `(` at `open_paren_idx`."""
    depth_p = 1
    i = open_paren_idx + 1
    n = len(text)
    while i < n and depth_p > 0:
        if text[i] == "(":
            depth_p += 1
        elif text[i] == ")":
            depth_p -= 1
            if depth_p == 0:
                break
        i += 1
    inner = text[open_paren_idx + 1 : i].strip()
    if not inner:
        return 0
    parts: list[str] = []
    cur: list[str] = []
    dp = db = dc = 0
    for ch in inner:
        if ch == "(":
            dp += 1
        elif ch == ")":
            dp -= 1
        elif ch == "[":
            db += 1
        elif ch == "]":
            db -= 1
        elif ch == "{":
            dc += 1
        elif ch == "}":
            dc -= 1
        if ch == "," and dp == 0 and db == 0 and dc == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return len(parts)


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
    all_declared_types: set[str] = set()
    c_funcs = parse_c_header_arities(HEADER_PATH) if HEADER_PATH.is_file() else {}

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
            all_declared_types.add(name)
            members.setdefault(name, set()).update(MEMBER.findall(text))
        for tname, body in extract_type_blocks(text):
            all_declared_types.add(tname)
            mset = members.setdefault(tname, set())
            mset.update(MEMBER.findall(body))
            mset.update(DECLARATION.findall(body))
            mset.update(TYPEALIAS.findall(body))
            for case_group in ENUM_CASE.findall(body):
                for raw_case in case_group.split(","):
                    cname = raw_case.strip().split("(")[0].split("=")[0].strip()
                    if cname:
                        mset.add(cname)

    # A `Foo.shared.member` call must resolve to a member `Foo` actually declares. This is the
    # check that would have caught the router's missing sign-in entry point before wiring it.
    # Likewise, `SereinFoo.member` static/enum/nested-type access must resolve on `SereinFoo`,
    # and every `serein_core_*` / `serein_call_*` FFI call must match `serein_core.h`.
    for path in files:
        text = strip_noise(path.read_text(encoding="utf-8"))
        for type_name, member in SHARED_CALL.findall(text):
            if type_name not in types:
                continue  # a framework type such as FileManager; not ours to check
            if member not in members.get(type_name, set()):
                problems.append(
                    f"{path.name}: {type_name}.shared.{member} is not declared in {types[type_name].name}"
                )
        for type_name, member in SEREIN_TYPE_CALL.findall(text):
            if type_name not in all_declared_types or member in SYNTHESIZED_TYPE_MEMBERS:
                continue
            if member not in members.get(type_name, set()):
                owner = types.get(type_name, path).name
                problems.append(
                    f"{path.name}: {type_name}.{member} is not declared in {owner}"
                )
        if c_funcs:
            for match in FFI_CALL.finditer(text):
                fn = match.group(1)
                argc = count_call_args(text, match.end() - 1)
                expected = c_funcs.get(fn)
                if expected is None:
                    problems.append(f"{path.name}: C FFI function '{fn}' is not declared in serein_core.h")
                elif argc != expected:
                    problems.append(
                        f"{path.name}: C FFI call '{fn}' passes {argc} argument(s), serein_core.h expects {expected}"
                    )

    if PBXPROJ_PATH.is_file():
        pbx = PBXPROJ_PATH.read_text(encoding="utf-8")
        for path in files:
            if path.name not in pbx or f"{path.name} in Sources" not in pbx:
                problems.append(
                    f"{path.name}: missing from Xcode project sources in {PBXPROJ_PATH.name}"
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
            "C FFI arity, Xcode sources, and every Owner.shared.member / SereinType.member call resolves."
        )
        print(
            "Not checked: types, protocol conformance, actor isolation. That needs xcodebuild."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
