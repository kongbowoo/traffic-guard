#!/usr/bin/env python3
"""Static quality gates for the DPDK book's C examples and SVG figures."""
from __future__ import annotations

import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
BOOK = ROOT / "book"
FIGURES = BOOK / "figures"
ERRORS: list[str] = []
WARNINGS: list[str] = []


def error(message: str) -> None:
    ERRORS.append(message)


def local_target(markdown: Path, target: str) -> None:
    target = target.strip().strip("<>")
    if not target or target.startswith(("#", "http://", "https://", "mailto:", "data:")):
        return
    target = target.split("#", 1)[0].split("?", 1)[0]
    if not target:
        return
    candidate = (markdown.parent / PurePosixPath(target)).resolve()
    if not candidate.exists():
        error(f"{markdown.relative_to(ROOT)}: broken local link -> {target}")


def check_markdown_links() -> None:
    link_re = re.compile(r"!?(?:\[[^\]]*\])\(([^)\s]+)(?:\s+[^)]*)?\)")
    markdown_files = sorted(BOOK.rglob("*.md"))
    for md in markdown_files:
        text = md.read_text(encoding="utf-8")
        # Ignore fenced code blocks: commands and examples are not Markdown links.
        text = re.sub(r"(?ms)^(`{3,}|~{3,}).*?^\1\s*$", "", text)
        for match in link_re.finditer(text):
            local_target(md, match.group(1))
    print(f"Markdown files checked: {len(markdown_files)}")


def check_svg() -> None:
    files = sorted(FIGURES.rglob("*.svg"))
    if not files:
        error("No SVG files found under book/figures")
        return

    chapter_primary: dict[tuple[str, str], Path] = {}
    ns = "{http://www.w3.org/2000/svg}"
    forbidden = {"script", "foreignObject", "iframe", "object", "embed"}
    for svg in files:
        rel = svg.relative_to(ROOT)
        if svg.stat().st_size > 1_000_000:
            error(f"{rel}: SVG exceeds 1 MB")
        try:
            root = ET.parse(svg).getroot()
        except (ET.ParseError, OSError) as exc:
            error(f"{rel}: invalid XML: {exc}")
            continue

        if root.tag != ns + "svg":
            error(f"{rel}: root element is not SVG namespace <svg>")
        viewbox = root.attrib.get("viewBox")
        if not viewbox:
            error(f"{rel}: missing viewBox")
        else:
            try:
                values = [float(v) for v in re.split(r"[ ,]+", viewbox.strip())]
                if len(values) != 4 or values[2] <= 0 or values[3] <= 0:
                    raise ValueError("viewBox must contain four values and positive dimensions")
            except ValueError as exc:
                error(f"{rel}: invalid viewBox ({exc})")

        elements = list(root.iter())
        local_names = [e.tag.rsplit("}", 1)[-1] for e in elements]
        if not any(e.tag == ns + "title" and (e.text or "").strip() for e in elements):
            error(f"{rel}: missing non-empty <title>")
        if not any(name == "text" and "".join(e.itertext()).strip()
                   for e, name in zip(elements, local_names)):
            error(f"{rel}: no visible text elements")

        ids: set[str] = set()
        for element in elements:
            name = element.tag.rsplit("}", 1)[-1]
            if name in forbidden:
                error(f"{rel}: forbidden SVG element <{name}>")
            element_id = element.attrib.get("id")
            if element_id:
                if element_id in ids:
                    error(f"{rel}: duplicate id '{element_id}'")
                ids.add(element_id)
            for attr, value in element.attrib.items():
                attr_name = attr.rsplit("}", 1)[-1].lower()
                if attr_name.startswith("on"):
                    error(f"{rel}: event-handler attribute '{attr_name}'")
                if attr_name in {"href", "src"} and value and not value.startswith("#"):
                    error(f"{rel}: external or embedded resource reference '{value[:100]}'")
                if "url(http:" in value.lower() or "url(https:" in value.lower():
                    error(f"{rel}: external CSS resource reference")
        for element in elements:
            if element.tag == ns + "text" and not "".join(element.itertext()).strip():
                error(f"{rel}: empty text element")

        match = re.search(r"fig-(\d{2})-01\.(en|zh-CN)\.svg$", svg.name)
        if match:
            chapter_primary[(match.group(1), match.group(2))] = svg

        if shutil_which("rsvg-convert"):
            out = Path("/tmp") / (re.sub(r"[^A-Za-z0-9_.-]", "_", str(rel)) + ".png")
            try:
                subprocess.run(
                    ["rsvg-convert", "--width", "960", "--output", str(out), str(svg)],
                    check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
            except subprocess.CalledProcessError as exc:
                error(f"{rel}: SVG render failed: {exc.stderr.strip()[:300]}")
            finally:
                out.unlink(missing_ok=True)

    for number in range(1, 49):
        chapter = f"{number:02d}"
        for language in ("zh-CN", "en"):
            if (chapter, language) not in chapter_primary:
                error(f"chapter {chapter}: missing primary {language} SVG (fig-{chapter}-01.{language}.svg)")

    for md in BOOK.glob("[0-9][0-9]-*.md"):
        match = re.match(r"([0-9]{2})-", md.name)
        if not match:
            continue
        chapter = match.group(1)
        language = "en" if md.name.endswith(".en.md") else "zh-CN"
        expected = f"figures/ch{chapter}/fig-{chapter}-01.{language}.svg"
        if expected not in md.read_text(encoding="utf-8"):
            error(f"{md.relative_to(ROOT)}: missing embedded primary {language} chapter SVG")

    print(f"SVG files parsed: {len(files)}")
    print(f"Primary chapter SVG pairs checked: {len(chapter_primary)}")


def shutil_which(command: str) -> str | None:
    from shutil import which
    return which(command)


def check_markdown_code_blocks() -> None:
    markdown_files = sorted(BOOK.rglob("*.md"))
    fence_re = re.compile(r"(?ms)^(`{3,}|~{3,})([A-Za-z0-9_+-]*)[^\n]*\n(.*?)^\1\s*$")
    for md in markdown_files:
        text = md.read_text(encoding="utf-8")
        blocks = list(fence_re.finditer(text))
        for block in blocks:
            language = block.group(2).lower()
            body = block.group(3)
            if language in {"bash", "sh", "shell"}:
                for line_number, line in enumerate(body.splitlines(), 1):
                    if re.search(r"\\\\\s*$", line):
                        error(f"{md.relative_to(ROOT)}: shell code block has a double-backslash line continuation near block line {line_number}")
            if language in {"c", "h", "cpp"} and re.search(r'"(?:[^"\\\\]|\\\\.)*\\\\\\\\n', body):
                error(f"{md.relative_to(ROOT)}: C code block contains a double-escaped newline")
        # An odd number of standalone fence openers usually means a malformed block.
        fence_lines = [line for line in text.splitlines() if re.match(r"^`{3,}|^~{3,}", line)]
        if len(fence_lines) % 2:
            error(f"{md.relative_to(ROOT)}: unbalanced fenced code block delimiters")
    print(f"Markdown code blocks checked: {len(markdown_files)}")


def check_c_examples() -> None:
    examples = sorted((BOOK / "examples").glob("*.c"))
    if len(examples) != 9:
        error(f"Expected 9 C teaching examples, found {len(examples)}")
    for source in examples:
        text = source.read_text(encoding="utf-8")
        # Two backslashes followed by n in a C string print a literal \\n,
        # rather than a newline; this has repeatedly appeared in generated examples.
        if re.search(r'"(?:[^"\\\\]|\\\\.)*\\\\\\\\n', text):
            error(f"{source.relative_to(ROOT)}: suspicious double-escaped newline in C string")
        if "\x00" in text:
            error(f"{source.relative_to(ROOT)}: NUL byte in source")
    print(f"C teaching examples inspected: {len(examples)}")


def main() -> int:
    check_markdown_links()
    check_markdown_code_blocks()
    check_svg()
    check_c_examples()
    for warning in WARNINGS:
        print(f"WARNING: {warning}")
    for issue in ERRORS:
        print(f"ERROR: {issue}")
    print(f"Quality gate: {len(ERRORS)} error(s), {len(WARNINGS)} warning(s)")
    return 1 if ERRORS else 0


if __name__ == "__main__":
    raise SystemExit(main())
