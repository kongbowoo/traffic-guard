#!/usr/bin/env python3
"""Audit DPDK book chapter assets and SVG files using only Python's stdlib."""
from __future__ import annotations
import re, sys, xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
BOOK = ROOT / "book"
ERRORS = []

def error(message):
    ERRORS.append(message)

def strip_code_fences(text):
    fence = chr(96)
    pattern = r"(?ms)^[ \t]*(?:" + re.escape(fence) + r"{3,}|~{3,}).*?^[ \t]*(?:" + re.escape(fence) + r"{3,}|~{3,})[ \t]*$"
    return re.sub(pattern, "", text)

def check_markdown_links():
    link_re = re.compile(r"!?\[[^\]]*\]\((<[^>]+>|[^)\s]+)(?:\s+['\"][^'\"]*['\"])?\)")
    checked = 0
    for md in sorted(BOOK.rglob("*.md")):
        text = strip_code_fences(md.read_text(encoding="utf-8"))
        for match in link_re.finditer(text):
            target = match.group(1).strip("<>")
            if not target or target.startswith(("#", "http://", "https://", "mailto:", "data:")):
                continue
            target = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not target:
                continue
            checked += 1
            if not (md.parent / target).resolve().exists():
                error(f"broken local link: {md.relative_to(ROOT)} -> {target}")
    print(f"Markdown local links checked: {checked}")

def check_svgs():
    svg_files = sorted((BOOK / "figures").rglob("*.svg"))
    if not svg_files:
        error("no SVG assets found under book/figures")
    parsed = 0
    for path in svg_files:
        rel = path.relative_to(ROOT)
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError) as exc:
            error(f"invalid SVG/XML: {rel}: {exc}")
            continue
        if root.tag.split("}")[-1] != "svg":
            error(f"wrong root element: {rel}")
        if not root.attrib.get("viewBox"):
            error(f"missing viewBox: {rel}")
        title = next((n for n in root.iter() if n.tag.split("}")[-1] == "title"), None)
        if title is None or not (title.text or "").strip():
            error(f"missing accessible SVG title: {rel}")
        if not any(n.tag.split("}")[-1] in {"text","path","rect","circle","line","polygon","polyline"} for n in root.iter()):
            error(f"SVG has no visible drawing primitives: {rel}")
        ids = [n.attrib["id"] for n in root.iter() if "id" in n.attrib]
        if len(ids) != len(set(ids)):
            error(f"duplicate SVG id: {rel}")
        parsed += 1
    print(f"SVG files parsed: {parsed}/{len(svg_files)}")

    for chapter in range(1, 49):
        folder = BOOK / "figures" / f"ch{chapter:02d}"
        zh = {p.name.removesuffix(".zh-CN.svg") for p in folder.glob("*.zh-CN.svg")} if folder.exists() else set()
        en = {p.name.removesuffix(".en.svg") for p in folder.glob("*.en.svg")} if folder.exists() else set()
        if not (zh & en):
            error(f"chapter {chapter:02d}: missing matching zh-CN/en SVG pair")
        elif zh != en:
            error(f"chapter {chapter:02d}: unmatched language figures; zh-only={sorted(zh-en)}, en-only={sorted(en-zh)}")

    for md in sorted(BOOK.glob("[0-9][0-9]-*.md")):
        text = strip_code_fences(md.read_text(encoding="utf-8"))
        for ref in re.findall(r"!\[[^\]]*\]\(([^)]+\.svg)(?:\s+[^)]*)?\)", text):
            if not (md.parent / ref.strip("<>")).resolve().is_file():
                error(f"missing referenced SVG: {md.relative_to(ROOT)} -> {ref}")

def check_chapter_inventory():
    chapters = {int(m.group(1)) for p in BOOK.glob("[0-9][0-9]-*.md") if (m := re.match(r"^(\d{2})-", p.name))}
    missing = sorted(set(range(1, 49)) - chapters)
    if missing:
        error(f"missing chapter Markdown files: {missing}")
    print(f"Chapter Markdown files: {len(chapters)}/48")

def main():
    check_chapter_inventory()
    check_markdown_links()
    check_svgs()
    for issue in ERRORS:
        print(f"ERROR: {issue}", file=sys.stderr)
    print(f"Book asset audit: {'PASS' if not ERRORS else 'FAIL'} ({len(ERRORS)} errors)")
    return 1 if ERRORS else 0

if __name__ == "__main__":
    raise SystemExit(main())
