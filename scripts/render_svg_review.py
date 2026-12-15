#!/usr/bin/env python3
"""Render bilingual chapter SVGs and build paired visual-review contact sheets."""
from pathlib import Path
import subprocess
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FIG = ROOT / "book" / "figures"
OUT = ROOT / "build" / "svg-review"
OUT.mkdir(parents=True, exist_ok=True)
FONT_CANDIDATES = [
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
]
font_path = next((p for p in FONT_CANDIDATES if Path(p).exists()), None)
font = ImageFont.truetype(font_path, 18) if font_path else ImageFont.load_default()
small = ImageFont.truetype(font_path, 14) if font_path else ImageFont.load_default()

def render(path: Path, target: Path) -> Image.Image:
    subprocess.run(["rsvg-convert", "--width", "600", "--output", str(target), str(path)], check=True)
    im = Image.open(target).convert("RGB")
    im.thumbnail((360, 220))
    canvas = Image.new("RGB", (380, 250), "white")
    canvas.paste(im, ((380-im.width)//2, 24+(220-im.height)//2))
    return canvas

pairs = []
for chapter in range(1, 49):
    folder = FIG / f"ch{chapter:02d}"
    zh = folder / f"fig-{chapter:02d}-01.zh-CN.svg"
    en = folder / f"fig-{chapter:02d}-01.en.svg"
    if not zh.is_file() or not en.is_file():
        raise SystemExit(f"missing bilingual primary figure for chapter {chapter:02d}")
    zimg = render(zh, OUT / f"ch{chapter:02d}-zh.png")
    eimg = render(en, OUT / f"ch{chapter:02d}-en.png")
    pair = Image.new("RGB", (780, 280), "#f2f4f7")
    pair.paste(zimg, (0, 28))
    pair.paste(eimg, (390, 28))
    draw = ImageDraw.Draw(pair)
    draw.text((12, 5), f"CHAPTER {chapter:02d}", fill="#172b40", font=font)
    draw.text((12, 258), "ZH-CN", fill="#334155", font=small)
    draw.text((402, 258), "EN", fill="#334155", font=small)
    pairs.append(pair)

for group in range(4):
    selected = pairs[group*12:(group+1)*12]
    sheet = Image.new("RGB", (2340, 840), "#dfe5eb")
    for idx, pair in enumerate(selected):
        x = (idx % 3) * 780
        y = (idx // 3) * 280
        sheet.paste(pair, (x, y))
    sheet.save(OUT / f"contact-sheet-ch{group*12+1:02d}-{group*12+12:02d}.jpg", quality=92)

# Render every supplemental SVG too; the first chapter contains a second figure pair.
supplemental = []
for svg in sorted(FIG.rglob("*.svg")):
    if svg.name.endswith(".en.svg") or svg.name.endswith(".zh-CN.svg"):
        if svg.name.endswith("-01.en.svg") or svg.name.endswith("-01.zh-CN.svg"):
            continue
        lang = "zh" if svg.name.endswith(".zh-CN.svg") else "en"
        png = OUT / f"{svg.stem}.png"
        im = render(svg, png)
        supplemental.append((svg.name, lang, im))
if supplemental:
    sheet = Image.new("RGB", (780, 280 * len(supplemental)), "#dfe5eb")
    draw = ImageDraw.Draw(sheet)
    for idx, (name, lang, im) in enumerate(supplemental):
        sheet.paste(im, (0, idx * 280 + 28))
        draw.text((12, idx * 280 + 5), f"{name} [{lang}]", fill="#172b40", font=font)
    sheet.save(OUT / "contact-sheet-supplemental.jpg", quality=92)

print(f"Rendered {96 + len(supplemental)} SVGs and created 4 chapter sheets plus supplemental sheet in {OUT}")
