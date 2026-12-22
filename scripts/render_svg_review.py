#!/usr/bin/env python3
"""Build visual review sheets for Chinese chapter figures."""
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

def render(path: Path, target: Path) -> Image.Image:
    subprocess.run(["rsvg-convert", "--width", "600", "--output", str(target), str(path)], check=True)
    im = Image.open(target).convert("RGB")
    im.thumbnail((360, 220))
    canvas = Image.new("RGB", (380, 250), "white")
    canvas.paste(im, ((380-im.width)//2, 24+(220-im.height)//2))
    return canvas

primary = [FIG / f"ch{i:02d}" / f"fig-{i:02d}-01.zh-CN.svg" for i in range(1, 49)]
extra = sorted(set(FIG.rglob("*.zh-CN.svg")) - set(primary))

def sheet(paths, name):
    cols = min(3, len(paths))
    canvas = Image.new("RGB", (390 * cols, 280 * ((len(paths)+cols-1)//cols)), "#dfe5eb")
    draw = ImageDraw.Draw(canvas)
    for i, path in enumerate(paths):
        x, y = (i % cols) * 390, (i // cols) * 280
        canvas.paste(render(path, OUT / f"{path.stem}.png"), (x, y + 28))
        draw.text((x + 12, y + 4), path.stem, fill="#172b40", font=font)
    canvas.save(OUT / f"contact-sheet-{name}.jpg", quality=92)

for start in range(0, len(primary), 12):
    sheet(primary[start:start+12], f"ch{start+1:02d}-{start+12:02d}")
if extra:
    sheet(extra, "supplemental")
print(f"Rendered {len(primary)+len(extra)} SVGs in {OUT}")
