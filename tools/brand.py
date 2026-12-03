# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the ProxyKeep logo files from one source.

    pip install fonttools brotli uharfbuzz
    python3 tools/brand.py

Writes docs/brand/proxykeep-logo.svg, the two wordmark SVGs and
proxykeep/web/static/logo.svg; with rsvg-convert installed also the PNGs. The name is set
in Bricolage Grotesque Bold (SIL OFL, shipped in proxykeep/web/static/fonts) and converted
to outlines, so the wordmarks look the same without the font installed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FONT = os.path.join(ROOT, "proxykeep", "web", "static", "fonts", "bricolage-grotesque-latin-700-normal.woff2")
BRAND = os.path.join(ROOT, "docs", "brand")

TEAL, TEAL_DEEP, INK = "#22B8A6", "#12857A", "#0C1A19"
NAME = {"dark": ("#E6F2F0", "#4FD6C4"), "light": ("#0C1A19", "#0F7A6E")}

# The mark on a 32 x 32 grid: a shield with a shaded side and a padlock, tilted like the
# data block in the AmberKeep drop. {teal}, {deep}, {ink} are filled in per use.
MARK = (
    '<path d="M16 2.5c3.4 2.2 7 3.4 10.5 3.9V15c0 6.4-4.3 11.6-10.5 14.5C9.8 26.6 5.5 21.4 5.5 15V6.4'
    'C9 5.9 12.6 4.7 16 2.5z" fill="{teal}"/>'
    '<path d="M16 2.5c3.4 2.2 7 3.4 10.5 3.9V15c0 6.4-4.3 11.6-10.5 14.5 4.2-4 6.6-8.6 6.6-14.4V6.2'
    'C20.5 5.4 18.2 4.2 16 2.5z" fill="{deep}"/>'
    '<g transform="rotate(-12 16 18.6)">'
    '<path d="M13.6 16v-2a2.4 2.4 0 0 1 4.8 0v2" fill="none" stroke="{ink}" stroke-width="1.6" '
    'stroke-linecap="round"/>'
    '<rect x="11.9" y="15.6" width="8.2" height="6.8" rx="1.3" fill="{ink}"/>'
    '<rect x="15.3" y="17.6" width="1.4" height="2.9" rx=".7" fill="{teal}"/>'
    '</g>'
)


def mark(teal: str = TEAL, deep: str = TEAL_DEEP, ink: str = INK) -> str:
    return MARK.format(teal=teal, deep=deep, ink=ink)


def text_paths(text: str, size: float, x0: float, baseline: float) -> tuple[str, float]:
    """Outline `text` at `size` px; returns (path data, advance width)."""
    import uharfbuzz as hb
    from fontTools.pens.svgPathPen import SVGPathPen
    from fontTools.pens.transformPen import TransformPen
    from fontTools.ttLib import TTFont

    font = TTFont(FONT)
    # harfbuzz needs the uncompressed font
    import io
    buf = io.BytesIO()
    font.flavor = None
    font.save(buf)
    face = hb.Face(buf.getvalue())
    hbfont = hb.Font(face)
    hb_buf = hb.Buffer()
    hb_buf.add_str(text)
    hb_buf.guess_segment_properties()
    hb.shape(hbfont, hb_buf, {"kern": True, "liga": True})

    scale = size / font["head"].unitsPerEm
    glyphset = font.getGlyphSet()
    order = font.getGlyphOrder()
    x = 0
    parts = []
    for info, pos in zip(hb_buf.glyph_infos, hb_buf.glyph_positions, strict=True):
        name = order[info.codepoint]
        pen = SVGPathPen(glyphset, ntos=lambda v: f"{v:.2f}".rstrip("0").rstrip("."))
        tpen = TransformPen(pen, (scale, 0, 0, -scale, x0 + (x + pos.x_offset) * scale, baseline))
        glyphset[name].draw(tpen)
        parts.append(pen.getCommands())
        x += pos.x_advance
    return " ".join(p for p in parts if p), x * scale


def wordmark(theme: str) -> str:
    first, second = NAME[theme]
    size, baseline, x0 = 150.0, 196.0, 280.0       # same proportions as the AmberKeep wordmark
    d1, w1 = text_paths("Proxy", size, x0, baseline)
    d2, w2 = text_paths("Keep", size, x0 + w1, baseline)
    width = int(round(x0 + w1 + w2 + 40))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="300" viewBox="0 0 {width} 300">'
            f'<title>ProxyKeep</title><g transform="translate(40 30) scale(7.5)">{mark()}</g>'
            f'<path fill="{first}" d="{d1}"/><path fill="{second}" d="{d2}"/></svg>\n')


def write(path: str, content: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    print(f"wrote {os.path.relpath(path, ROOT)}")


def main() -> int:
    os.makedirs(BRAND, exist_ok=True)
    logo = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">{mark()}</svg>\n'
    write(os.path.join(BRAND, "proxykeep-logo.svg"), logo)
    write(os.path.join(ROOT, "proxykeep", "web", "static", "logo.svg"), logo)
    for theme in ("dark", "light"):
        write(os.path.join(BRAND, f"proxykeep-wordmark-{theme}.svg"), wordmark(theme))
    rsvg = shutil.which("rsvg-convert")
    if rsvg is None:
        print("rsvg-convert not found, PNGs not rebuilt", file=sys.stderr)
        return 0
    src = os.path.join(BRAND, "proxykeep-logo.svg")
    for px in (256, 512, 1024):
        subprocess.run([rsvg, "-w", str(px), "-h", str(px), src, "-o",  # noqa: S603
                        os.path.join(BRAND, f"proxykeep-logo-{px}.png")], check=True)
    for theme in ("dark", "light"):
        subprocess.run([rsvg, os.path.join(BRAND, f"proxykeep-wordmark-{theme}.svg"), "-o",  # noqa: S603
                        os.path.join(BRAND, f"proxykeep-wordmark-{theme}.png")], check=True)
    print("PNGs rebuilt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
