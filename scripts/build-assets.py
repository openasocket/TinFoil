#!/usr/bin/env python3
"""
Builds TinFoil's canonical Crew Universe 512x512 Serrated Tax-Stamp Verification Seals
for both switchable personas:
  - Paranoid Pete (default alter-ego): assets/seal.{png,svg}, seal-dark.{png,svg},
    seal-light.{png,svg}, seal-pete.{png,svg}, seal-pete-dark.{png,svg}, seal-pete-light.{png,svg}
  - Paranoid Petra (companion alter-ego): assets/seal-petra.{png,svg},
    seal-petra-dark.{png,svg}, seal-petra-light.{png,svg}
  - Monochrome comic-ink die-cut stickers: assets/pete-sticker.png, assets/petra-sticker.png

TinFoil is a DARK-IDENTITY persona:
  - Default polarity (`seal.{png,svg}`, `seal-pete.{png,svg}`, `seal-petra.{png,svg}`) = DARK.
  - Explicit dark (`*-dark.{png,svg}`) = DARK.
  - Explicit light (`*-light.{png,svg}`) = LIGHT.

Usage:
  python3 scripts/build-assets.py
  # or:
  uv run --with pillow python3 scripts/build-assets.py
"""

from __future__ import annotations

import base64
import io
import math
import os
import sys
import xml.etree.ElementTree as ET
from collections import deque
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError as exc:
    raise SystemExit(
        "Pillow (PIL) is required to build TinFoil verification seals. "
        "Run with: uv run --with pillow python3 scripts/build-assets.py"
    ) from exc

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"


# ---------------------------------------------------------------------------
# Palettes (TinFoil Obsidian Terminal Dark default + Forensic Lab Light)
# ---------------------------------------------------------------------------

PALETTES = {
    "dark": {
        "label": "Dark",
        "ground": (11, 14, 12, 255),          # #0B0E0C Obsidian Terminal
        "surface": (19, 27, 23, 255),         # #131B17 Lifted Obsidian Panel
        "ink": (226, 248, 252, 255),          # #E2F8FC Ice Terminal White (17.7:1 vs ground)
        "accent": (34, 211, 238, 255),        # #22D3EE Electric Cyan
        "accent2": (34, 197, 94, 255),        # #22C55E Attestation Emerald
        "ribbon_fill": (14, 116, 144, 255),   # #0E7490 Deep Forensic Cyan (5.36:1 WCAG AA w/ #FFF)
        "rim_outline": (226, 248, 252, 64),
    },
    "light": {
        "label": "Light",
        "ground": (244, 248, 247, 255),       # #F4F8F7 Forensic Lab Daylight
        "surface": (226, 236, 235, 255),      # #E2ECEB Cool Slate Paper
        "ink": (11, 20, 18, 255),             # #0B1412 Deep Obsidian Ink (17.6:1 vs ground)
        "accent": (8, 145, 178, 255),         # #0891B2 Forensic Cyan-600
        "accent2": (21, 128, 61, 255),        # #15803D Deep Attestation Emerald-700
        "ribbon_fill": (14, 116, 144, 255),   # #0E7490 Deep Forensic Cyan (5.36:1 WCAG AA w/ #FFF)
        "rim_outline": (11, 20, 18, 56),
    },
}

PERSONAS = {
    "pete": {
        "source_dark": ASSETS_DIR / "pete-dark.png",
        "sticker_out": ASSETS_DIR / "pete-sticker.png",
        "display_name": "Paranoid Pete",
        "top_label": "TINFOIL · PARANOID PETE",
        "bottom_label": "3-GATE VERIFIED",
    },
    "petra": {
        "source_dark": ASSETS_DIR / "petra-dark.png",
        "sticker_out": ASSETS_DIR / "petra-sticker.png",
        "display_name": "Paranoid Petra",
        "top_label": "TINFOIL · PARANOID PETRA",
        "bottom_label": "3-GATE VERIFIED",
    },
}


# ---------------------------------------------------------------------------
# Contrast & XML Validation Helpers
# ---------------------------------------------------------------------------

def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    def _lin(c: int) -> float:
        s = c / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    r, g, b = rgb
    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def wcag_contrast(rgb1: tuple[int, int, int], rgb2: tuple[int, int, int]) -> float:
    l1 = _relative_luminance(rgb1)
    l2 = _relative_luminance(rgb2)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def validate_svg_xml(svg_text: str, label: str = "svg") -> str:
    if not svg_text or not svg_text.strip():
        raise ValueError(f"Invalid SVG XML ({label}): empty content")
    try:
        root = ET.fromstring(svg_text.encode("utf-8"))
    except ET.ParseError as exc:
        raise ValueError(f"Invalid SVG XML ({label}): {exc}") from exc
    if root.tag.rsplit("}", 1)[-1] != "svg":
        raise ValueError(f"Invalid SVG XML ({label}): expected root <svg>, got <{root.tag}>")
    return svg_text


def load_mono_font(size: int, bold: bool = True) -> ImageFont.FreeTypeFont:
    linux_paths = (
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf",
            "/usr/share/fonts/liberation-mono/LiberationMono-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        ]
    )
    windows_paths = (
        ["C:/Windows/Fonts/consolab.ttf", "C:/Windows/Fonts/consola.ttf"]
        if bold
        else ["C:/Windows/Fonts/consola.ttf"]
    )
    candidates = [
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Monaco.ttf",
        "/Library/Fonts/Courier New Bold.ttf" if bold else "/Library/Fonts/Courier New.ttf",
        "/System/Library/Fonts/Supplemental/Courier New Bold.ttf"
        if bold
        else "/System/Library/Fonts/Supplemental/Courier New.ttf",
        *linux_paths,
        *windows_paths,
    ]
    for path_str in candidates:
        if os.path.exists(path_str):
            try:
                idx = 1 if (bold and path_str.endswith(".ttc")) else 0
                return ImageFont.truetype(path_str, size=size, index=idx)
            except OSError:
                try:
                    return ImageFont.truetype(path_str, size=size)
                except OSError:
                    continue
    print(f"[build-assets] WARNING: no monospace font found (size={size}); using default", file=sys.stderr)
    return ImageFont.load_default()


# ---------------------------------------------------------------------------
# Die-Cut Monochrome Comic-Ink Sticker Extraction
# ---------------------------------------------------------------------------

def extract_sticker_from_dark_portrait(src_path: Path) -> Image.Image:
    """
    Extracts a clean transparent-background monochrome comic-ink vinyl die-cut sticker
    directly from TinFoil's canonical dark-backdrop portrait (`pete-dark.png` / `petra-dark.png`).

    Preserves the exact artist-drawn white die-cut contour and all interior linework/stippling
    while un-matting the 2px exterior anti-aliased fringe against pure white so zero dark
    halo appears when composited onto light or dark seal medallions.
    """
    im = Image.open(src_path).convert("RGBA")
    w, h = im.size
    px = im.load()

    bg = px[0, 0][:3]
    bg_luma = (bg[0] + bg[1] + bg[2]) / 3.0

    # 1. Flood-fill connected exterior flat background from all 4 corners
    bg_mask = [[False] * w for _ in range(h)]
    q: deque[tuple[int, int]] = deque()
    for sx, sy in ((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)):
        if not bg_mask[sy][sx]:
            bg_mask[sy][sx] = True
            q.append((sx, sy))

    while q:
        x, y = q.popleft()
        for dx, dy in ((-1, 0), (1, 0), (0, -1), (0, 1)):
            nx, ny = x + dx, y + dy
            if 0 <= nx < w and 0 <= ny < h and not bg_mask[ny][nx]:
                r, g, b, _ = px[nx, ny]
                if max(abs(r - bg[0]), abs(g - bg[1]), abs(b - bg[2])) <= 24:
                    bg_mask[ny][nx] = True
                    q.append((nx, ny))

    # 2. Identify exterior anti-aliased fringe (2-pixel ring outside the solid white vinyl edge)
    fringe = [[False] * w for _ in range(h)]
    frontier: list[tuple[int, int]] = []
    for y in range(h):
        for x in range(w):
            if bg_mask[y][x]:
                continue
            r, g, b, _ = px[x, y]
            if min(r, g, b) >= 248:
                continue
            # Check 8-neighborhood for bg_mask
            for dy in (-1, 0, 1):
                ny = y + dy
                if ny < 0 or ny >= h:
                    continue
                for dx in (-1, 0, 1):
                    nx = x + dx
                    if 0 <= nx < w and bg_mask[ny][nx]:
                        fringe[y][x] = True
                        frontier.append((x, y))
                        break
                if fringe[y][x]:
                    break

    # Second 1px fringe pass for soft anti-aliased corners
    for x, y in list(frontier):
        for dy in (-1, 0, 1):
            ny = y + dy
            if ny < 0 or ny >= h:
                continue
            for dx in (-1, 0, 1):
                nx = x + dx
                if 0 <= nx < w and not bg_mask[ny][nx] and not fringe[ny][nx]:
                    r, g, b, _ = px[nx, ny]
                    # Only un-matte pixels between bg and white along the vinyl border
                    if min(r, g, b) < 248 and max(r, g, b) - min(r, g, b) <= 12:
                        fringe[ny][nx] = True

    out = im.copy()
    opx = out.load()
    denom = max(1.0, 255.0 - bg_luma)
    for y in range(h):
        for x in range(w):
            if bg_mask[y][x]:
                opx[x, y] = (0, 0, 0, 0)
            elif fringe[y][x]:
                r, g, b, _ = px[x, y]
                luma = (r + g + b) / 3.0
                alpha = int(round(max(0.0, min(1.0, (luma - bg_luma) / denom)) * 255.0))
                opx[x, y] = (255, 255, 255, alpha)

    return out


# ---------------------------------------------------------------------------
# Canonical 512x512 Serrated Tax-Stamp Medallion Geometry & Renderer
# ---------------------------------------------------------------------------

def _star4_points(cx: float, cy: float, r_outer: float, r_inner: float) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(8):
        ang = -math.pi / 2 + i * (math.pi / 4)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def _rosette_points(
    cx: float,
    cy: float,
    r_outer: float,
    notches: int,
    tooth_depth: float,
) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    total = notches * 2
    r_inner = r_outer - tooth_depth
    for i in range(total):
        ang = -math.pi / 2 + i * (2 * math.pi / total)
        r = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + math.cos(ang) * r, cy + math.sin(ang) * r))
    return pts


def build_seal_png(
    sticker_img: Image.Image,
    *,
    theme: str,
    top_label: str,
    bottom_label: str = "3-GATE VERIFIED",
) -> Image.Image:
    """
    Renders the canonical 512x512 Serrated Tax-Stamp Verification Medallion
    (2x supersampled 1024x1024 -> LANCZOS downsample to 512x512, transparent outer canvas).
    """
    pal = PALETTES[theme]
    # Enforce WCAG-AA >= 4.5:1 on bottom verification ribbon against #FFFFFF
    ribbon_contrast = wcag_contrast(pal["ribbon_fill"][:3], (255, 255, 255))
    if ribbon_contrast < 4.5:
        raise ValueError(
            f"Bottom ribbon contrast {ribbon_contrast:.2f}:1 fails WCAG-AA (>= 4.5:1) for theme={theme}"
        )

    S = 2  # 2x supersampling -> 1024x1024 -> 512x512 LANCZOS
    W = H = 512 * S
    cx = cy = 256 * S

    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    ground = pal["ground"]
    surface = pal["surface"]
    ink = pal["ink"]
    accent = pal["accent"]
    accent2 = pal["accent2"]
    ribbon_fill = pal["ribbon_fill"]
    rim_outline = pal["rim_outline"]

    # 1. Outer 36-tooth serrated tax-stamp rosette (rOuter=238, rValley=222, toothDepth=16)
    rosette = _rosette_points(cx, cy, 238 * S, 36, 16 * S)
    draw.polygon(rosette, fill=accent)

    # 2. Verification ring band (r=210 ground fill, r=203 accent2 stroke 5, r=182 accent stroke 2.5)
    r_band = 210 * S
    draw.ellipse([cx - r_band, cy - r_band, cx + r_band, cy + r_band], fill=ground)

    r_ring1 = 203 * S
    draw.ellipse(
        [cx - r_ring1, cy - r_ring1, cx + r_ring1, cy + r_ring1],
        outline=accent2,
        width=5 * S,
    )

    r_ring2 = 182 * S
    draw.ellipse(
        [cx - r_ring2, cy - r_ring2, cx + r_ring2, cy + r_ring2],
        outline=accent,
        width=int(2.5 * S),
    )

    # 3. 6 perimeter 4-point stars along open left/right arcs at r=192.5
    #    Clock angles i in {0, 1, 5, 6, 7, 11} (2, 3, 4, 8, 9, 10 o'clock — zero pill clipping)
    for i in (0, 1, 5, 6, 7, 11):
        ang = i * (2 * math.pi / 12)
        sx = cx + math.cos(ang) * (192.5 * S)
        sy = cy + math.sin(ang) * (192.5 * S)
        star_col = accent2 if i in (0, 6) else accent
        draw.polygon(_star4_points(sx, sy, 8.0 * S, 2.8 * S), fill=star_col)

    # 4. Centerpiece circular portrait medallion (r=156 surface fill, clipped sticker r=150)
    med_cx, med_cy = cx, 256 * S
    r_med = 156 * S
    draw.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        fill=surface,
    )

    # Tightly crop sticker to non-transparent bounds and fit cleanly inside r=150
    bbox = sticker_img.getbbox()
    cropped = sticker_img.crop(bbox) if bbox else sticker_img
    target_h = int(272 * S)
    scale = target_h / float(cropped.height)
    new_w = max(1, int(round(cropped.width * scale)))
    if new_w > int(268 * S):
        scale = (268 * S) / float(cropped.width)
        new_w = int(round(cropped.width * scale))
        target_h = max(1, int(round(cropped.height * scale)))
    char_resized = cropped.resize((new_w, target_h), Image.Resampling.LANCZOS)

    portrait_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    px = int(round(med_cx - new_w / 2))
    py = int(round(med_cy - target_h / 2))
    portrait_layer.alpha_composite(char_resized, (px, py))

    # Clip sticker alpha to r=150 circle and alpha-composite over themed surface fill
    r_clip = 150 * S
    clip_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(clip_mask).ellipse(
        [med_cx - r_clip, med_cy - r_clip, med_cx + r_clip, med_cy + r_clip],
        fill=255,
    )
    r_ch, g_ch, b_ch, a_ch = portrait_layer.split()
    clipped_alpha = Image.composite(a_ch, Image.new("L", (W, H), 0), clip_mask)
    clipped_portrait = Image.merge("RGBA", (r_ch, g_ch, b_ch, clipped_alpha))
    img.alpha_composite(clipped_portrait)

    # Crisp 4.5px primary-accent outer rim + 1.5px inner hairline
    draw.ellipse(
        [med_cx - r_med, med_cy - r_med, med_cx + r_med, med_cy + r_med],
        outline=accent,
        width=int(4.5 * S),
    )
    r_inner_rim = 149 * S
    draw.ellipse(
        [med_cx - r_inner_rim, med_cy - r_inner_rim, med_cx + r_inner_rim, med_cy + r_inner_rim],
        outline=rim_outline,
        width=int(1.5 * S),
    )

    # 5. Top Identity Pill: x=103..409 (w=306, h=40, rx=20), y=54..94
    top_w, top_h = 306 * S, 40 * S
    top_x = cx - top_w // 2
    top_y = 54 * S
    draw.rounded_rectangle(
        [top_x, top_y, top_x + top_w, top_y + top_h],
        radius=20 * S,
        fill=ground,
        outline=accent,
        width=3 * S,
    )
    f_top = load_mono_font(15 * S, bold=True)
    tb = draw.textbbox((0, 0), top_label, font=f_top)
    tw, th = tb[2] - tb[0], tb[3] - tb[1]
    draw.text(
        (cx - tw / 2 - tb[0], top_y + (top_h - th) / 2 - tb[1]),
        top_label,
        fill=ink,
        font=f_top,
    )

    # 6. Bottom Verification Ribbon Pill: x=100..412 (w=312, h=44, rx=22), y=406..450
    bot_w, bot_h = 312 * S, 44 * S
    bot_x = cx - bot_w // 2
    bot_y = 406 * S
    draw.rounded_rectangle(
        [bot_x, bot_y, bot_x + bot_w, bot_y + bot_h],
        radius=22 * S,
        fill=ribbon_fill,
        outline=ground,
        width=int(3.5 * S),
    )
    f_bot = load_mono_font(16 * S, bold=True)
    bb = draw.textbbox((0, 0), bottom_label, font=f_bot)
    bw, bh = bb[2] - bb[0], bb[3] - bb[1]
    check_w = 14 * S
    star_w = 14 * S
    gap = 11 * S
    total_w = check_w + gap + bw + gap + star_w
    start_x = cx - total_w / 2
    mid_y = bot_y + bot_h / 2

    # Geometric vector checkmark (left) in #FFFFFF
    ck_x = start_x
    draw.line(
        [
            (ck_x, mid_y + 1 * S),
            (ck_x + 4.5 * S, mid_y + 5.5 * S),
            (ck_x + 13 * S, mid_y - 5.5 * S),
        ],
        fill=(255, 255, 255, 255),
        width=int(2.8 * S),
        joint="curve",
    )
    # Centered bold uppercase monospace verification label in #FFFFFF
    text_x = start_x + check_w + gap
    draw.text(
        (text_x - bb[0], mid_y - bh / 2 - bb[1]),
        bottom_label,
        fill=(255, 255, 255, 255),
        font=f_bot,
    )
    # Geometric vector 4-point star (right) in #FFFFFF
    star_cx = text_x + bw + gap + star_w / 2
    draw.polygon(_star4_points(star_cx, mid_y, 7.2 * S, 2.5 * S), fill=(255, 255, 255, 255))

    return img.resize((512, 512), Image.Resampling.LANCZOS)


def png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def wrap_svg_with_png_bytes(data: bytes, width: int, height: int, title: str, aria: str) -> str:
    uri = "data:image/png;base64," + base64.b64encode(data).decode("ascii")
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label={quoteattr(aria)}>\n'
        f"  <title>{escape(title)}</title>\n"
        f'  <image href="{uri}" x="0" y="0" width="{width}" height="{height}"/>\n'
        f"</svg>\n"
    )
    return validate_svg_xml(svg, title)


def build_all_seals() -> list[Path]:
    written: list[Path] = []

    # 1. Extract canonical transparent die-cut monochrome comic-ink stickers
    stickers: dict[str, Image.Image] = {}
    for persona_id, cfg in PERSONAS.items():
        src = cfg["source_dark"]
        if not src.exists():
            raise SystemExit(f"Missing canonical TinFoil portrait: {src}")
        sticker = extract_sticker_from_dark_portrait(src)
        sticker.save(cfg["sticker_out"], format="PNG", optimize=True)
        written.append(cfg["sticker_out"])
        stickers[persona_id] = sticker

    # 2. Render 512x512 serrated tax-stamp medallions for Pete & Petra in Dark & Light
    rendered: dict[tuple[str, str], tuple[bytes, str]] = {}
    for persona_id, cfg in PERSONAS.items():
        for theme in ("dark", "light"):
            theme_label = PALETTES[theme]["label"]
            seal_img = build_seal_png(
                stickers[persona_id],
                theme=theme,
                top_label=cfg["top_label"],
                bottom_label=cfg["bottom_label"],
            )
            raw_png = png_bytes(seal_img)
            title = f"TinFoil Verification Seal — {cfg['display_name']} · 3-Gate Verified ({theme_label})"
            aria = (
                f"TinFoil {cfg['display_name']} Security Attestation Seal ({theme_label}) — "
                f"3-Gate Verified: Scoped & Attested, Verified Not Noisy, Auditable Artifacts"
            )
            svg_text = wrap_svg_with_png_bytes(raw_png, 512, 512, title, aria)
            rendered[(persona_id, theme)] = (raw_png, svg_text)

    # 3. Emit Dark-Identity polarity contract + dual-variant twins (Pete default + Petra companion)
    #    Dark-identity personas:
    #      assets/seal.{png,svg}           = DARK default (Pete)
    #      assets/seal-dark.{png,svg}      = DARK (Pete)
    #      assets/seal-light.{png,svg}     = LIGHT (Pete)
    #      assets/seal-pete.{png,svg}      = DARK default (Pete)
    #      assets/seal-pete-dark.{png,svg} = DARK (Pete)
    #      assets/seal-pete-light.{png,svg}= LIGHT (Pete)
    #      assets/seal-petra.{png,svg}     = DARK default (Petra)
    #      assets/seal-petra-dark.{png,svg}= DARK (Petra)
    #      assets/seal-petra-light.{png,svg}= LIGHT (Petra)
    emit_map = [
        ("seal", "pete", "dark"),
        ("seal-dark", "pete", "dark"),
        ("seal-light", "pete", "light"),
        ("seal-pete", "pete", "dark"),
        ("seal-pete-dark", "pete", "dark"),
        ("seal-pete-light", "pete", "light"),
        ("seal-petra", "petra", "dark"),
        ("seal-petra-dark", "petra", "dark"),
        ("seal-petra-light", "petra", "light"),
    ]

    for stem, persona_id, theme in emit_map:
        raw_png, svg_text = rendered[(persona_id, theme)]
        png_path = ASSETS_DIR / f"{stem}.png"
        svg_path = ASSETS_DIR / f"{stem}.svg"
        png_path.write_bytes(raw_png)
        svg_path.write_text(svg_text, encoding="utf-8")
        written.extend([png_path, svg_path])

    return written


def main() -> None:
    written = build_all_seals()
    total_kib = sum(p.stat().st_size for p in written) / 1024.0
    print(f"Built {len(written)} TinFoil verification seal & sticker assets ({total_kib:.1f} KiB total).")
    for p in written:
        print(f"  - {p.relative_to(ROOT)} ({p.stat().st_size / 1024.0:.1f} KiB)")


if __name__ == "__main__":
    main()
