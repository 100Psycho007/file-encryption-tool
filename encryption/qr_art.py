"""
Creative Branded QR-based Key Sharing ("CipherQR") generator with
Procedural Generative Remix mode.

Renders high-error-correction (Level H, 30%) scannable QR art locally using
qrcode + Pillow:
- Default `remix` mode generates a fresh, unique creative + funny artwork
  every single time (randomizing palette, gradient direction, module shape,
  finder-eye geometry, center vector mascot/emblem, and witty security caption).
- Also supports 3 fixed signature themes (`emerald`, `cobalt`, `gold`).
- Zero external API calls (keys never leave the server/browser).
"""

import base64
import io
import math
import secrets
from typing import Any, Dict, Tuple

import qrcode
from PIL import Image, ImageDraw

QR_STYLES: Dict[str, Dict[str, Any]] = {
    "emerald": {
        "name": "Emerald Cyber",
        "bg": (15, 15, 15),
        "card_border": (38, 38, 38),
        "grad_top": (0, 212, 170),
        "grad_bottom": (56, 189, 248),
        "eye_outer": (0, 212, 170),
        "eye_inner": (56, 189, 248),
        "text": (161, 161, 170),
        "shape": "circle",
        "gradient": "vertical",
        "eye_style": "rounded_ring",
        "emblem": "shield",
    },
    "cobalt": {
        "name": "Cobalt Blueprint",
        "bg": (255, 255, 255),
        "card_border": (228, 228, 231),
        "grad_top": (37, 99, 235),
        "grad_bottom": (8, 145, 178),
        "eye_outer": (15, 23, 42),
        "eye_inner": (37, 99, 235),
        "text": (82, 82, 91),
        "shape": "rounded",
        "gradient": "vertical",
        "eye_style": "rounded_ring",
        "emblem": "shield",
    },
    "gold": {
        "name": "Stealth Gold",
        "bg": (19, 19, 19),
        "card_border": (54, 54, 54),
        "grad_top": (245, 158, 11),
        "grad_bottom": (16, 185, 129),
        "eye_outer": (245, 158, 11),
        "eye_inner": (16, 185, 129),
        "text": (161, 161, 170),
        "shape": "diamond",
        "gradient": "diagonal",
        "eye_style": "double_square",
        "emblem": "crown",
    },
}

REMIX_PALETTES = [
    ("Emerald Cyber", (15, 15, 15), (38, 38, 38), (0, 212, 170), (56, 189, 248), (0, 212, 170), (56, 189, 248), (161, 161, 170)),
    ("Synthwave Violet", (18, 12, 28), (58, 38, 86), (192, 132, 252), (244, 114, 182), (232, 121, 249), (56, 189, 248), (203, 186, 230)),
    ("Solar Flare", (20, 14, 12), (62, 42, 34), (251, 146, 60), (244, 63, 94), (250, 204, 21), (251, 146, 60), (214, 184, 170)),
    ("Arctic Mint", (250, 252, 255), (219, 234, 254), (2, 132, 199), (13, 148, 136), (15, 23, 42), (2, 132, 199), (71, 85, 105)),
    ("Toxic Matrix", (10, 16, 12), (32, 64, 42), (74, 222, 128), (163, 230, 53), (74, 222, 128), (34, 211, 238), (134, 239, 172)),
    ("Rose Obsidian", (16, 14, 18), (56, 36, 46), (251, 113, 133), (251, 191, 36), (244, 63, 94), (251, 191, 36), (209, 180, 190)),
    ("Cobalt Blueprint", (255, 255, 255), (226, 232, 240), (37, 99, 235), (124, 58, 237), (15, 23, 42), (37, 99, 235), (71, 85, 105)),
    ("Electric Cyan", (11, 17, 26), (34, 52, 74), (34, 211, 238), (129, 140, 248), (34, 211, 238), (52, 211, 153), (148, 163, 184)),
]

REMIX_SHAPES = ["circle", "diamond", "rounded", "pill", "star_plus"]
REMIX_GRADIENTS = ["vertical", "horizontal", "diagonal", "radial"]
REMIX_EYES = ["rounded_ring", "bulls_eye", "double_square"]
REMIX_EMBLEMS = ["shield", "lock", "cat", "alien", "crown", "ghost"]

FUNNY_CAPTIONS = [
    "NOT A RICKROLL · PROBABLY AES-256",
    "SCAN ME BEFORE THE NSA DOES",
    "ZERO PLAINTEXT · 100% VIBES",
    "CERTIFIED UNCRACKABLE BY TOASTERS",
    "SHH... 2^256 SECRETS INSIDE",
    "NO HUNTER2 DETECTED · SAFE TO SCAN",
    "QUANTUM COMPUTERS HATE THIS ONE TRICK",
    "TOP SECRET · DO NOT FEED AFTER MIDNIGHT",
    "ENCRYPTED WITH PURE CAFFEINE & GCM",
    "YOUR KEY · HANDLE LIKE PLUTONIUM",
    "APPROVED BY PARANOID CRYPTOGRAPHERS",
    "BEEP BOOP · AUTHENTICATED KEY DROP",
]


def _lerp_color(c1: Tuple[int, int, int], c2: Tuple[int, int, int], t: float) -> Tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(c1[0] + (c2[0] - c1[0]) * t),
        int(c1[1] + (c2[1] - c1[1]) * t),
        int(c1[2] + (c2[2] - c1[2]) * t),
    )


def _in_finder(r: int, c: int, n: int) -> bool:
    """Return True if (r, c) belongs to one of the three 7x7 QR finder patterns."""
    return (
        (r < 7 and c < 7)
        or (r < 7 and c >= n - 7)
        or (r >= n - 7 and c < 7)
    )


def _build_remix_style() -> Tuple[Dict[str, Any], str]:
    """Procedurally assemble a unique creative style + funny caption."""
    name, bg, border, g1, g2, eo, ei, txt = secrets.choice(REMIX_PALETTES)
    emblem = secrets.choice(REMIX_EMBLEMS)
    shape = secrets.choice(REMIX_SHAPES)
    gradient = secrets.choice(REMIX_GRADIENTS)
    eye_style = secrets.choice(REMIX_EYES)
    caption = secrets.choice(FUNNY_CAPTIONS)

    style = {
        "name": f"{name} · {emblem.capitalize()} ({shape.replace('_', ' ')})",
        "bg": bg,
        "card_border": border,
        "grad_top": g1,
        "grad_bottom": g2,
        "eye_outer": eo,
        "eye_inner": ei,
        "text": txt,
        "shape": shape,
        "gradient": gradient,
        "eye_style": eye_style,
        "emblem": emblem,
    }
    return style, caption


def _draw_emblem(draw: ImageDraw.ImageDraw, emblem: str, cx: int, cy: int, s: int, style: Dict[str, Any]) -> None:
    """Draw a crisp vector center mascot or security icon."""
    outer = style["eye_outer"]
    inner = style["eye_inner"]
    bg = style["bg"]

    if emblem == "cat":
        # Cute cyber cat head with pointy ears & glowing eyes
        draw.polygon([(cx - s, cy - int(s * 0.2)), (cx - int(s * 0.75), cy - s), (cx - int(s * 0.2), cy - int(s * 0.55))], fill=inner, outline=outer)
        draw.polygon([(cx + s, cy - int(s * 0.2)), (cx + int(s * 0.75), cy - s), (cx + int(s * 0.2), cy - int(s * 0.55))], fill=inner, outline=outer)
        draw.ellipse([cx - int(s * 0.9), cy - int(s * 0.6), cx + int(s * 0.9), cy + int(s * 0.85)], fill=inner, outline=outer, width=2)
        er = max(2, s // 5)
        draw.ellipse([cx - int(s * 0.45), cy - er, cx - int(s * 0.45) + 2 * er, cy + er], fill=bg)
        draw.ellipse([cx + int(s * 0.45) - 2 * er, cy - er, cx + int(s * 0.45), cy + er], fill=bg)
        draw.polygon([(cx, cy + int(s * 0.35)), (cx - 3, cy + int(s * 0.12)), (cx + 3, cy + int(s * 0.12))], fill=bg)
    elif emblem == "alien":
        # Retro pixel space-invader alien
        draw.rounded_rectangle([cx - int(s * 0.85), cy - int(s * 0.5), cx + int(s * 0.85), cy + int(s * 0.55)], radius=4, fill=inner, outline=outer, width=2)
        draw.line([(cx - int(s * 0.5), cy - int(s * 0.5)), (cx - int(s * 0.75), cy - s)], fill=outer, width=3)
        draw.line([(cx + int(s * 0.5), cy - int(s * 0.5)), (cx + int(s * 0.75), cy - s)], fill=outer, width=3)
        er = max(2, s // 4)
        draw.rectangle([cx - int(s * 0.5), cy - er // 2, cx - int(s * 0.5) + er, cy + er // 2], fill=bg)
        draw.rectangle([cx + int(s * 0.5) - er, cy - er // 2, cx + int(s * 0.5), cy + er // 2], fill=bg)
    elif emblem == "crown":
        pts = [
            (cx - int(s * 0.9), cy + int(s * 0.65)),
            (cx - int(s * 0.9), cy - int(s * 0.4)),
            (cx - int(s * 0.35), cy + int(s * 0.1)),
            (cx, cy - int(s * 0.8)),
            (cx + int(s * 0.35), cy + int(s * 0.1)),
            (cx + int(s * 0.9), cy - int(s * 0.4)),
            (cx + int(s * 0.9), cy + int(s * 0.65)),
        ]
        draw.polygon(pts, fill=inner, outline=outer)
    elif emblem == "ghost":
        # Friendly stealth ghost
        draw.pieslice([cx - int(s * 0.8), cy - int(s * 0.85), cx + int(s * 0.8), cy + int(s * 0.55)], 180, 360, fill=inner, outline=outer)
        draw.rectangle([cx - int(s * 0.8), cy - int(s * 0.15), cx + int(s * 0.8), cy + int(s * 0.75)], fill=inner)
        er = max(2, s // 5)
        draw.ellipse([cx - int(s * 0.42), cy - int(s * 0.2), cx - int(s * 0.42) + 2 * er, cy - int(s * 0.2) + 2 * er], fill=bg)
        draw.ellipse([cx + int(s * 0.42) - 2 * er, cy - int(s * 0.2), cx + int(s * 0.42), cy - int(s * 0.2) + 2 * er], fill=bg)
    elif emblem == "lock":
        draw.arc([cx - int(s * 0.5), cy - int(s * 0.95), cx + int(s * 0.5), cy + int(s * 0.05)], 180, 360, fill=outer, width=3)
        draw.rounded_rectangle([cx - int(s * 0.75), cy - int(s * 0.2), cx + int(s * 0.75), cy + int(s * 0.8)], radius=4, fill=inner, outline=outer, width=2)
        kr = max(2, s // 4)
        draw.ellipse([cx - kr, cy + int(s * 0.15), cx + kr, cy + int(s * 0.15) + 2 * kr], fill=bg)
    else:
        # Classic CipherVault Shield
        shield_pts = [
            (cx, cy - s),
            (cx + s, cy - int(s * 0.55)),
            (cx + int(s * 0.85), cy + int(s * 0.35)),
            (cx, cy + s),
            (cx - int(s * 0.85), cy + int(s * 0.35)),
            (cx - s, cy - int(s * 0.55)),
        ]
        draw.polygon(shield_pts, outline=outer, fill=inner)
        kr = max(2, s // 4)
        draw.ellipse([cx - kr, cy - kr, cx + kr, cy + kr], fill=bg)


def render_creative_qr_png(
    data: str,
    style_key: str = "remix",
    caption: str = "",
) -> Tuple[bytes, str, str]:
    """
    Render a styled, scannable CipherQR PNG image.

    Returns:
        Tuple of (png_bytes, style_display_name, caption_used).
    """
    if not data or not data.strip():
        raise ValueError("QR payload cannot be empty.")
    if len(data) > 2000:
        raise ValueError("QR payload exceeds safe scannable capacity (2000 chars).")

    if style_key == "remix" or style_key not in QR_STYLES:
        style, funny_cap = _build_remix_style()
        final_caption = funny_cap
    else:
        style = QR_STYLES[style_key]
        final_caption = caption or "CIPHERVAULT · SCAN TO TRANSFER KEY"

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=1,
        border=0,
    )
    qr.add_data(data)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    n = len(matrix)

    cell = max(10, min(16, 420 // n))
    quiet = 3 * cell
    qr_px = n * cell
    footer_h = 46
    width = qr_px + 2 * quiet
    height = qr_px + 2 * quiet + footer_h

    img = Image.new("RGB", (width, height), style["bg"])
    draw = ImageDraw.Draw(img)

    # Outer frame + subtle corner accent ticks
    draw.rounded_rectangle(
        [4, 4, width - 5, height - 5],
        radius=18,
        outline=style["card_border"],
        width=2,
    )

    center_min = (n // 2) - 2
    center_max = (n // 2) + 2
    mid = (n - 1) / 2.0
    max_dist = math.hypot(mid, mid) or 1.0

    shape = style["shape"]
    grad_mode = style.get("gradient", "vertical")

    for r in range(n):
        for c in range(n):
            if not matrix[r][c]:
                continue
            if _in_finder(r, c, n):
                continue
            if center_min <= r <= center_max and center_min <= c <= center_max:
                continue

            if grad_mode == "horizontal":
                t = c / max(1, n - 1)
            elif grad_mode == "diagonal":
                t = (r + c) / max(1, 2 * (n - 1))
            elif grad_mode == "radial":
                t = math.hypot(r - mid, c - mid) / max_dist
            else:
                t = r / max(1, n - 1)

            col = _lerp_color(style["grad_top"], style["grad_bottom"], t)
            x0 = quiet + c * cell
            y0 = quiet + r * cell
            x1 = x0 + cell - 1
            y1 = y0 + cell - 1
            pad = max(1, cell // 10)

            if shape == "circle":
                draw.ellipse([x0 + pad, y0 + pad, x1 - pad, y1 - pad], fill=col)
            elif shape == "diamond":
                cx_m = (x0 + x1) / 2
                cy_m = (y0 + y1) / 2
                rx = (cell / 2) - pad
                draw.polygon(
                    [(cx_m, cy_m - rx), (cx_m + rx, cy_m), (cx_m, cy_m + rx), (cx_m - rx, cy_m)],
                    fill=col,
                )
            elif shape == "pill":
                draw.rounded_rectangle(
                    [x0 + pad, y0 + pad * 2, x1 - pad, y1 - pad * 2],
                    radius=max(3, cell // 2),
                    fill=col,
                )
            elif shape == "star_plus":
                t3 = max(2, cell // 3)
                draw.rectangle([x0 + t3, y0 + pad, x1 - t3, y1 - pad], fill=col)
                draw.rectangle([x0 + pad, y0 + t3, x1 - pad, y1 - t3], fill=col)
            else:
                draw.rounded_rectangle(
                    [x0 + pad, y0 + pad, x1 - pad, y1 - pad],
                    radius=max(2, cell // 3),
                    fill=col,
                )

    # Draw custom stylized finder eyes
    eye_style = style.get("eye_style", "rounded_ring")
    for fr, fc in [(0, 0), (0, n - 7), (n - 7, 0)]:
        fx0 = quiet + fc * cell
        fy0 = quiet + fr * cell
        fx1 = fx0 + 7 * cell - 1
        fy1 = fy0 + 7 * cell - 1
        ix0 = fx0 + 2 * cell
        iy0 = fy0 + 2 * cell
        ix1 = ix0 + 3 * cell - 1
        iy1 = iy0 + 3 * cell - 1

        if eye_style == "bulls_eye":
            draw.ellipse([fx0, fy0, fx1, fy1], outline=style["eye_outer"], width=cell)
            draw.ellipse([ix0, iy0, ix1, iy1], fill=style["eye_inner"])
        elif eye_style == "double_square":
            draw.rounded_rectangle([fx0, fy0, fx1, fy1], radius=4, outline=style["eye_outer"], width=cell)
            draw.rounded_rectangle([ix0, iy0, ix1, iy1], radius=3, fill=style["eye_inner"])
        else:
            draw.rounded_rectangle([fx0, fy0, fx1, fy1], radius=int(cell * 1.6), outline=style["eye_outer"], width=cell)
            draw.rounded_rectangle([ix0, iy0, ix1, iy1], radius=int(cell * 0.9), fill=style["eye_inner"])

    # Centered mascot / shield emblem
    cx = quiet + (n * cell) // 2
    cy = quiet + (n * cell) // 2
    badge_r = int(cell * 2.55)
    draw.ellipse(
        [cx - badge_r, cy - badge_r, cx + badge_r, cy + badge_r],
        fill=style["bg"],
        outline=style["eye_outer"],
        width=2,
    )
    _draw_emblem(draw, style.get("emblem", "shield"), cx, cy, int(badge_r * 0.58), style)

    # Footer hairline & witty caption
    fy = qr_px + 2 * quiet
    draw.line([(20, fy), (width - 20, fy)], fill=style["card_border"], width=1)
    safe_caption = final_caption[:46].upper()
    bbox = draw.textbbox((0, 0), safe_caption)
    tw = bbox[2] - bbox[0]
    th = bbox[3] - bbox[1]
    draw.text(
        ((width - tw) // 2, fy + (footer_h - th) // 2 - 2),
        safe_caption,
        fill=style["text"],
    )

    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue(), style["name"], safe_caption


def render_creative_qr_data_uri(
    data: str,
    style_key: str = "remix",
    caption: str = "",
) -> Dict[str, str]:
    """Return dict with `data_uri`, `style_name`, and `caption`."""
    raw, style_name, cap = render_creative_qr_png(
        data=data,
        style_key=style_key,
        caption=caption,
    )
    b64 = base64.b64encode(raw).decode("ascii")
    return {
        "data_uri": f"data:image/png;base64,{b64}",
        "style_name": style_name,
        "caption": cap,
    }
