"""
Creative Branded QR-based Key Sharing ("CipherQR") generator.

Renders high-error-correction (Level H, 30%) scannable QR art locally using
qrcode + Pillow with:
- Custom vertical gradient rounded dots or diamond modules
- Custom stylized finder-eye rings
- Centered CipherVault Shield Emblem cutout (preserving 100% scannability)
- Branded caption footer card
- Zero external API calls (keys never leave the server/browser)
"""

import base64
import io
from typing import Dict, Tuple

import qrcode
from PIL import Image, ImageDraw

QR_STYLES: Dict[str, Dict[str, Tuple[int, int, int] | str]] = {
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
    },
}


def _lerp_color(c1: Tuple[int, int, int], c2: Tuple[int, int, int], t: float) -> Tuple[int, int, int]:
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


def render_creative_qr_png(
    data: str,
    style_key: str = "emerald",
    caption: str = "CIPHERVAULT · SCAN TO TRANSFER KEY",
) -> bytes:
    """
    Render a styled, scannable CipherQR PNG image as raw bytes.
    """
    if not data or not data.strip():
        raise ValueError("QR payload cannot be empty.")
    if len(data) > 2000:
        raise ValueError("QR payload exceeds safe scannable capacity (2000 chars).")

    style = QR_STYLES.get(style_key, QR_STYLES["emerald"])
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

    # Render at high resolution (14px per module) for crisp retina clarity
    cell = max(10, min(16, 420 // n))
    quiet = 3 * cell
    qr_px = n * cell
    footer_h = 46
    width = qr_px + 2 * quiet
    height = qr_px + 2 * quiet + footer_h

    img = Image.new("RGB", (width, height), style["bg"])
    draw = ImageDraw.Draw(img)

    # Subtle outer frame
    draw.rounded_rectangle(
        [4, 4, width - 5, height - 5],
        radius=18,
        outline=style["card_border"],
        width=2,
    )

    # Reserve a small centered circle for the CipherVault shield emblem
    # (Error Correction H tolerates up to 30% occlusion; we keep center < 9%)
    center_min = (n // 2) - 2
    center_max = (n // 2) + 2

    shape = style["shape"]
    for r in range(n):
        t = r / max(1, n - 1)
        col = _lerp_color(style["grad_top"], style["grad_bottom"], t)
        for c in range(n):
            if not matrix[r][c]:
                continue
            if _in_finder(r, c, n):
                continue
            if center_min <= r <= center_max and center_min <= c <= center_max:
                continue

            x0 = quiet + c * cell
            y0 = quiet + r * cell
            x1 = x0 + cell - 1
            y1 = y0 + cell - 1
            pad = max(1, cell // 10)

            if shape == "circle":
                draw.ellipse([x0 + pad, y0 + pad, x1 - pad, y1 - pad], fill=col)
            elif shape == "diamond":
                cx = (x0 + x1) / 2
                cy = (y0 + y1) / 2
                rx = (cell / 2) - pad
                draw.polygon(
                    [(cx, cy - rx), (cx + rx, cy), (cx, cy + rx), (cx - rx, cy)],
                    fill=col,
                )
            else:
                draw.rounded_rectangle(
                    [x0 + pad, y0 + pad, x1 - pad, y1 - pad],
                    radius=max(2, cell // 3),
                    fill=col,
                )

    # Draw custom stylized finder eyes (top-left, top-right, bottom-left)
    finder_origins = [(0, 0), (0, n - 7), (n - 7, 0)]
    for fr, fc in finder_origins:
        fx0 = quiet + fc * cell
        fy0 = quiet + fr * cell
        fx1 = fx0 + 7 * cell - 1
        fy1 = fy0 + 7 * cell - 1
        draw.rounded_rectangle(
            [fx0, fy0, fx1, fy1],
            radius=int(cell * 1.6),
            outline=style["eye_outer"],
            width=cell,
        )
        ix0 = fx0 + 2 * cell
        iy0 = fy0 + 2 * cell
        ix1 = ix0 + 3 * cell - 1
        iy1 = iy0 + 3 * cell - 1
        draw.rounded_rectangle(
            [ix0, iy0, ix1, iy1],
            radius=int(cell * 0.9),
            fill=style["eye_inner"],
        )

    # Draw centered CipherVault Shield Emblem
    cx = quiet + (n * cell) // 2
    cy = quiet + (n * cell) // 2
    badge_r = int(cell * 2.55)
    draw.ellipse(
        [cx - badge_r, cy - badge_r, cx + badge_r, cy + badge_r],
        fill=style["bg"],
        outline=style["eye_outer"],
        width=2,
    )
    # Vector shield polygon inside center emblem
    s = int(badge_r * 0.58)
    shield_pts = [
        (cx, cy - s),
        (cx + s, cy - int(s * 0.55)),
        (cx + int(s * 0.85), cy + int(s * 0.35)),
        (cx, cy + s),
        (cx - int(s * 0.85), cy + int(s * 0.35)),
        (cx - s, cy - int(s * 0.55)),
    ]
    draw.polygon(shield_pts, outline=style["eye_outer"], fill=style["eye_inner"])
    # Tiny keyhole dot in the shield
    kr = max(2, s // 4)
    draw.ellipse([cx - kr, cy - kr, cx + kr, cy + kr], fill=style["bg"])

    # Footer hairline & caption
    fy = qr_px + 2 * quiet
    draw.line([(20, fy), (width - 20, fy)], fill=style["card_border"], width=1)
    safe_caption = (caption or "CIPHERVAULT")[:44].upper()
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
    return buf.getvalue()


def render_creative_qr_data_uri(
    data: str,
    style_key: str = "emerald",
    caption: str = "CIPHERVAULT · SCAN TO TRANSFER KEY",
) -> str:
    """Return a `data:image/png;base64,...` URI for inline display."""
    raw = render_creative_qr_png(data=data, style_key=style_key, caption=caption)
    b64 = base64.b64encode(raw).decode("ascii")
    return f"data:image/png;base64,{b64}"
