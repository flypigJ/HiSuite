"""Render handset SceneBoard paths with the proportions of the supplied status-bar reference."""
import argparse
import io
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont
import resvg_py


def render(folder, font_path):
    scale = 8
    font = ImageFont.truetype(str(font_path), 17 * scale)
    # Pixel bounds relative to one SIM indicator in the reference image.
    columns = [(7, 20, 6, 9), (15, 17, 6, 12), (24, 13, 6, 16),
               (33, 8, 6, 21), (42, 1, 6, 28)]
    for level, source in enumerate(("no", "1", "2", "3", "4", "full")):
        svg = (folder / f"ic_statusbar_signal_{source}.svg").read_text(encoding="utf-8")
        mask = Image.open(io.BytesIO(resvg_py.svg_to_bytes(svg_string=svg, width=688, height=480))).getchannel("A")
        for badge in ("", "2G", "3G", "4G", "5G"):
            canvas = Image.new("L", (48 * scale, 48 * scale))
            # Center the bars alone or reserve the upper-left corner for a reported radio type.
            shift = 0 if badge else -3
            for i, (x, y, w, h) in enumerate(columns):
                left = (30 + 10 * i) * scale
                stripe = mask.crop((left, 0, left + 10 * scale, mask.height))
                bar = stripe.crop(stripe.getbbox()).resize((w * scale, h * scale), Image.Resampling.LANCZOS)
                canvas.paste(bar, ((x + shift) * scale, (9 + y) * scale))
            if badge:
                draw = ImageDraw.Draw(canvas)
                draw.text((0, 9 * scale), badge, font=font, fill=255, anchor="lt")
            for theme, color in (("light", 0), ("dark", 255)):
                # The shell reserves a square slot. Reduce the handset status-bar padding
                # and keep the inactive bars legible even in its 16-pixel frame.
                content = canvas.crop(((0 if badge else 4) * scale, 9 * scale,
                                       (48 if badge else 45) * scale, 39 * scale))
                content = content.point(lambda a: round(a * 2.35) if a <= 51 else round(120 + (a - 51) * 135 / 204))
                ink = Image.new("RGBA", (64, 64), (color, color, color, 0))
                alpha = Image.new("L", ink.size)
                alpha.paste(content.resize((64, 56), Image.Resampling.LANCZOS), (0, 4))
                ink.putalpha(alpha)
                suffix = "-" + badge if badge else ""
                ink.save(
                    folder / f"{theme}-{level}{suffix}.ico",
                    sizes=[(s, s) for s in (16, 20, 24, 32, 40, 48, 64)])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--font", type=Path, default=Path("C:/Windows/Fonts/segoeuib.ttf"))
    render(Path(__file__).resolve().parents[1] / "src/Desktop/Assets", parser.parse_args().font)
