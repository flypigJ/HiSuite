"""Package the Boosternet icon and SceneBoard layers for Windows.

Run with Pillow and resvg-py. No font substitution or hand-drawn traffic shapes.
"""
import hashlib
import io
from pathlib import Path

from PIL import Image
import resvg_py

assets = Path(__file__).resolve().parents[1] / "src/Desktop/Assets"
sources = assets / "Firmware"
tray = sources / "communicationshare.png"
if hashlib.sha256(tray.read_bytes()).hexdigest() != "c7e40c19ded36ef71ef426478150e9dc254e7fecfd7008e32911fa39462f3e42":
    raise ValueError("Unexpected communicationshare.png")

with Image.open(tray) as original:
    # The blue tile already fills Windows' slot. Give the thin white mark
    # about 25 of its 32 pixels at 200%, keeping the firmware's alpha mask.
    rgba = original.convert("RGBA")
    icon = rgba.resize(rgba.size, Image.Resampling.LANCZOS, box=(18, 18, 110, 110))
    icon.putalpha(rgba.getchannel("A"))
    icon.save(assets / "communicationshare.ico", sizes=[(s, s) for s in (16, 20, 24, 28, 32, 40, 48, 64, 128)])

exit_icon = (sources / "collect_ic_public_exit.svg").read_text(encoding="utf-8")
(assets / "exit.png").write_bytes(resvg_py.svg_to_bytes(svg_string=exit_icon, width=96, height=96))

# Keep the original shared 98 x 64 coordinate system. Row order matches SignalArtwork.
layers = ([f"{level}_lang" for level in range(6)] +
          [f"type_{radio}g_lang" for radio in range(2, 6)] +
          ["up_down_none", "up", "down", "up_down"])
sheet = Image.new("RGBA", (196, 128 * len(layers)))
for row, suffix in enumerate(layers):
    svg = (sources / f"ic_statusbar_signal_{suffix}.svg").read_text(encoding="utf-8")
    data = resvg_py.svg_to_bytes(svg_string=svg, width=196, height=128)
    with Image.open(io.BytesIO(data)) as layer:
        sheet.paste(layer, (0, row * 128))
sheet.save(assets / "signal-layers.png")
