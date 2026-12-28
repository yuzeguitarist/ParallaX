"""Write every file under assets/logo.

    python3 scripts/brand/build.py --fonts ~/Library/Fonts

Needs fontTools, rsvg-convert, and the Inter and JetBrains Mono files named in typeset.py.
"""

import argparse
import subprocess
from pathlib import Path

import figures
from palette import ON_DARK, ON_LIGHT
from typeset import Typesetter

ASSETS = Path(__file__).resolve().parents[2] / "assets" / "logo"
LOGO_WIDTHS = (1024, 2048)
ICON_WIDTHS = (16, 32, 64, 128, 256, 512, 1024)


def bitmap(drawing, width, name):
    subprocess.run(["rsvg-convert", "--width", str(width), "--output", ASSETS / "png" / f"{name}.png"],
                   input=drawing.encode(), check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fonts", required=True, type=lambda p: Path(p).expanduser(), help="folder with the font files")
    fonts = parser.parse_args().fonts
    for folder in ("svg", "png"):
        (ASSETS / folder).mkdir(parents=True, exist_ok=True)

    logos, icons, moving = figures.logos(), figures.icons(), {}
    for ground, colours in (("dark", ON_DARK), ("light", ON_LIGHT)):
        moving[f"parallax-motion-on-{ground}"] = figures.moving_logo(colours)
        moving[f"parallax-routes-on-{ground}"] = figures.routes(colours, Typesetter(fonts))

    for name, drawing in {**logos, **icons, **moving}.items():
        (ASSETS / "svg" / f"{name}.svg").write_text(drawing)
    for drawings, widths in ((logos, LOGO_WIDTHS), (icons, ICON_WIDTHS)):
        for name, drawing in drawings.items():
            for width in widths:
                bitmap(drawing, width, f"{name}-{width}")
    bitmap(figures.social(ON_DARK, Typesetter(fonts)), 1280, "parallax-social-preview")


if __name__ == "__main__":
    main()
