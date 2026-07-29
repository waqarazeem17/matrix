"""Generate matrix.ico from the tray icon's own drawing code.

    python scripts\make_icon.py

Imports matrix.tray._icon_image, so the executable icon and the system-tray icon are
literally the same design -- there is no second copy of the logo to fall out of sync.
Windows picks the closest size from the .ico, so all the common ones are included.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from matrix.tray import _icon_image  # noqa: E402

SIZES = (16, 24, 32, 48, 64, 128, 256)

if __name__ == "__main__":
    out = Path(__file__).resolve().parent.parent / "matrix.ico"
    images = [_icon_image(size) for size in SIZES]
    # Pillow writes every supplied size into the one .ico file.
    images[-1].save(out, format="ICO",
                    sizes=[(s, s) for s in SIZES],
                    append_images=images[:-1])
    print(f"wrote {out}  ({out.stat().st_size} bytes, sizes: "
          f"{', '.join(str(s) for s in SIZES)})")
