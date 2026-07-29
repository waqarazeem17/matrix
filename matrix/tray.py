"""System tray icon. Lives in the hidden-icons area; click to open the dashboard."""
from __future__ import annotations

import os
import webbrowser

import pystray
from PIL import Image, ImageDraw

from . import config


def _icon_image(size: int = 64) -> Image.Image:
    """The Matrix logo: a terminal-green M on a dark rounded tile.

    Drawn from line segments rather than shipped as a bitmap, so it stays crisp at every
    size Windows asks for -- 16px in the tray, 256px in Explorer. scripts/make_icon.py
    calls this same function to build matrix.ico, which is why the executable icon and the
    tray icon cannot drift apart.
    """
    scale = size / 64          # geometry below is authored at 64px
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((2 * scale, 2 * scale, size - 3 * scale, size - 3 * scale),
                        radius=max(2, int(10 * scale)), fill=(4, 10, 8, 255),
                        outline=(0, 255, 102, 120), width=max(1, int(scale)))
    d.line([(16 * scale, 50 * scale), (16 * scale, 15 * scale), (32 * scale, 36 * scale),
            (48 * scale, 15 * scale), (48 * scale, 50 * scale)],
           fill=(0, 255, 102, 255), width=max(2, int(6 * scale)), joint="curve")
    return img


def run(store, cfg) -> None:
    url = f"http://127.0.0.1:{cfg['port']}/"

    def open_dashboard(*_):
        webbrowser.open(url)

    def open_history(*_):
        os.startfile(config.HISTORY_DIR)

    def open_config(*_):
        os.startfile(config.write_default_config())

    def toggle_pause(*_):
        store.paused = not store.paused

    def quit_all(icon, *_):
        store.add_event("system", "stop", detail="quit from tray")
        icon.visible = False
        icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem("Open Matrix dashboard", open_dashboard, default=True),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(lambda item: "Resume monitoring" if store.paused
                         else "Pause monitoring", toggle_pause),
        pystray.MenuItem("Open CSV history folder", open_history),
        pystray.MenuItem("Edit config", open_config),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit", quit_all),
    )
    icon = pystray.Icon("matrix", _icon_image(), "Matrix — activity monitor", menu)
    icon.run()  # blocks the main thread until Quit
