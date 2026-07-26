"""System tray icon. Lives in the hidden-icons area; click to open the dashboard."""
from __future__ import annotations

import os
import webbrowser

import pystray
from PIL import Image, ImageDraw

from . import config


def _icon_image() -> Image.Image:
    """A green M drawn from line segments -- crisper than a bitmap font at 64px, and no
    asset file to ship."""
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((2, 2, 61, 61), radius=10, fill=(4, 10, 8, 255),
                        outline=(0, 255, 102, 120))
    d.line([(16, 50), (16, 15), (32, 36), (48, 15), (48, 50)],
           fill=(0, 255, 102, 255), width=6, joint="curve")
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
