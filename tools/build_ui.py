#!/usr/bin/env python3
"""Generates web_ui.h from web/panel.html.

The web panel is edited as plain HTML in web/panel.html and embedded in the
firmware gzip-compressed (about 4x smaller in flash and over the air). Run this
after every change to the panel and commit both files:

    python3 tools/build_ui.py            # regenerate web_ui.h
    python3 tools/build_ui.py --check    # fail if web_ui.h is out of date
"""
import gzip
import hashlib
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "web", "panel.html")
OUT = os.path.join(ROOT, "web_ui.h")


def render() -> str:
    with open(SRC, "rb") as f:
        html = f.read()
    buf = io.BytesIO()
    # mtime=0 and no filename keep the output byte-for-byte reproducible.
    with gzip.GzipFile(filename="", fileobj=buf, mode="wb", compresslevel=9, mtime=0) as gz:
        gz.write(html)
    data = buf.getvalue()
    etag = hashlib.sha256(data).hexdigest()[:16]

    lines = []
    for i in range(0, len(data), 20):
        lines.append("  " + ",".join("0x%02x" % b for b in data[i:i + 20]) + ",")

    return (
        "#pragma once\n"
        "#include <Arduino.h>\n"
        "\n"
        "// GENERATED FILE - do not edit. Source: web/panel.html\n"
        "// Regenerate with: python3 tools/build_ui.py\n"
        "// DaUmBlock web panel, gzip-compressed (%d bytes of HTML -> %d bytes).\n"
        "\n"
        "#define WEB_UI_GZ_LEN %dU\n"
        "#define WEB_UI_ETAG \"\\\"%s\\\"\"\n"
        "\n"
        "static const uint8_t WEB_UI_GZ[] PROGMEM = {\n"
        "%s\n"
        "};\n" % (len(html), len(data), len(data), etag, "\n".join(lines))
    )


def main() -> int:
    text = render()
    if "--check" in sys.argv[1:]:
        try:
            with open(OUT, "r", encoding="utf-8") as f:
                current = f.read()
        except FileNotFoundError:
            current = ""
        if current != text:
            print("web_ui.h is out of date: run python3 tools/build_ui.py", file=sys.stderr)
            return 1
        print("web_ui.h is up to date")
        return 0
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    size = text.split("WEB_UI_GZ_LEN ")[1].split("U")[0]
    print("web_ui.h written (%s bytes gzip)" % size)
    return 0


if __name__ == "__main__":
    sys.exit(main())
