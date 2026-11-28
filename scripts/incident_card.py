"""Render branded, crawler-friendly incident share images."""

import datetime as dt
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

from threat_of_day import AMBER, DISPLAY, FG, INK, LINE, MONO, MUTED, RED, fit, wrap

WIDTH, HEIGHT = 1200, 630


def loss_label(row):
    amount = row.get("amount")
    if amount is None:
        return "Loss undisclosed"
    qualifier = ">" if row.get("lowerBound") else "≈"
    return f"{qualifier} ${amount:,.0f}"


@lru_cache(maxsize=1)
def background(root):
    img = Image.new("RGB", (WIDTH, HEIGHT), INK)
    draw = ImageDraw.Draw(img)
    for y in range(HEIGHT):
        shine = max(0, 1 - abs(y - 253) / 388)
        draw.line((0, y, WIDTH, y), fill=(5 + int(15 * shine), 5 + int(3 * shine), 6 + int(6 * shine)))
    for offset in range(800, 1650, 46):
        draw.line((offset, 100, offset - 300, 560), fill=(42, 21, 25))

    mark = Image.open(Path(root) / "static" / "logo-mark.png").convert("RGBA")
    mark.thumbnail((50, 50), Image.Resampling.LANCZOS)
    img.paste(mark, (62, 38), mark)
    art = Image.open(Path(root) / "static" / "logo-poster.jpg").convert("RGB")
    art.thumbnail((320, 286), Image.Resampling.LANCZOS)
    art_box = (818, 148, 818 + art.width, 148 + art.height)
    img.paste(ImageChops.lighter(img.crop(art_box), art), art_box[:2])

    draw = ImageDraw.Draw(img)
    draw.text((128, 38), "$CY", font=DISPLAY(33), fill=FG)
    start = 128 + draw.textlength("$CY", font=DISPLAY(33))
    draw.text((start, 38), "GON", font=DISPLAY(33), fill=RED)
    draw.text((129, 78), "GLOBAL THREAT MONITOR", font=MONO(14, "Bold"), fill=MUTED)
    draw.line((62, 116, 1138, 116), fill=LINE, width=2)
    draw.line((62, 116, 260, 116), fill=RED, width=2)
    draw.line((62, 541, 1138, 541), fill=LINE, width=2)
    draw.text((62, 563), "CYGON.XYZ", font=DISPLAY(31), fill=FG)
    draw.text((1138, 570), "SOURCES + LOSS TIMELINE", font=MONO(17), fill=MUTED, anchor="rt")
    return img


def render_card(root, target, row):
    img = background(str(root)).copy()
    draw = ImageDraw.Draw(img)
    stamp = dt.date.fromisoformat(row["date"]).strftime("%d %b %Y").upper().lstrip("0")
    draw.text((62, 150), f"CRYPTO INCIDENT  /  {stamp}", font=MONO(20, "Bold"), fill=RED)
    name = row["name"].upper()
    font = fit(draw, name, DISPLAY, 728, 82, 48)
    lines = wrap(draw, name, font, 728, 2)
    for index, line in enumerate(lines):
        name_font = fit(draw, line, DISPLAY, 728, font.size, 22)
        draw.text((62, 194 + 82 * index), line, font=name_font, fill=FG)

    label = row.get("amountLabel", "Reported loss").upper()
    draw.text((62, 388), label, font=MONO(20, "Bold"), fill=MUTED)
    amount = loss_label(row)
    if row.get("amount") is not None:
        amount += " USD"
    draw.text((62, 418), amount, font=fit(draw, amount, DISPLAY, 730, 69, 42), fill=AMBER)
    img.save(target, format="PNG", optimize=True)
