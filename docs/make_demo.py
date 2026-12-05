#!/usr/bin/env python3
"""Generate docs/demo.gif: a fake terminal drawn with Pillow from REAL Codack
output recorded in docs/demo_*.ansi (no screen capture, no metadata in the
GIF). Target is a local, fully fabricated demo site + fake TCP listeners —
never a real external host.

Re-record the outputs (against your own disposable local demo target only):
    cd docs
    script -qec "stty cols 110; python3 ../codack.py http://127.0.0.1:8000/ -m leak --no-color" /dev/null | tr -d '\\r' > demo_1.ansi
    script -qec "stty cols 110; python3 ../codack.py http://127.0.0.1:8000/ -m mirror -o ./codack-demo-out --no-color" /dev/null | tr -d '\\r' > demo_2.ansi
    script -qec "stty cols 110; python3 ../codack.py 127.0.0.1 -m port -p 2222,3690,8000,9418 --no-color" /dev/null | tr -d '\\r' > demo_3.ansi

Usage: python3 docs/make_demo.py   (needs Pillow)
"""
import re
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13)
CW, CH = 8, 17
COLS, ROWS = 126, 22
W, H = COLS * CW + 20, ROWS * CH + 44
BG, FG, BAR = (26, 20, 16), (215, 208, 198), (46, 36, 28)
LIGHT = (255, 214, 170)  # orange-tinted cursor/typed-text, matches the tool's palette
ANSI = re.compile(r"\x1b\[([0-9;]*)m")


def xterm256(n):
    """xterm 256-color index -> RGB."""
    if n < 16:
        base = [(0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16), (36, 114, 200),
                (188, 63, 188), (17, 168, 205), (229, 229, 229)]
        return base[n % 8]
    if n >= 232:
        v = 8 + (n - 232) * 10
        return (v, v, v)
    n -= 16
    lv = [0, 95, 135, 175, 215, 255]
    return (lv[n // 36], lv[(n // 6) % 6], lv[n % 6])


def parse(text):
    """ANSI text -> list of lines, each a list of (char, color)."""
    lines, cur, col, pos = [], [], FG, 0

    def put(chunk):
        nonlocal cur
        for ch in chunk:
            if ch == "\n":
                lines.append(cur)
                cur = []
            else:
                cur.append((ch, col))

    for m in ANSI.finditer(text):
        put(text[pos:m.start()])
        pos = m.end()
        p = m.group(1)
        if p in ("0", ""):
            col = FG
        elif p.startswith("38;5;"):
            col = xterm256(int(p.split(";")[2]))
    put(text[pos:])
    if cur:
        lines.append(cur)
    return lines


def render(lines, cursor=True):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 24], fill=BAR)
    for i, c in enumerate([(200, 70, 60), (210, 180, 60), (120, 90, 200)]):
        d.ellipse([10 + i * 18, 7, 20 + i * 18, 17], fill=c)
    d.text((W // 2 - 55, 5), "codack - demo", font=FONT, fill=(205, 160, 120))
    lines = lines[-ROWS:]
    for y, line in enumerate(lines):
        for x, (ch, col) in enumerate(line[:COLS]):
            d.text((10 + x * CW, 32 + y * CH), ch, font=FONT, fill=col)
    if cursor and lines:
        x0 = 10 + min(len(lines[-1]), COLS) * CW
        y0 = 32 + (len(lines) - 1) * CH
        d.rectangle([x0, y0, x0 + CW - 2, y0 + CH - 3], fill=(255, 150, 60))
    return im


frames, durs = [], []


def add(lines, ms, cursor=True):
    frames.append(render(lines, cursor))
    durs.append(ms)


def typed(lines, text, ms=45):
    for i in range(1, len(text) + 1):
        add(lines[:-1] + [lines[-1] + [(c, LIGHT) for c in text[:i]]], ms)
    lines[-1] = lines[-1] + [(c, LIGHT) for c in text]


def scene(cmd, ansi_file, line_ms=(110, 230), hold=2600, note=None):
    screen = [[(c, (190, 150, 110)) for c in "$ "]]
    add(screen, 500)
    typed(screen, cmd)
    add(screen, 500, False)
    out = [ln for ln in parse((HERE / ansi_file).read_text())]
    banner_rows = 5 if ansi_file == "demo_1.ansi" else 0
    for i, ln in enumerate(out):
        screen.append(ln)
        add(screen, line_ms[0] if i < banner_rows else line_ms[1], False)
    if note:
        screen += [[], [(c, (150, 125, 100)) for c in note]]
        add(screen, 300, False)
    add(screen, hold, False)


scene("codack.py http://127.0.0.1:8000/ -m leak", "demo_1.ansi")
scene("codack.py http://127.0.0.1:8000/ -m mirror", "demo_2.ansi", hold=2800)
scene("codack.py 127.0.0.1 -m port -p 2222,3690,8000,9418", "demo_3.ansi", hold=3200,
      note="# local demo target + fabricated listeners only, never a real host")

frames[0].save(HERE / "demo.gif", save_all=True, append_images=frames[1:], duration=durs,
               loop=0, optimize=True)
print(f"{len(frames)} frames -> docs/demo.gif")
