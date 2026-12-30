"""Color the lab output in a terminal, and leave it plain anywhere else."""

import os
import sys


RED, GREEN, YELLOW, BLUE_UNDERLINE, BOLD = "1;38;5;203", "1;92", "1;93", "4;94", "1"
RESET = "\x1b[0m"
VERDICTS = {"Blocked": RED, "Block": RED, "Observed": YELLOW, "Allowed": GREEN, "Allow": GREEN}


def paint(text, style, stream=None):
    stream = stream or sys.stdout
    if not style or not stream.isatty() or os.environ.get("NO_COLOR"):
        return text
    start = f"\x1b[{style}m"
    # A link inside the text ends with a reset, so pick the color up again after it.
    return start + text.replace(RESET, RESET + start) + RESET


def verdict(word, text=None):
    return paint(text or word, VERDICTS.get(word))


def heading(title):
    return paint(f"=== {title} ===", BOLD)


def link(url, stream=None):
    # OSC 8 makes the URL clickable and leaves the address visible in plain text.
    stream = stream or sys.stdout
    if not stream.isatty():
        return url
    return f"\x1b]8;;{url}\x1b\\{paint(url, BLUE_UNDERLINE, stream)}\x1b]8;;\x1b\\"


def warn(text):
    print(paint(text, YELLOW, sys.stderr), file=sys.stderr)
