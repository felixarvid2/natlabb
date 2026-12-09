#!/usr/bin/env python3
"""Väljer nästa uppgift åt agenten (bara DeepSeek, ingen eskalering).

Nästa uppgift är den första olösta raden (`- [ ] ...`) som inte är markerad `(claimed: claude)`.
HTML-kommentarer (`<!-- ... -->`) räknas inte, så ett exempel i kommentar i BACKLOG.md blir ingen
uppgift. Finns ingen uppgift skrivs `task=` (tomt) och jobbet hoppar över agenten helt.

Användning:
  choose.py decide --backlog BACKLOG.md
      Skriver raden `task=...` (läggs också till i $GITHUB_OUTPUT).
"""

import argparse
import os
import re
import sys

# Uppgifter som en Claude-session arbetar med; agenten hoppar över dem (se PROMPT.md).
CLAIMED = "(claimed: claude)"
OPEN_TASK = re.compile(r"^\s*-\s*\[ \]\s+\S")
COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def normalize(text):
    text = re.sub(r"^\s*-\s*\[[ xX]\]\s*", "", text or "")
    return " ".join(text.split())


def first_open_task(backlog_text):
    """Första raden i den första olösta uppgiften som ingen markering utesluter, eller None."""
    text = COMMENT.sub("", backlog_text or "")
    for line in text.splitlines():
        if OPEN_TASK.match(line) and CLAIMED not in line:
            return normalize(line)
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decide")
    d.add_argument("--backlog", required=True)
    args = ap.parse_args(argv)

    try:
        with open(args.backlog, encoding="utf-8") as f:
            backlog = f.read()
    except OSError:
        backlog = ""
    task = (first_open_task(backlog) or "").replace("\n", " ")[:500]
    line = f"task={task}\n"
    sys.stdout.write(line)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
