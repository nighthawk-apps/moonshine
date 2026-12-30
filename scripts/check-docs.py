#!/usr/bin/env python3
"""Fail when the docs disagree with the code.

Checks every tracked Markdown file (except the changelog):

- links to other files in the repository point at something that exists;
- the versions, protocol number and pins in FACTS match the source they come from;
- the phrases in STALE, which describe things that are gone, do not come back.
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Files that describe the past on purpose.
HISTORY = ("CHANGELOG.md",)
SKIP = ("third_party/", "vendor/", "changelog.d/", "node_modules/")


def read(path, pattern):
    match = re.search(pattern, (ROOT / path).read_text(), re.M)
    if not match:
        sys.exit(f"check-docs: no match for {pattern!r} in {path}")
    return match.group(1)


VERSION = read("Cargo.toml", r'^version = "(.+)"')
PROTO = read("src/client.rs", r'CLIENT_PROTO_VERSION: &str = "(.+)"')
PIN = read(".github/workflows/ci.yml", r"DARKFI_PIN: ([0-9a-f]{40})$")
BLACKHAWK = read("Cargo.lock", r'name = "blackhawk-scan"\nversion = "(.+)"')
CHAT_FRAMES = read("Cargo.lock", r'name = "blackhawk-chat-frames"\nversion = "(.+)"')
LIGHTWALLETD = read("Cargo.lock", r'name = "darkfi-lightwalletd"\nversion = "(.+)"')

# (what, the value from the code, a pattern whose first group must equal it)
FACTS = [
    ("version", VERSION, r"^\*\*(\d+\.\d+\.\d+)\*\*"),
    ("blackhawk version", BLACKHAWK, r"`blackhawk-(?:unifomr|scan)`(?:\]\([^)]*\))? `(0\.\d+\.\d+)`"),
    ("blackhawk-chat-frames version", CHAT_FRAMES, r"`blackhawk-chat-frames`(?:\]\([^)]*\))? `(0\.\d+\.\d+)`"),
    ("lightwalletd version", LIGHTWALLETD, r"`darkfi-lightwalletd` `(\d+\.\d+\.\d+)`"),
    ("proto version", PROTO, r"[Pp]roto(?:col)?(?: major| version)?(?: is)? `(\d+\.\d+\.\d+)`"),
    ("proto major", PROTO.split(".")[0], r"[Pp]roto(?:col)? major `?(\d+)(?:\.x)?`?"),
    ("DarkFi pin", PIN[:9], r"[Pp]in `([0-9a-f]{9})`"),
    ("DarkFi pin", PIN, r"Current pin: `([0-9a-f]{40})`"),
]
STALE = [
    (r"UnifOMR v[1-35-9]", "the protocol is UnifOMR v4"),
    (r"unifomr-v[1-35-9]", "the wire capability is `unifomr-v4`"),
    (r"(?i)strict[_ -](?:unif)?omr", "the mode is UnifOMR v4 (`--unifomr-v4`)"),
    (
        r"RegisterDetectionKey|GetUnifOmrDigestFromPool|FetchPirMessages|RegisterOmrClue|GetClueKeyBucket",
        "removed v3 RPC name",
    ),
    (r"unifomr_mvp_limits", "the protocol doc is `docs/unifomr-v4.md`"),
    (r"--experimental-unifomr", "replaced by `--unifomr-v4`"),
    (r"experimental_unifomr", "replaced by `unifomr_v4`"),
    (r"--unifomr(?!-v4)", "replaced by `--unifomr-v4`"),
    (r"--no-omr", "removed; sends use uniform v4 clue placement"),
    (r"darkfi[-_]mobile[-_]ffi(?!-(?:android|ios)\.sh)", "the crate is `blackhawk`"),
    (r"src/(?:sync|unifomr)\.rs", "the sync engine is in `src/sync/`"),
    (r"[Ss]upplemental trial", "UnifOMR v4 never falls back to trial decryption"),
]


def main():
    errors = []
    files = subprocess.run(
        ["git", "-C", ROOT, "ls-files", "--cached", "--others", "--exclude-standard", "*.md"],
        capture_output=True, text=True, check=True,
    ).stdout.split("\n")
    for name in filter(None, files):
        path = ROOT / name
        if name.startswith(SKIP) or not path.exists():
            continue
        text = path.read_text()
        for match in re.finditer(r"\]\(<?([^)\s>]+)>?\)", text):
            target = match.group(1).split("#")[0]
            if not target or re.match(r"[a-z]+:", target):
                continue
            if not (path.parent / target).exists():
                errors.append(f"{name}:{line(text, match)}: broken link {match.group(1)}")
        if name in HISTORY:
            continue
        for what, value, pattern in FACTS:
            for match in re.finditer(pattern, text, re.M):
                if match.group(1) != value:
                    errors.append(f"{name}:{line(text, match)}: {what} {match.group(1)}, the code says {value}")
        for pattern, why in STALE:
            for match in re.finditer(pattern, text):
                errors.append(f"{name}:{line(text, match)}: '{match.group(0)}': {why}")
    print("\n".join(errors) if errors else f"check-docs: ok ({VERSION}, proto {PROTO}, DarkFi {PIN[:9]})")
    return 1 if errors else 0


def line(text, match):
    return text.count("\n", 0, match.start()) + 1


if __name__ == "__main__":
    sys.exit(main())
