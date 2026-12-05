# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz the commit message parsing that writes PR titles and descriptions.

``parse_commit_message`` documents that it "Removes trailers like
'Signed-off-by:', 'Co-authored-by:', etc." and returns "Tuple of
(subject, body) where body has trailers removed". The message is
authored by whoever made the commit, not by this tool.

Contract checked, for any input:

* it never raises;
* ``subject == message.split("\\n")[0].strip()``;
* ``body`` has no leading or trailing whitespace;
* ``body`` is the rest of the message from its first non-whitespace
  character, cut where only blank lines and trailer lines follow; so
  its last line is no trailer, no other line is lost, and a message
  with no trailer lines keeps its whole body, stripped.

A trailer line is one that, stripped, starts with one of the names the
function lists followed by a colon, compared with ``re.IGNORECASE`` as
the function compares it.

Run ``python tests/fuzz/fuzz_commit_message.py`` from the repository
root to fuzz from the seeds, or pass files to replay them.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys

_ROOT = Path(__file__).resolve().parents[2]
for _path in (_ROOT / "src", _ROOT):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from pull_request_fixer.cli import parse_commit_message  # noqa: E402
from tests.fuzz._runner import decode, fuzz  # noqa: E402

TRAILER_NAMES = (
    "Signed-off-by",
    "Co-authored-by",
    "Reviewed-by",
    "Tested-by",
    "Acked-by",
    "Cc",
    "Reported-by",
    "Suggested-by",
    "Fixes",
    "See-also",
    "Link",
    "Bug",
    "Change-Id",
)
TRAILER = re.compile(
    "(?:" + "|".join(map(re.escape, TRAILER_NAMES)) + "):", re.IGNORECASE
)

SEEDS: tuple[bytes, ...] = (
    b"",
    b"Fix: Subject only",
    b"  Subject with spaces  \n",
    b"Fix: Widget\n\nExplain the change.\n\n"
    b"Signed-off-by: Jane Doe <jane@example.com>\n"
    b"Change-Id: I0123456789abcdef0123456789abcdef01234567\n",
    b"Feat: Thing\n\nBody line one\nCc: someone\nBody line three\n",
    b"Chore: Only trailers\n\nsigned-off-by: a\nCO-AUTHORED-BY: b\n\n",
    b"S\n\n   indented first line\n  last line  \n\n\nLink: x",
    b"S\r\n\r\nBody\r\nReviewed-by: r\r\n",
    b"S\nBody\n\xc5\xbfigned-off-by: long s\nAc\xe2\x84\xaaed-by: kelvin",
    b"S\nBody\nSigned-off-by \nFixes:\n\n",
    b"S\n\n\xe2\x80\xa8\xc2\x85Body\xe2\x80\xa8\n\x1c",
    b"S\xed\xa0\x80\n\nBody\xff\n",
    b"S\n\n" + b"Body line\nBug: 1\n" * 300 + b"Tested-by: t\n",
    # A million blank lines before the body took over 10 s to skip.
    b"S\n" + b"\n" * 1_000_000 + b"Body\n",
)


def _blank_or_trailer(line: str) -> bool:
    stripped = line.strip()
    return not stripped or TRAILER.match(stripped) is not None


def _differs_at(left: str, right: str) -> int:
    """Return the first offset where ``left`` and ``right`` differ."""
    return next(
        (
            i
            for i, (a, b) in enumerate(zip(left, right, strict=False))
            if a != b
        ),
        min(len(left), len(right)),
    )


def verify(message: str, result: object) -> None:
    """Raise AssertionError if ``result`` breaks the documented contract.

    Messages name lengths and offsets, not values: an input can run to
    megabytes, and the fuzz job keeps only the end of a long log.
    """
    if type(result) is not tuple or len(result) != 2:
        raise AssertionError(
            f"{type(result).__name__} is not a (subject, body) tuple"
        )
    subject, body = result
    if type(subject) is not str or type(body) is not str:
        raise AssertionError(
            f"result holds {type(subject).__name__} and"
            f" {type(body).__name__}, not two str"
        )
    first, _, rest = message.partition("\n")
    if subject != first.strip():
        raise AssertionError(
            f"subject of {len(subject)} chars differs from the stripped"
            f" first line at offset {_differs_at(subject, first.strip())}"
        )
    if body != body.strip():
        raise AssertionError(f"body of {len(body)} chars is not stripped")
    if not body:
        kept = next(
            (
                index
                for index, line in enumerate(rest.split("\n"))
                if not _blank_or_trailer(line)
            ),
            None,
        )
        if kept is not None:
            raise AssertionError(
                f"empty body, though body line {kept} is no trailer"
            )
        return
    start = len(rest) - len(rest.lstrip())
    if rest[start : start + len(body)] != body:
        offset = _differs_at(body, rest[start : start + len(body)])
        raise AssertionError(
            f"body of {len(body)} chars differs at offset {offset} from"
            f" the message body starting {start} chars after the subject"
        )
    if _blank_or_trailer(body.rpartition("\n")[2]):
        raise AssertionError(f"body of {len(body)} chars ends in a trailer")
    tail_head, _, tail = rest[start + len(body) :].partition("\n")
    if tail_head.strip() or not all(
        _blank_or_trailer(line) for line in tail.split("\n")
    ):
        raise AssertionError(
            f"body ends {start + len(body)} chars after the subject,"
            " before text that is no trailer"
        )


def check(data: bytes) -> None:
    """Run one fuzz input through the parser and its oracle."""
    message = decode(data)
    verify(message, parse_commit_message(message))


def main() -> None:
    """Fuzz with Atheris; see the module docstring for usage."""
    import atheris

    def start(args: list[str]) -> None:
        atheris.instrument_all()
        atheris.Setup(args, check)
        atheris.Fuzz()

    sys.exit(fuzz(sys.argv, SEEDS, start))


if __name__ == "__main__":
    main()
