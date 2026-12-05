# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz the routing of the CLI ``target`` argument and PR URL parsing.

Both functions receive the same string, which comes from the command
line and so is not under the tool's control.

``parse_target`` documents that it returns ``(type, value)`` where "type
is "org" or "pr"" and "value is organization name for "org", or PR URL
for "pr"". Its security comment adds that a substring host check "is
unsafe because a host like ``github.com.evil.example`` would also match,
so parse the URL and compare the hostname against an explicit allowlist
of the GitHub web hosts".

``extract_pr_info_from_url`` documents that it returns "Tuple of
(owner, repo, pr_number) or None if invalid" for a URL of the form
``https://github.com/OWNER/REPO/pull(s)/NUMBER``.

Contract checked, for any input:

* neither function raises;
* ``parse_target`` returns a kind of exactly ``"org"`` or ``"pr"``;
* a ``"pr"`` value is the input without trailing slashes, and only an
  input holding ``/pull/`` or ``/pulls/`` routes as ``"pr"``;
* an input of the documented PR URL form, with that form in its URL
  path, an owner and repository of the characters GitHub allows in
  names (ASCII letters, digits, ``.``, ``_`` and ``-``), neither of them
  the dot segment ``.`` or ``..``, which GitHub refuses, and nothing but
  slashes after the number, routes as ``"pr"``, however many digits
  the number has; any other input holding ``/pull/`` or ``/pulls/``
  may route either way;
* an ``"org"`` value differs from the stripped input only when
  ``urlparse`` reports a hostname of exactly ``github.com`` or
  ``www.github.com``, and is then the first path segment, which must
  appear in the input after a ``/``;
* ``extract_pr_info_from_url`` returns exactly the owner, repository
  and number that a separate string-based reading of the documented
  URL form gives, or ``None`` when the input does not have that form or
  its number is too long for ``int`` (``sys.get_int_max_str_digits``).
  When anything other than slashes follows the number, as in
  ``.../pull/1@x``, the form is not in the URL path, as in
  ``.../o/r?next=/pull/1``, the owner or repository holds a character
  no GitHub name can, such as whitespace or a lone surrogate, or is a
  dot segment, as in ``.../o/../pull/1``, or the number is 0, which
  GitHub gives no pull request, or past GraphQL's 32-bit ``Int``, which
  the CLI sends it as, the URL may be accepted or refused: either
  ``None`` or that same reading holds;
* when ``extract_pr_info_from_url`` refuses the input,
  ``process_single_pr``, the path the CLI routes a ``"pr"`` target to,
  ends with exit status 1 before any request, and its output, written
  by the CLI's console class to a strict UTF-8 stream, opens with
  exactly the lines it prints for an invalid PR URL. They name the
  target as it reads: markup and emoji codes in it are text, and each
  character Unicode classes as other or separator, bar the ASCII space,
  appears as its Python escape (``\\udcff`` for the lone surrogate an
  undecodable byte in an argument decodes to, ``\\t`` for a tab), so
  nothing in the target can stop the stream, restyle the line or act
  on the terminal. What follows those lines, the CLI's report of the
  exit it raises, is not checked.

``main`` pins ``int``'s digit limit to CPython's default, so a fuzz run
or replay gives the same verdict whatever ``PYTHONINTMAXSTRDIGITS`` is.

Run ``python tests/fuzz/fuzz_pr_url.py`` from the repository root to
fuzz from the seeds, or pass files to replay them.
"""

from __future__ import annotations

import io
from itertools import takewhile
import os
from pathlib import Path
import string
import sys
import unicodedata
from urllib.parse import urlparse, urlsplit

_ROOT = Path(__file__).resolve().parents[2]
for _path in (_ROOT / "src", _ROOT):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from rich.console import Console  # noqa: E402
import typer  # noqa: E402

from pull_request_fixer import cli  # noqa: E402
from pull_request_fixer.cli import (  # noqa: E402
    extract_pr_info_from_url,
    parse_target,
)
from pull_request_fixer.git_config import GitConfigMode  # noqa: E402
from pull_request_fixer.models import FixOptions  # noqa: E402
from tests.fuzz._runner import decode, fuzz  # noqa: E402

GITHUB_HOSTS = ("github.com", "www.github.com")
PR_URL_PREFIXES = ("https://github.com/", "http://github.com/")
NAME_CHARS = frozenset(string.ascii_letters + string.digits + "._-")
# Path dot segments, which GitHub refuses as an owner or repository name.
DOT_SEGMENTS = (".", "..")
# GraphQL's Int, the type of the pullRequest number the CLI queries.
GRAPHQL_INT_MAX = 2**31 - 1
# urlsplit deletes these anywhere in a URL before splitting it.
URL_STRIPPED_CHARS = {ord("\t"): None, ord("\n"): None, ord("\r"): None}
# Wide enough that rich folds no line, as on a wide terminal.
CONSOLE_WIDTH = 1 << 20
SHORT_ESCAPES = {"\t": "\\t", "\n": "\\n", "\r": "\\r"}
SINGLE_PR_OPTIONS = FixOptions(
    fix_title=True,
    fix_body=False,
    fix_files=False,
    file_pattern=None,
    search_pattern=None,
    replacement="",
    remove_lines=False,
    context_start=None,
    context_end=None,
    pr_content_only=False,
    dry_run=False,
    show_diff=False,
    quiet=False,
    git_config_mode=GitConfigMode.USER_INHERIT,
    update_method="git",
)

SEEDS: tuple[bytes, ...] = (
    b"myorg",
    b"https://github.com/myorg",
    b"https://github.com/myorg/",
    b"https://www.GitHub.com/myorg/repo",
    b"github.com/myorg",
    b"http://github.com/owner/repo/pull/123",
    b"https://github.com/owner/repo/pull/123",
    b"https://github.com/owner/repo/pulls/7/",
    b"https://github.com/owner/repo/pull/0042/files",
    b"https://github.com/o/r/pull/1@x",
    b"https://github.com/o/r/pull/1/../../y",
    b"https://github.com/o/r/pull/\xd9\xa1\xd9\xa2",
    b"https://github.com/o/r/issues/5",
    b"https://GITHUB.com/o/r/pull/5",
    b"https://github.com.evil.example/evilorg",
    b"https://evil.example/github.com/evilorg",
    b"https://github.com@evil.example/evilorg",
    b"https://evil.example@github.com/realorg",
    b"https://github.com:443/myorg",
    b"https://github.com/my\norg",
    b"ftp://github.com/myorg",
    b"https://github.com//",
    b"http://[x",
    b"github.com/[",
    b"https://github.com\xef\xbc\x83/x",
    b"https://github.com/o/r/pull/" + b"9" * 4300,
    b"https://github.com/o/r/pull/" + b"1" * 4301,
    b"https://github.com/o\xed\xa0\x80/r/pull/3",
    b"https://github.com/o/r?next=/pull/1",
    b"https://github.com/o/r#/pull/1",
    b"https://github.com/o r/r/pull/4",
    b"https://github.com/o/../pull/1",
    b"https://github.com/./r/pull/2",
    b"https://github.com/o/r/pull/2147483647",
    b"https://github.com/o/r/pull/2147483648",
    b"https://github.com/o/r/pull/0",
    b"https://github.com/o/r/pulls/000/",
    b"https://github.com/o/r/pull/x\xed\xb3\xbf",
    b"https://github.com/o/r/pull/[/x]",
    b"https://github.com/o/r/pull/[b]x[/b] :thumbs_up:\t\x1b[0m"
    b"\xe2\x80\xa8\xf0\x9f\x98\x80\xf3\xa0\x80\x81\xc2\x85\xc2\xa0",
)


def _pr_form(pr_url: str) -> tuple[tuple[str, str, str] | None, bool]:
    """Read the documented PR URL form with string operations alone.

    Return the owner, repository and the number's digits, or ``None``,
    and whether the input is out of the strict form: anything other
    than slashes follows the number, the form is not in the URL path,
    as when it sits in the query, or the owner or repository holds a
    character no GitHub name can or is a dot segment.
    """
    prefix = next((p for p in PR_URL_PREFIXES if pr_url.startswith(p)), None)
    if prefix is None:
        return None, False
    parts = pr_url[len(prefix) :].split("/", 3)
    if len(parts) < 4:
        return None, False
    owner, repo, kind, tail = parts
    if not owner or not repo or kind not in ("pull", "pulls"):
        return None, False
    # re's \d matches exactly the characters str.isdecimal accepts.
    digits = "".join(takewhile(str.isdecimal, tail))
    if not digits:
        return None, False
    loose = (
        bool(tail[len(digits) :].strip("/"))
        or not NAME_CHARS.issuperset(owner + repo)
        or owner in DOT_SEGMENTS
        or repo in DOT_SEGMENTS
        or not urlsplit(pr_url).path.startswith(
            f"/{owner}/{repo}/{kind}/{digits}"
        )
    )
    return (owner, repo, digits), loose


def _expected_pr_info(
    pr_url: str,
) -> tuple[tuple[str, str, int] | None, bool]:
    """Return the reading of ``_pr_form`` with its number converted.

    The reading is ``None`` when the number has more digits than
    ``int`` converts; the flag is ``_pr_form``'s.
    """
    form, loose = _pr_form(pr_url)
    if form is None:
        return None, loose
    owner, repo, digits = form
    limit = sys.get_int_max_str_digits()
    if limit and len(digits) > limit:
        return None, loose
    return (owner, repo, int(digits)), loose


def _github_org(stripped: str) -> str | None:
    """Return the first path segment of a GitHub web URL, else None."""
    parse_input = stripped if "://" in stripped else f"//{stripped}"
    try:
        parsed = urlparse(parse_input)
        hostname = parsed.hostname
    except ValueError:
        # urlparse refuses the netloc, so this is no GitHub URL.
        return None
    if hostname not in GITHUB_HOSTS:
        return None
    org = parsed.path.lstrip("/").partition("/")[0]
    cleaned = stripped.translate(URL_STRIPPED_CHARS)
    if not org or f"/{org}" not in cleaned:
        return None
    return org


def verify_parse_target(target: str, result: object) -> None:
    """Raise AssertionError if ``result`` breaks parse_target's contract."""
    if type(result) is not tuple or len(result) != 2:
        raise AssertionError(f"{result!r} is not a (kind, value) tuple")
    kind, value = result
    if type(kind) is not str or kind not in ("org", "pr"):
        raise AssertionError(f"kind {kind!r} is neither 'org' nor 'pr'")
    if type(value) is not str:
        raise AssertionError(f"value {value!r} is not a string")
    stripped = target.rstrip("/")
    if kind == "pr" and "/pull/" not in stripped and "/pulls/" not in stripped:
        raise AssertionError(f"{target!r} routed as 'pr'")
    # Routing reads the path alone, so a number too long for int is
    # still a PR URL here.
    form, loose = _pr_form(target)
    if form is not None and not loose and kind != "pr":
        raise AssertionError(f"PR URL {target!r} routed as {kind!r}")
    org = None if kind == "pr" else _github_org(stripped)
    expected = org or stripped
    if value != expected:
        raise AssertionError(
            f"{target!r} gave {kind!r} value {value!r}, not {expected!r}"
        )


def verify_extract(pr_url: str, result: tuple[str, str, int] | None) -> None:
    """Raise AssertionError if ``result`` is not the documented reading."""
    expected, loose = _expected_pr_info(pr_url)
    # GitHub numbers pull requests from 1, and GraphQL's Int stops at
    # GRAPHQL_INT_MAX, so no pull request has a number outside them.
    no_pr = expected is not None and not 0 < expected[2] <= GRAPHQL_INT_MAX
    if result is None and (loose or no_pr):
        # Whether such an input is refused is left open.
        return
    if expected is None or result is None:
        if result is not expected:
            raise AssertionError(f"{pr_url!r}: got {result!r}, not {expected}")
        return
    if [type(item) for item in result] != [str, str, int] or (
        result != expected
    ):
        raise AssertionError(f"{pr_url!r}: got {result!r}, not {expected!r}")


def escaped(text: str) -> str:
    """Return ``text`` with its non-printing characters escaped.

    Those are the characters Unicode classes as other or separator, bar
    the ASCII space; each becomes its Python escape. The test uses
    ``unicodedata`` and its own spelling, not ``str.isprintable`` or
    ``ascii``.
    """
    parts = []
    for char in text:
        if char == " " or unicodedata.category(char)[0] not in "CZ":
            parts.append(char)
        elif char in SHORT_ESCAPES:
            parts.append(SHORT_ESCAPES[char])
        else:
            code = ord(char)
            letter, width = (
                ("x", 2)
                if code < 0x100
                else ("u", 4)
                if code < 0x10000
                else ("U", 8)
            )
            parts.append(f"\\{letter}{code:0{width}x}")
    return "".join(parts)


def expected_diagnostic(pr_url: str) -> str:
    """Return the lines the CLI prints for ``pr_url`` as an invalid URL."""
    shown = escaped(pr_url)
    return (
        f"\U0001f50d Processing PR: {shown}\n"
        "\U0001f527 Will fix: title\n"
        "\n"
        f"Error: Invalid PR URL: {shown}\n"
    )


def invalid_url_output(pr_url: str) -> tuple[object, str]:
    """Run the CLI's single-PR path on ``pr_url``; return its exit and output.

    The CLI's console is swapped for one of the same class writing to a
    strict UTF-8 stream, with no colour and no terminal environment, so
    the output depends on the input alone. The coroutine is stepped
    once, with no event loop: refusing the URL needs no I/O, and one
    that waits on any fails here instead of reaching the network.
    """
    buffer = io.BytesIO()
    stream = io.TextIOWrapper(
        buffer, encoding="utf-8", errors="strict", newline=""
    )
    strict = Console(
        file=stream,
        width=CONSOLE_WIDTH,
        color_system=None,
        force_terminal=False,
        force_jupyter=False,
        force_interactive=False,
        legacy_windows=False,
        _environ={},
    )
    production = cli.console
    cli.console = strict
    coroutine = cli.process_single_pr(
        pr_url,
        "token",
        SINGLE_PR_OPTIONS,
        blocked_only=True,
        bot_identity=False,
        disable_signing=False,
    )
    try:
        coroutine.send(None)
    except typer.Exit as exit_:
        code: object = exit_.exit_code
    except StopIteration:
        raise AssertionError("invalid PR URL processed without error") from None
    else:
        coroutine.close()
        raise AssertionError("invalid PR URL awaited I/O before refusal")
    finally:
        cli.console = production
    stream.flush()
    return code, buffer.getvalue().decode("utf-8")


def verify_diagnostic(pr_url: str, code: object, output: str) -> None:
    """Raise AssertionError unless the CLI refused ``pr_url`` as documented."""
    if type(code) is not int or code != 1:
        raise AssertionError(f"invalid PR URL exited with {code!r}, not 1")
    expected = expected_diagnostic(pr_url)
    if not output.startswith(expected):
        at = len(os.path.commonprefix([output, expected]))
        raise AssertionError(
            f"invalid PR URL diagnostic differs at {at}:"
            f" {output[at : at + 40]!r}, not {expected[at : at + 40]!r}"
        )


def check(data: bytes) -> None:
    """Run one fuzz input through both functions and their oracles."""
    target = decode(data)
    verify_parse_target(target, parse_target(target))
    info = extract_pr_info_from_url(target)
    verify_extract(target, info)
    if info is None:
        verify_diagnostic(target, *invalid_url_output(target))


def pin_digit_limit() -> int:
    """Pin int()'s digit limit to CPython's default; return the old one.

    The verdict on a long PR number depends on this limit, which
    ``PYTHONINTMAXSTRDIGITS`` or ``-X int_max_str_digits`` can change,
    so every entry point that checks seeds pins it first.
    """
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(sys.int_info.default_max_str_digits)
    return previous


def main() -> None:
    """Fuzz with Atheris; see the module docstring for usage."""
    import atheris

    pin_digit_limit()

    def start(args: list[str]) -> None:
        atheris.instrument_all()
        atheris.Setup(args, check)
        atheris.Fuzz()

    sys.exit(fuzz(sys.argv, SEEDS, start))


if __name__ == "__main__":
    main()
