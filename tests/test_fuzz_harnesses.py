# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Replay the fuzz seeds without Atheris, and prove each oracle can fail."""

from __future__ import annotations

import asyncio
import contextlib
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest
from rich.errors import MarkupError

from pull_request_fixer import cli
from pull_request_fixer.github_client import GitHubClient
from tests.fuzz import _runner, fuzz_commit_message, fuzz_pr_url, fuzz_sanitize

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from types import ModuleType

CLI_CONSOLE = cli.console

HARNESSES: tuple[ModuleType, ...] = (
    fuzz_pr_url,
    fuzz_sanitize,
    fuzz_commit_message,
)
REPO_ROOT = Path(__file__).resolve().parent.parent
DISCOVERY_TEXT = "import " + "atheris"


@pytest.fixture(autouse=True)
def digit_limit() -> Iterator[None]:
    """Check under the digit limit ``fuzz_pr_url.main`` pins, then restore."""
    previous = fuzz_pr_url.pin_digit_limit()
    yield
    sys.set_int_max_str_digits(previous)


# Seeds that reproduce defects the harnesses found, until each is fixed.
KNOWN_DEFECTS: dict[bytes, tuple[type[Exception], str]] = {
    b"http://[x": (
        ValueError,
        "parse_target raises on an unparsable netloc",
    ),
    b"https://github.com\xef\xbc\x83/x": (
        ValueError,
        "parse_target raises on a netloc invalid under NFKC",
    ),
    b"https://github.com/o/r/pull/" + b"1" * 4301: (
        ValueError,
        "extract_pr_info_from_url raises past int's digit limit",
    ),
    fuzz_sanitize.SEEDS[16]: (
        AssertionError,
        "_sanitize_message leaves part of a fine-grained token",
    ),
    fuzz_sanitize.SEEDS[17]: (
        AssertionError,
        "_sanitize_message leaves a URL password after a token-like run",
    ),
    **{
        fuzz_sanitize.SEEDS[index]: (
            AssertionError,
            "_sanitize_message leaves the tail of overlapping tokens",
        )
        for index in (0, 1, 2, 5, 9, 10, 18, 19, 20, 21, 22)
    },
    b"https://github.com/my\norg": (
        AssertionError,
        "process_single_pr prints a newline in the target as it is",
    ),
    fuzz_pr_url.SEEDS[37]: (
        UnicodeEncodeError,
        "process_single_pr writes a surrogate to a strict stream",
    ),
    fuzz_pr_url.SEEDS[38]: (
        MarkupError,
        "process_single_pr reads the target as rich markup",
    ),
    fuzz_pr_url.SEEDS[39]: (
        AssertionError,
        "process_single_pr lets rich rewrite the target",
    ),
}


def _seed_params() -> list[object]:
    params: list[object] = []
    for harness in HARNESSES:
        name = harness.__name__.rpartition(".")[2]
        for index, seed in enumerate(harness.SEEDS):
            marks = []
            if seed in KNOWN_DEFECTS:
                raises, reason = KNOWN_DEFECTS[seed]
                marks.append(
                    pytest.mark.xfail(raises=raises, strict=True, reason=reason)
                )
            params.append(
                pytest.param(harness, seed, id=f"{name}-{index}", marks=marks)
            )
    return params


@pytest.mark.parametrize(("harness", "seed"), _seed_params())
def test_seed_holds(harness: ModuleType, seed: bytes) -> None:
    """Every seed satisfies its harness's contract."""
    harness.check(seed)


@pytest.mark.skipif(
    not (REPO_ROOT / ".git").exists(),
    reason="needs a Git checkout to list tracked files",
)
def test_discovery_text_only_in_harnesses() -> None:
    """Only tracked harness files carry the fuzz discovery text."""
    tracked = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=True,
    ).stdout.split(b"\0")
    found = {
        Path(name.decode()).as_posix()
        for name in tracked
        if name
        and DISCOVERY_TEXT in (REPO_ROOT / name.decode()).read_text("utf-8")
    }
    expected = {
        Path(harness.__file__ or "").relative_to(REPO_ROOT).as_posix()
        for harness in HARNESSES
    }
    assert found == expected


PR_URL_WRONG_TARGETS = [
    ("https://github.com.evil.example/evilorg", ("org", "evilorg")),
    ("https://github.com/myorg/repo", ("org", "repo")),
    ("https://github.com/myorg", ("org", "https://github.com/myorg")),
    ("myorg", ("team", "myorg")),
    ("myorg", ("pr", "myorg")),
    ("https://github.com/o/r/pull/1", ("org", "o")),
    (
        "https://github.com/o/r/pull/1/",
        ("pr", "https://github.com/o/r/pull/1/"),
    ),
    ("https://github.com/o/r/pull/2147483648", ("org", "o")),
    ("myorg", ["org", "myorg"]),
    ("myorg", iter(("org", "myorg"))),
]


@pytest.mark.parametrize(("target", "wrong"), PR_URL_WRONG_TARGETS)
def test_parse_target_oracle_rejects(target: str, wrong: object) -> None:
    """The parse_target oracle rejects a deliberately wrong result."""
    with pytest.raises(AssertionError):
        fuzz_pr_url.verify_parse_target(target, wrong)


def test_parse_target_oracle_rejects_org_for_long_number() -> None:
    """A PR URL whose number int() refuses must still route as a PR."""
    target = _runner.decode(fuzz_pr_url.SEEDS[26])
    digits = target.rpartition("/")[2]
    assert len(digits) == sys.int_info.default_max_str_digits + 1
    fuzz_pr_url.verify_parse_target(target, ("pr", target))
    fuzz_pr_url.verify_extract(target, None)
    with pytest.raises(AssertionError):
        fuzz_pr_url.verify_parse_target(target, ("org", "o"))


def test_parse_target_oracle_leaves_substring_routing_open() -> None:
    """Only the documented PR URL form must route as a PR."""
    target = "https://github.com/myorg?next=/pull/1"
    fuzz_pr_url.verify_parse_target(target, ("org", "myorg"))
    fuzz_pr_url.verify_parse_target(target, ("pr", target))


@pytest.mark.parametrize(
    "target",
    ["https://github.com/o/r?next=/pull/1", "https://github.com/o/r#/pull/1"],
)
def test_url_oracles_leave_form_outside_path_open(target: str) -> None:
    """A PR form outside the URL path may route and parse either way."""
    fuzz_pr_url.verify_parse_target(target, ("org", "o"))
    fuzz_pr_url.verify_parse_target(target, ("pr", target))
    fuzz_pr_url.verify_extract(target, None)
    fuzz_pr_url.verify_extract(target, ("o", target[21:-7], 1))


PR_URL_WRONG_INFO = [
    ("https://github.com/o/r/pull/12", ("o", "r", 13)),
    ("https://github.com/o/r/pull/1", ("o", "r", True)),
    ("https://github.com/o/r/pull/1", ("r", "o", 1)),
    ("https://github.com/o/r/pull/1", None),
    ("https://github.com/o/r/issues/1", ("o", "r", 1)),
    ("https://github.com.evil.example/o/r/pull/1", ("o", "r", 1)),
    ("https://github.com/o/r/pull/1@x", ("o", "r", 2)),
    ("https://github.com/o/r/pull/1/../../y", ("o", "y", 1)),
    ("https://github.com/o r/r/pull/4", ("o", "r", 4)),
    ("https://github.com/o/../pull/1", ("o", "r", 1)),
    ("https://github.com/o/r/pull/2147483647", None),
    ("https://github.com/o/r/pull/2147483648", ("o", "r", 2147483647)),
    ("https://github.com/o/r/pull/0", ("o", "r", 1)),
    ("https://github.com/o/r/pulls/000/", ("o", "r", False)),
]


@pytest.mark.parametrize(("pr_url", "wrong"), PR_URL_WRONG_INFO)
def test_extract_oracle_rejects(
    pr_url: str, wrong: tuple[str, str, int] | None
) -> None:
    """The extract_pr_info_from_url oracle rejects a wrong result."""
    with pytest.raises(AssertionError):
        fuzz_pr_url.verify_extract(pr_url, wrong)


@pytest.mark.parametrize(
    "pr_url",
    [
        "https://github.com/o/r/pull/1@x",
        "https://github.com/o/r/pull/1/../../y",
    ],
)
def test_extract_oracle_leaves_suffix_open(pr_url: str) -> None:
    """A suffix after the number may be refused or read as the number."""
    fuzz_pr_url.verify_extract(pr_url, None)
    fuzz_pr_url.verify_extract(pr_url, ("o", "r", 1))


@pytest.mark.parametrize(
    "target",
    [
        "https://github.com/o r/r/pull/4",
        "https://github.com/o\ud800/r/pull/3",
        "https://github.com/o/../pull/1",
        "https://github.com/./r/pull/2",
    ],
)
def test_parse_target_oracle_leaves_invalid_names_open(target: str) -> None:
    """A path no GitHub name fits may route either way."""
    fuzz_pr_url.verify_parse_target(
        target, ("org", target[19:].partition("/")[0])
    )
    fuzz_pr_url.verify_parse_target(target, ("pr", target))


@pytest.mark.parametrize(
    ("pr_url", "reading"),
    [
        ("https://github.com/o r/r/pull/4", ("o r", "r", 4)),
        ("https://github.com/o\ud800/r/pull/3", ("o\ud800", "r", 3)),
        ("https://github.com/o/../pull/1", ("o", "..", 1)),
        ("https://github.com/./r/pull/2", (".", "r", 2)),
        ("https://github.com/o/r/pull/2147483648", ("o", "r", 2**31)),
        ("https://github.com/o/r/pull/0", ("o", "r", 0)),
        ("https://github.com/o/r/pulls/000/", ("o", "r", 0)),
    ],
)
def test_extract_oracle_leaves_invalid_names_and_numbers_open(
    pr_url: str, reading: tuple[str, str, int]
) -> None:
    """No GitHub name or PR number fits, so either answer is allowed."""
    fuzz_pr_url.verify_extract(pr_url, None)
    fuzz_pr_url.verify_extract(pr_url, reading)


def test_escaped_spells_python_escapes() -> None:
    """The diagnostic oracle escapes exactly the non-printing characters."""
    text = "a b\tc\nd\re\x1b\x85\xa0\u2028\udcff\U000e0001\U0001f600[é]"
    assert fuzz_pr_url.escaped(text) == (
        "a b\\tc\\nd\\re\\x1b\\x85\\xa0\\u2028\\udcff\\U000e0001\U0001f600[é]"
    )


DIAGNOSTIC_URL = "https://github.com/o/r/pull/[b]x[/b]\t\udcff"


def _diagnostic(shown: str) -> str:
    return (
        f"\U0001f50d Processing PR: {shown}\n\U0001f527 Will fix: title\n\n"
        f"Error: Invalid PR URL: {shown}\nError processing PR: 1\n"
    )


def test_diagnostic_oracle_accepts_escaped_target() -> None:
    """The oracle accepts the target spelled with its escapes."""
    shown = "https://github.com/o/r/pull/[b]x[/b]\\t\\udcff"
    fuzz_pr_url.verify_diagnostic(DIAGNOSTIC_URL, 1, _diagnostic(shown))


@pytest.mark.parametrize(
    ("code", "shown"),
    [
        (0, "https://github.com/o/r/pull/[b]x[/b]\\t\\udcff"),
        (None, "https://github.com/o/r/pull/[b]x[/b]\\t\\udcff"),
        (True, "https://github.com/o/r/pull/[b]x[/b]\\t\\udcff"),
        (1, "https://github.com/o/r/pull/x\\t\\udcff"),
        (1, "https://github.com/o/r/pull/[b]x[/b]    \\udcff"),
        (1, "https://github.com/o/r/pull/[b]x[/b]\\t\ufffd"),
        (1, "https://github.com/o/r/pull/[b]x[/b]\\t"),
        (1, "https://github.com/o/r/pull/[b]x[/b]\\t\\udcff "),
    ],
)
def test_diagnostic_oracle_rejects(code: object, shown: str) -> None:
    """A wrong exit status or spelling of the target fails the oracle."""
    with pytest.raises(AssertionError):
        fuzz_pr_url.verify_diagnostic(DIAGNOSTIC_URL, code, _diagnostic(shown))


def test_diagnostic_oracle_rejects_missing_line() -> None:
    """Output without the line naming the invalid URL fails."""
    shown = fuzz_pr_url.escaped(DIAGNOSTIC_URL)
    output = _diagnostic(shown).replace(f"Error: Invalid PR URL: {shown}\n", "")
    with pytest.raises(AssertionError):
        fuzz_pr_url.verify_diagnostic(DIAGNOSTIC_URL, 1, output)


def test_invalid_url_output_refuses_io(monkeypatch: pytest.MonkeyPatch) -> None:
    """A single-PR path that awaits I/O fails instead of running it."""

    async def graphql(*_: object) -> dict[str, object]:
        await asyncio.sleep(0)
        return {}

    monkeypatch.setattr(
        cli, "extract_pr_info_from_url", lambda _: ("o", "r", 1)
    )
    monkeypatch.setattr(GitHubClient, "graphql", graphql)
    with pytest.raises(AssertionError, match="awaited I/O"):
        fuzz_pr_url.invalid_url_output("https://github.com/o/r/pull/1")
    assert cli.console is CLI_CONSOLE


def test_sanitize_oracles_reject() -> None:
    """The redaction oracles reject leaked, unstable and altered output."""
    message, token, private, text = fuzz_sanitize.plant(fuzz_sanitize.SEEDS[1])
    assert token in message
    with pytest.raises(AssertionError):
        fuzz_sanitize.verify_redacted(token, private, text, message, message)
    with pytest.raises(AssertionError):
        fuzz_sanitize.verify_redacted(
            token, private, text, "[REDACTED]", "[REDACTED]x"
        )
    with pytest.raises(AssertionError):
        fuzz_sanitize.verify_untouched(text, text[:-1])


PASSWORD_SEEDS = [3, 4, 7, 8, 11, 12, 13]


@pytest.mark.parametrize("seed", PASSWORD_SEEDS)
def test_sanitize_oracle_rejects_password_leak(seed: int) -> None:
    """Output keeping the password, or any part of it, is a leak."""
    _, token, private, text = fuzz_sanitize.plant(fuzz_sanitize.SEEDS[seed])
    assert token.endswith(f":{private}@")
    assert len(private) > 1
    for leaked in (private, private[:1], private[1:], private[-1:]):
        output = f"{text} {leaked}"
        with pytest.raises(AssertionError):
            fuzz_sanitize.verify_redacted(token, private, text, output, output)


@pytest.mark.parametrize("seed", PASSWORD_SEEDS)
def test_sanitize_password_alphabet_only_in_password(seed: int) -> None:
    """No password character occurs in the message outside it."""
    message, token, private, _ = fuzz_sanitize.plant(fuzz_sanitize.SEEDS[seed])
    others = message.replace(token, "") + token.replace(private, "")
    others += fuzz_sanitize.REDACTION + "".join(fuzz_sanitize.MARKERS)
    assert not set(private) & set(others)


@pytest.mark.parametrize(
    ("form", "alphabet"),
    [
        (3, fuzz_sanitize.LATIN1_SECRET_CHARS),
        (4, fuzz_sanitize.LATIN1_SECRET_CHARS),
        (8, fuzz_sanitize.ASCII_SECRET_CHARS),
        (9, fuzz_sanitize.ASCII_SECRET_CHARS),
    ],
)
def test_sanitize_password_alphabet_left_out_of_text(
    form: int, alphabet: str
) -> None:
    """The password alphabet in fuzzed text never reaches the message."""
    # The URL form reads a user byte before the password byte.
    credential = b"AA" if form % len(fuzz_sanitize.FORMS) == 3 else b"A"
    data = bytes((form, 0, 0, 0, 0)) + credential + "x1\xa7".encode() * 3
    _, token, private, text = fuzz_sanitize.plant(data)
    assert private == alphabet[65 % len(alphabet)]
    assert token.endswith(f":{private}@")
    assert text == "".join(c for c in "x1\xa7" * 3 if c not in alphabet)


def test_sanitize_unmarked_text_holds_no_marker() -> None:
    """The framed probes get text no pattern, named or not, can match."""
    text = "gho_c ghgho__p_ http://u:p@h https:/x-access-token:a@ github_pat_"
    bare = fuzz_sanitize.unmarked(text)
    assert bare == "ghoc ghghop http//up@h https/x-access-tokena@ githubpat"
    assert not fuzz_sanitize._marked(bare)


@pytest.mark.parametrize("seed", [9, 17])
def test_sanitize_framed_probes_assert_on_marked_text(seed: int) -> None:
    """Text holding a marker still gets the framed checks, unmarked."""
    data = fuzz_sanitize.SEEDS[seed]
    _, token, _, text = fuzz_sanitize.plant(data)
    assert fuzz_sanitize._marked(text)
    bare = fuzz_sanitize.probe_text(text)
    assert bare == fuzz_sanitize.unmarked(text)
    fuzz_sanitize.verify_framed(bare, fuzz_sanitize.frame(bare, "[REDACTED]"))
    pair = fuzz_sanitize.overlapped(token, data)
    for credential in (token, pair) if pair else (token,):
        kept = f"[REDACTED]{credential[-2:]}"
        with pytest.raises(AssertionError):
            fuzz_sanitize.verify_framed(bare, fuzz_sanitize.frame(bare, kept))
    with pytest.raises(AssertionError):
        fuzz_sanitize.verify_untouched(bare, bare[:-1])


def _inject_sanitizer(
    monkeypatch: pytest.MonkeyPatch, wrong: Callable[[str], str | None]
) -> None:
    """Make ``check`` use the real sanitiser, unless ``wrong`` answers."""
    real = fuzz_sanitize._FIXER._sanitize_message

    def sanitize(message: str) -> str:
        answer = wrong(message)
        return real(message) if answer is None else answer

    monkeypatch.setattr(
        fuzz_sanitize, "_FIXER", SimpleNamespace(_sanitize_message=sanitize)
    )


@pytest.mark.parametrize(
    ("seed", "probe"),
    [
        (2, "untouched"),
        (2, "framed"),
        (2, "overlap"),
        (2, "mixed"),
        (1, "mixed"),
        (9, "untouched"),
        (9, "framed"),
        (9, "overlap"),
        (9, "mixed"),
        (17, "untouched"),
        (17, "framed"),
    ],
)
def test_sanitize_check_runs_each_probe(
    monkeypatch: pytest.MonkeyPatch, seed: int, probe: str
) -> None:
    """``check`` fails when the sanitiser is wrong on one probe alone."""
    data = fuzz_sanitize.SEEDS[seed]
    _, token, _, text = fuzz_sanitize.plant(data)
    bare = fuzz_sanitize.probe_text(text)
    target = {
        "untouched": bare,
        "framed": fuzz_sanitize.frame(bare, token),
        "overlap": fuzz_sanitize.frame(
            bare, fuzz_sanitize.overlapped(token, data) or ""
        ),
        "mixed": fuzz_sanitize.frame(
            bare, fuzz_sanitize.mixed(token, data) or ""
        ),
    }[probe]
    _inject_sanitizer(
        monkeypatch,
        lambda message: f"{message}x" if message == target else None,
    )
    with pytest.raises(AssertionError):
        fuzz_sanitize.check(data)


@pytest.mark.parametrize("seed", [3, 14, 15])
def test_sanitize_check_rejects_lost_punctuation(
    monkeypatch: pytest.MonkeyPatch, seed: int
) -> None:
    """A diagnostic holding no marker keeps its "_" and ":" through."""
    data = fuzz_sanitize.SEEDS[seed]
    text = fuzz_sanitize.plant(data)[3]
    assert not fuzz_sanitize._marked(text)
    assert ":" in text
    assert fuzz_sanitize.probe_text(text) == text
    fuzz_sanitize.check(data)
    real = fuzz_sanitize._FIXER._sanitize_message
    separators = fuzz_sanitize.MARKER_SEPARATORS
    _inject_sanitizer(
        monkeypatch, lambda message: real(message).translate(separators)
    )
    with pytest.raises(AssertionError):
        fuzz_sanitize.check(data)


@pytest.mark.parametrize("seed", [0, 1, 2, 5, 16])
def test_sanitize_oracle_rejects_token_body_left(seed: int) -> None:
    """A token body left behind its stripped marker fails, marker or not."""
    _, token, private, text = fuzz_sanitize.plant(fuzz_sanitize.SEEDS[seed])
    body = fuzz_sanitize.secret_part(token)
    assert token.endswith(body)
    assert len(body) in (36, 82)
    marked = f"{text} https://example.com"
    redacted = f"{marked} [REDACTED]"
    fuzz_sanitize.verify_redacted(token, private, marked, redacted, redacted)
    for kept in (body, f"[REDACTED]{body}"):
        output = f"{marked} {kept}"
        with pytest.raises(AssertionError):
            fuzz_sanitize.verify_redacted(
                token, private, marked, output, output
            )


@pytest.mark.parametrize("text", ["", "fatal: denied"])
def test_sanitize_framed_oracle_rejects_lost_text(text: str) -> None:
    """Dropping the text around a credential breaks the contract."""
    fuzz_sanitize.verify_framed(text, f"{text} [REDACTED] {text}")
    for wrong in ("", "[REDACTED]", f"{text} [REDACTED]", f" {text}"):
        with pytest.raises(AssertionError):
            fuzz_sanitize.verify_framed(text, wrong)


@pytest.mark.parametrize("seed", [0, 2, 3, 11, 14, 15, 16])
def test_sanitize_framed_oracle_rejects_unredacted(seed: int) -> None:
    """The framed credential, whole or in part, must not survive."""
    _, token, _, text = fuzz_sanitize.plant(fuzz_sanitize.SEEDS[seed])
    assert not fuzz_sanitize._marked(text)
    for kept in (token, token[:-1], token[1:], f"[REDACTED]{token[-2:]}"):
        with pytest.raises(AssertionError):
            fuzz_sanitize.verify_framed(text, fuzz_sanitize.frame(text, kept))


@pytest.mark.parametrize("seed", [2, 18, 19])
def test_sanitize_overlap_oracle_rejects_tail(seed: int) -> None:
    """A fine-grained token behind its own copy must go whole."""
    data = fuzz_sanitize.SEEDS[seed]
    _, token, _, text = fuzz_sanitize.plant(data)
    pair = fuzz_sanitize.overlapped(token, data)
    assert pair is not None
    assert pair.endswith(token)
    assert pair.startswith(token[: len(fuzz_sanitize.PAT_MARKER) + 1])
    cut = len(pair) - len(token)
    fuzz_sanitize.verify_framed(text, fuzz_sanitize.frame(text, "[REDACTED]"))
    # What redacting the first match alone leaves: the second's tail.
    kept = "[REDACTED]" + token[len(token) - cut :]
    with pytest.raises(AssertionError):
        fuzz_sanitize.verify_framed(text, fuzz_sanitize.frame(text, kept))


@pytest.mark.parametrize(
    ("seed", "overlap"),
    [
        (0, 32),
        (1, 32),
        (2, 5),
        (16, 5),
        (18, 6),
        (19, 4),
        (20, 1),
        (21, 39),
        (22, 1),
    ],
)
def test_sanitize_mixed_oracle_rejects_tail(seed: int, overlap: int) -> None:
    """Tokens of the two kinds that overlap must go whole, as one."""
    data = fuzz_sanitize.SEEDS[seed]
    _, token, _, text = fuzz_sanitize.plant(data)
    pair = fuzz_sanitize.mixed(token, data)
    assert pair is not None
    assert pair.endswith(token)
    # The first match ends ``overlap`` characters into the token.
    first = 93 if pair.startswith(fuzz_sanitize.PAT_MARKER) else 40
    assert len(pair) - len(token) == first - overlap
    fuzz_sanitize.verify_framed(text, fuzz_sanitize.frame(text, "[REDACTED]"))
    # What redacting the first match alone leaves: the token's tail.
    kept = "[REDACTED]" + pair[first:]
    with pytest.raises(AssertionError):
        fuzz_sanitize.verify_framed(text, fuzz_sanitize.frame(text, kept))


@pytest.mark.parametrize("seed", [14, 15])
def test_sanitize_in_place_probe_rejects_touching_tail(
    monkeypatch: pytest.MonkeyPatch, seed: int
) -> None:
    """A tail left only where the credential touches the text fails."""
    data = fuzz_sanitize.SEEDS[seed]
    message, token, private, _ = fuzz_sanitize.plant(data)
    assert not private
    assert fuzz_sanitize.sole_marker(message)
    real = fuzz_sanitize._FIXER._sanitize_message
    kept = "[REDACTED]" + token[-3:]
    _inject_sanitizer(
        monkeypatch,
        lambda m: real(m).replace("[REDACTED]", kept) if m == message else None,
    )
    sole_marker = fuzz_sanitize.sole_marker
    monkeypatch.setattr(fuzz_sanitize, "sole_marker", lambda _: False)
    fuzz_sanitize.check(data)
    monkeypatch.setattr(fuzz_sanitize, "sole_marker", sole_marker)
    with pytest.raises(AssertionError, match="not redacted in place"):
        fuzz_sanitize.check(data)


def test_sanitize_in_place_probe_skips_marker_in_body() -> None:
    """A marker in the body may start a match that runs into the text.

    Redacting that match too is correct, so the exact in-place check
    does not apply.
    """
    body = bytes([0] * 72 + [6, 7, 15, 62] + [0] * 6)
    data = fuzz_sanitize._seed(2, 0, body, "b" * 40)
    message, token, _, _ = fuzz_sanitize.plant(data)
    assert token.endswith("ghp_aaaaaa")
    assert not fuzz_sanitize.sole_marker(message)
    once = fuzz_sanitize._FIXER._sanitize_message(message)
    assert token not in once
    assert once != message.replace(token, "[REDACTED]", 1)


def test_sanitize_in_place_probe_skips_unnamed_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Redacting a credential the patterns do not name is left open."""
    data = fuzz_sanitize._seed(4, 0, bytes(range(16)), " gho_" + "c" * 36)
    message, token, _, _ = fuzz_sanitize.plant(data)
    assert message == token + " gho_" + "c" * 36
    assert not fuzz_sanitize.sole_marker(message)
    real = fuzz_sanitize._FIXER._sanitize_message
    _inject_sanitizer(
        monkeypatch,
        lambda m: real(m).replace("gho_" + "c" * 36, "[REDACTED]"),
    )
    fuzz_sanitize.check(data)


def test_sanitize_mixed_tail_passes_the_other_checks() -> None:
    """Only the mixed probe sees a short tail of letters left behind."""
    data = fuzz_sanitize.SEEDS[1]
    message, token, private, text = fuzz_sanitize.plant(data)
    pair = fuzz_sanitize.mixed(token, data)
    assert pair is not None
    tail = pair[93:]
    assert tail.isalnum()
    assert 0 < len(tail) < len(fuzz_sanitize.secret_part(token))
    once = message.replace(token, f"[REDACTED]{tail}")
    fuzz_sanitize.verify_redacted(token, private, text, once, once)
    with pytest.raises(AssertionError):
        fuzz_sanitize.verify_framed(
            text, fuzz_sanitize.frame(text, f"[REDACTED]{tail}")
        )


@pytest.mark.parametrize("seed", [14, 15])
def test_sanitize_letter_password_seeds(seed: int) -> None:
    """Passwords of letters and digits are planted, framed by plain text."""
    _, token, private, text = fuzz_sanitize.plant(fuzz_sanitize.SEEDS[seed])
    password = token.rpartition(":")[2][:-1]
    assert private == ""
    assert password.isalnum()
    assert any(char.isalpha() for char in password)
    assert not fuzz_sanitize._marked(text)


@pytest.mark.parametrize("seed", [14, 15])
def test_sanitize_oracle_rejects_letter_password_left(seed: int) -> None:
    """A password left behind its stripped prefix fails, marker or not."""
    _, token, private, text = fuzz_sanitize.plant(fuzz_sanitize.SEEDS[seed])
    password = token.rpartition(":")[2][:-1]
    marked = f"{text} https://example.com"
    assert fuzz_sanitize._marked(marked)
    redacted = f"{marked} [REDACTED]"
    fuzz_sanitize.verify_redacted(token, private, marked, redacted, redacted)
    for kept in (f"{password}@", f"[REDACTED]{password}@"):
        output = f"{marked} {kept}"
        with pytest.raises(AssertionError):
            fuzz_sanitize.verify_redacted(
                token, private, marked, output, output
            )


def test_decode_keeps_encoded_surrogates() -> None:
    """Encoded surrogates decode to themselves beside escaped bytes."""
    seed = fuzz_commit_message.SEEDS[11]
    assert b"\xed\xa0\x80" in seed
    assert b"\xff" in seed
    assert _runner.decode(seed) == "S\ud800\n\nBody\udcff\n"
    assert _runner.decode(b"\xed\xa0\xed\xb3\xbf\x80") == (
        "\udced\udca0\udcff\udc80"
    )


def _record_seed_dir(record: Path, code: int) -> Callable[[list[str]], None]:
    """Return a ``start`` that records the seed directory, then exits."""

    def start(args: list[str]) -> None:
        seed_dir = Path(args[-1])
        record.write_text(f"{seed_dir}\n{len(list(seed_dir.iterdir()))}")
        (seed_dir / "kept-by-libfuzzer").write_bytes(b"x")
        if code:
            sys.exit(code)

    return start


@pytest.mark.parametrize("code", [0, 3])
def test_runner_removes_its_seed_dir(tmp_path: Path, code: int) -> None:
    """The runner's own directory goes once fuzzing ends; corpora stay."""
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    record = tmp_path / "record"
    argv = ["harness", "-runs=1", str(corpus)]
    start = _record_seed_dir(record, code)
    if code:
        with pytest.raises(SystemExit) as stopped:
            _runner.fuzz(argv, [b"a", b"b"], start)
        assert stopped.value.code == code
    else:
        assert _runner.fuzz(argv, [b"a", b"b"], start) == 0
    seed_dir, count = record.read_text().split("\n")
    assert count == "2"
    assert Path(seed_dir) != corpus
    assert not Path(seed_dir).exists()
    assert corpus.is_dir()


@pytest.mark.skipif(shutil.which("sh") is None, reason="libFuzzer uses sh")
def test_runner_argv0_relaunches_harness(tmp_path: Path) -> None:
    """``sh`` runs the harness from the fuzzer's argv[0], as a merge does."""
    harness = tmp_path / "a harness.py"
    harness.write_text("import sys\nprint(sys.executable, sys.argv[1:])\n")
    record = tmp_path / "record"

    def start(args: list[str]) -> None:
        record.write_text(args[0])

    assert _runner.fuzz([str(harness)], [b"a"], start) == 0
    worker = subprocess.run(
        ["sh", "-c", f"{record.read_text()} -merge_inner=1"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert (worker.returncode, worker.stdout) == (
        0,
        f"{sys.executable} ['-merge_inner=1']\n",
    )


def test_runner_runs_named_files_once(tmp_path: Path) -> None:
    """Named inputs run here, all of them once each and whole, limits kept."""
    inputs = [str(tmp_path / "one"), str(tmp_path / "two")]
    for name in inputs:
        Path(name).write_bytes(b"x")
    limits = ["-timeout=10", "-rss_limit_mb=2048"]
    repeats = [
        "-runs=2",
        "-jobs=2",
        "-workers=2",
        "-atheris_runs=1",
        "-max_len=1",
    ]
    argv = ["harness", *repeats[:1], limits[0], *repeats[1:], limits[1]]
    seen: list[list[str]] = []
    assert _runner.fuzz([*argv, *inputs], [b"a"], seen.append) == 0
    assert seen == [["harness", *limits, *inputs]]


def test_runner_keeps_max_len_when_fuzzing(
    relative_seed_dir: Path,
) -> None:
    """Only a replay drops ``-max_len``; fuzzing keeps its input bound."""
    seen: list[list[str]] = []
    assert _runner.fuzz(["harness", "-max_len=8"], [b"a"], seen.append) == 0
    assert seen == [[seen[0][0], "-max_len=8", str(relative_seed_dir)]]


@pytest.mark.parametrize("value", ["1", "x"])
@pytest.mark.parametrize("named", [True, False])
def test_runner_refuses_ignore_remaining_args(
    relative_seed_dir: Path, named: bool, value: str
) -> None:
    """libFuzzer would skip the files or seeds after the flag, so exit."""
    inputs = ["one", "two"] if named else []
    for name in inputs:
        Path(name).write_bytes(b"x")
    seen: list[list[str]] = []
    flag = f"-ignore_remaining_args={value}"
    with pytest.raises(SystemExit, match="ignore the arguments"):
        _runner.fuzz(["harness", flag, *inputs], [b"a"], seen.append)
    assert seen == []
    off = "-ignore_remaining_args=0"
    assert _runner.fuzz(["harness", off, *inputs], [b"a"], seen.append) == 0
    tail = inputs if named else [str(relative_seed_dir)]
    assert seen == [[seen[0][0], off, *tail]]


@pytest.mark.parametrize(
    "mode",
    [
        "-help=1",
        "-minimize_crash=1",
        "-cleanse_crash=1",
        "-minimize_crash_internal_step=1",
    ],
)
def test_runner_refuses_other_modes_on_named_files(
    tmp_path: Path, mode: str
) -> None:
    """An option that skips the replay of named files stops the runner."""
    inputs = [str(tmp_path / "one"), str(tmp_path / "two")]
    for name in inputs:
        Path(name).write_bytes(b"x")
    seen: list[list[str]] = []
    with pytest.raises(SystemExit, match="replays named files"):
        _runner.fuzz(["harness", mode, *inputs], [b"a"], seen.append)
    assert seen == []
    off = mode.replace("=1", "=0")
    assert _runner.fuzz(["harness", off, *inputs], [b"a"], seen.append) == 0
    assert seen == [["harness", off, *inputs]]


@pytest.mark.usefixtures("relative_seed_dir")
def test_runner_keeps_help_alone() -> None:
    """With no file named, ``-help`` reaches libFuzzer as given."""
    seen: list[list[str]] = []
    assert _runner.fuzz(["harness", "-help=1"], [b"a"], seen.append) == 0
    assert seen == [[seen[0][0], "-help=1", "seeds"]]


@pytest.mark.parametrize("other", ["corpus", "missing"])
@pytest.mark.parametrize("file_first", [True, False])
def test_runner_refuses_files_beside_other_paths(
    tmp_path: Path, other: str, file_first: bool
) -> None:
    """libFuzzer replays only when every input is a file, so exit."""
    one = tmp_path / "one"
    one.write_bytes(b"x")
    if other == "corpus":
        (tmp_path / other).mkdir()
    inputs = [str(one), str(tmp_path / other)]
    if not file_first:
        inputs.reverse()
    seen: list[list[str]] = []
    with pytest.raises(SystemExit, match="name files alone"):
        _runner.fuzz(["harness", "-runs=1", *inputs], [b"a"], seen.append)
    assert seen == []


@pytest.fixture
def relative_seed_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Path]:
    """Run from ``tmp_path`` with a shell-safe relative seed directory."""
    monkeypatch.chdir(tmp_path)
    seed_dir = Path("seeds")

    @contextlib.contextmanager
    def stub() -> Iterator[Path]:
        seed_dir.mkdir()
        try:
            yield seed_dir
        finally:
            shutil.rmtree(seed_dir)

    monkeypatch.setattr(_runner, "_seed_dir", stub)
    yield seed_dir
    assert not (tmp_path / seed_dir).exists()


@pytest.mark.parametrize(
    ("options", "corpus"),
    [
        (["-jobs=2"], "a b"),
        (["-fork=1"], "a\tb"),
        (["-merge=1"], "a;b"),
        (["-set_cover_merge=1", "-workers=1"], "a'b"),
        (["-merge=1", "-merge_control_file=c d"], "ab"),
        (["-jobs=x"], "a$b"),
    ],
)
@pytest.mark.usefixtures("relative_seed_dir")
def test_runner_refuses_split_worker_arguments(
    options: list[str], corpus: str
) -> None:
    """A worker must not get an argument the shell would split."""
    seen: list[list[str]] = []
    with pytest.raises(SystemExit, match="unquoted"):
        _runner.fuzz(["harness", *options, corpus], [b"a"], seen.append)
    assert seen == []


@pytest.mark.parametrize(
    ("options", "corpus"),
    [([], "a b"), (["-jobs=0"], "a b"), (["-jobs=2"], "a-b_c.d")],
)
def test_runner_passes_worker_arguments_the_shell_keeps(
    relative_seed_dir: Path, options: list[str], corpus: str
) -> None:
    """Spaced paths without workers, and plain paths with them, run."""
    seen: list[list[str]] = []
    argv = ["harness", *options, corpus]
    assert _runner.fuzz(argv, [b"a"], seen.append) == 0
    assert seen == [[seen[0][0], *argv[1:], str(relative_seed_dir)]]


@pytest.mark.skipif(
    not hasattr(os, "killpg"), reason="kills a POSIX process group"
)
def test_runner_seed_dir_in_spaced_tmpdir_is_refused_to_workers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runner's own directory is checked as a corpus path is."""
    scratch = tmp_path / "t m p"
    scratch.mkdir()
    monkeypatch.setenv("TMPDIR", str(scratch))
    with pytest.raises(SystemExit, match="unquoted"):
        _runner.fuzz(["harness", "-fork=1"], [b"a"], print)
    assert list(scratch.iterdir()) == []


LAUNCHER = """
import os, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from tests.fuzz import _runner

record = Path(sys.argv[2])

def start(args):
    # Stands in for a worker libFuzzer starts through sh.
    worker = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    Path(sys.argv[2] + ".tmp").write_text(f"{args[-1]}\\n{worker.pid}")
    os.replace(sys.argv[2] + ".tmp", record)
    while True:
        time.sleep(1)

sys.exit(_runner.fuzz(["harness"], [b"a"], start))
"""


def _gone(pid: int) -> bool:
    """Return whether ``pid`` has exited, reaped or not.

    Without ``/proc`` a zombie cannot be told from a live process, so
    only a missing PID counts there.
    """
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    stat = Path(f"/proc/{pid}/stat")
    try:
        return stat.read_text().rpartition(")")[2].split()[0] == "Z"
    except FileNotFoundError:
        # With /proc mounted, a missing entry means the PID went.
        return stat.parent.parent.joinpath("self").exists()


def _exited(pid: int) -> bool:
    """Return whether child ``pid`` has exited, leaving it unreaped.

    An unreaped child keeps its PID, so the process group it leads
    cannot be reused while a test may still signal it.
    """
    flags = os.WEXITED | os.WNOHANG | os.WNOWAIT
    return os.waitid(os.P_PID, pid, flags) is not None


def _wait_for(check: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 30
    while not check():
        assert time.monotonic() < deadline
        time.sleep(0.05)


@pytest.mark.skipif(
    not hasattr(os, "killpg") or not hasattr(os, "waitid"),
    reason="kills a POSIX process group",
)
@pytest.mark.parametrize("name", ["SIGKILL", "SIGTERM", "SIGINT"])
def test_runner_group_signal_ends_workers_and_seeds(
    tmp_path: Path, name: str
) -> None:
    """A signal to the harness's group, as a job timeout sends, ends all.

    The worker stays in the group, so the signal reaches it; the seed
    directory goes even when the harness cannot clean up itself.
    """
    signum = getattr(signal, name)
    record = tmp_path / "record"
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    launcher = subprocess.Popen(
        [sys.executable, "-c", LAUNCHER, str(REPO_ROOT), str(record)],
        env={**os.environ, "TMPDIR": str(scratch)},
        start_new_session=True,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for(lambda: record.exists() or _exited(launcher.pid))
        seed_dir, worker_pid = record.read_text().split("\n")
        worker = int(worker_pid)
        assert Path(seed_dir).parent == scratch
        assert os.getpgid(worker) == launcher.pid
        os.killpg(launcher.pid, signum)
        _wait_for(lambda: _exited(launcher.pid))
        _wait_for(lambda: _gone(worker))
        _wait_for(lambda: list(scratch.iterdir()) == [])
    finally:
        # The launcher is still unreaped, so the group its PID names is
        # the one it started, with any worker left in it.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(launcher.pid, signal.SIGKILL)
        launcher.wait()
    assert launcher.returncode != 0


COMMIT_WRONG_RESULTS = [
    ("Fix: A\n\nBody", ("Fix: B", "Body")),
    ("Fix: A\n\nBody", ("Fix: A", " Body")),
    ("Fix: A\n\nBody\nSigned-off-by: x", ("Fix: A", "Body\nSigned-off-by: x")),
    ("Fix: A\n\nOne\nTwo\nThree", ("Fix: A", "One\nThree")),
    ("Fix: A\n\nOne\nTwo\nCc: x", ("Fix: A", "One")),
    ("Fix: A\n\nOne", ("Fix: A", "")),
    ("Fix: A\n\nBody", ["Fix: A", "Body"]),
    ("Fix: A\n\nBody", iter(("Fix: A", "Body"))),
]


@pytest.mark.parametrize(("message", "wrong"), COMMIT_WRONG_RESULTS)
def test_commit_message_oracle_rejects(message: str, wrong: object) -> None:
    """The parse_commit_message oracle rejects a wrong result."""
    with pytest.raises(AssertionError):
        fuzz_commit_message.verify(message, wrong)


LONG_MESSAGE = "S\n" + "\n" * 100_000 + "Body " * 100_000 + "\nCc: x"


@pytest.mark.parametrize(
    "wrong",
    [
        list(LONG_MESSAGE.partition("\n")[::2]),
        (LONG_MESSAGE, ""),
        ("S", LONG_MESSAGE),
        ("S", LONG_MESSAGE.strip()),
        ("S", ""),
        ("S", "Body " * 50_000 + "Cc"),
        ("S", "Body " * 99_999 + "Body\nCc: x"),
        ("S", "Body " * 99_999 + "Bod"),
    ],
    ids=lambda wrong: f"{type(wrong).__name__}-{len(wrong[1])}",
)
def test_commit_message_oracle_errors_stay_short(wrong: object) -> None:
    """A wrong answer on a long message is reported by size, not dumped."""
    with pytest.raises(AssertionError) as rejected:
        fuzz_commit_message.verify(LONG_MESSAGE, wrong)
    assert len(str(rejected.value)) < 200
