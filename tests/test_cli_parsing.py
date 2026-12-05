# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Regression tests for the CLI's target and PR URL parsing."""

from __future__ import annotations

import asyncio
import io
import sys
import time
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from rich.console import Console
import typer

from pull_request_fixer.cli import (
    extract_pr_info_from_url,
    parse_commit_message,
    parse_target,
    process_single_pr,
)
from pull_request_fixer.git_config import GitConfigMode
from pull_request_fixer.models import FixOptions

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.mark.parametrize(
    "target",
    [
        "http://[x",
        "github.com]",
        "https://github.com\uff03/x",
    ],
)
def test_parse_target_unparsable_netloc_is_org(target: str) -> None:
    """A target urlparse refuses is no GitHub URL, so it routes as org."""
    assert parse_target(target) == ("org", target)


def test_parse_target_bracketed_host_still_parses() -> None:
    """A well-formed IPv6 host is parsed and is not a GitHub host."""
    target = "https://[::1]/myorg"
    assert parse_target(target) == ("org", target)


@pytest.fixture
def digit_limit() -> Iterator[int]:
    """Pin int()'s digit limit to CPython's default, then restore it."""
    previous = sys.get_int_max_str_digits()
    limit = sys.int_info.default_max_str_digits
    sys.set_int_max_str_digits(limit)
    yield limit
    sys.set_int_max_str_digits(previous)


@pytest.mark.parametrize("digit", ["1", "\u0661"])
def test_extract_pr_info_overlong_number_is_invalid(
    digit: str, digit_limit: int
) -> None:
    """A PR number too long for int() makes the URL invalid."""
    url = "https://github.com/o/r/pull/" + digit * (digit_limit + 1)
    assert extract_pr_info_from_url(url) is None


def test_extract_pr_info_number_at_digit_limit(digit_limit: int) -> None:
    """A PR number at int()'s digit limit is refused or read, not raised.

    It is past GraphQL's 32-bit Int, which the CLI sends it as, so the
    parser may refuse it, but any reading it returns is exact.
    """
    digits = "9" * digit_limit
    url = "https://github.com/o/r/pull/" + digits
    assert extract_pr_info_from_url(url) in (None, ("o", "r", int(digits)))


def test_extract_pr_info_largest_graphql_int() -> None:
    """The largest PR number GraphQL's Int holds parses."""
    url = f"https://github.com/o/r/pull/{2**31 - 1}"
    assert extract_pr_info_from_url(url) == ("o", "r", 2**31 - 1)


@pytest.mark.parametrize("blocked_only", [True, False])
def test_invalid_url_diagnostic_on_strict_utf8_stream(
    blocked_only: bool,
) -> None:
    """An invalid PR URL is named as it reads, on a strict UTF-8 stream.

    A lone surrogate, from an undecodable argument byte, stopped the
    stream, and "[/x]" raised a markup error, so the CLI ended with a
    traceback instead of its diagnostic.
    """
    url = "https://github.com/o/r/pull/[/x]\udcff\x1b[2J:thumbs_up:"
    shown = "https://github.com/o/r/pull/[/x]\\udcff\\x1b[2J:thumbs_up:"
    buffer = io.BytesIO()
    stream = io.TextIOWrapper(buffer, encoding="utf-8", errors="strict")
    strict = Console(file=stream, width=200, color_system=None)
    opts = FixOptions(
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
    with (
        patch("pull_request_fixer.cli.console", strict),
        patch.object(httpx.AsyncClient, "send", new_callable=AsyncMock) as send,
        pytest.raises(typer.Exit),
    ):
        asyncio.run(
            process_single_pr(
                url,
                "token",
                opts,
                blocked_only=blocked_only,
                bot_identity=False,
                disable_signing=False,
            )
        )
    send.assert_not_awaited()
    stream.flush()
    lines = buffer.getvalue().decode("utf-8").splitlines()
    assert lines[0] == f"\U0001f50d Processing PR: {shown}"
    assert f"Error: Invalid PR URL: {shown}" in lines


def test_file_fix_overlong_number_reports_invalid_url(
    digit_limit: int,
) -> None:
    """File fixing without the blocked check reports the URL invalid."""
    url = "https://github.com/o/r/pull/" + "1" * (digit_limit + 1)
    opts = FixOptions(
        fix_title=False,
        fix_body=False,
        fix_files=True,
        file_pattern="x",
        search_pattern="y",
        replacement="",
        remove_lines=False,
        context_start=None,
        context_end=None,
        pr_content_only=False,
        dry_run=True,
        show_diff=False,
        quiet=False,
        git_config_mode=GitConfigMode.USER_NO_SIGN,
        update_method="api",
    )
    with (
        patch("pull_request_fixer.cli.console") as console,
        patch.object(httpx.AsyncClient, "send", new_callable=AsyncMock) as send,
    ):
        asyncio.run(
            process_single_pr(
                url,
                "token",
                opts,
                blocked_only=False,
                bot_identity=False,
                disable_signing=False,
            )
        )
    send.assert_not_awaited()
    printed = " ".join(str(call) for call in console.print.call_args_list)
    assert f"Invalid PR URL format: {url}" in printed


def test_parse_commit_message_skips_blank_lines_linearly() -> None:
    """A long run of blank lines before the body is skipped quickly.

    Skipping a million of them one pop at a time took about a minute;
    the fuzz harnesses allow 10 seconds per input.
    """
    message = "S\n" + "\n" * 1_000_000 + "Body\n"
    started = time.perf_counter()
    assert parse_commit_message(message) == ("S", "Body")
    assert time.perf_counter() - started < 5
