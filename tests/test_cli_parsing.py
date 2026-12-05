# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Regression tests for the CLI's target and PR URL parsing."""

from __future__ import annotations

import pytest

from pull_request_fixer.cli import extract_pr_info_from_url, parse_target


@pytest.mark.xfail(
    raises=ValueError,
    strict=True,
    reason="parse_target raises on a netloc urlparse refuses",
)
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


@pytest.mark.xfail(
    raises=ValueError,
    strict=True,
    reason="extract_pr_info_from_url raises past int's digit limit",
)
@pytest.mark.parametrize("digits", ["1" * 4301, "\u0661" * 4301])
def test_extract_pr_info_overlong_number_is_invalid(digits: str) -> None:
    """A PR number too long for int() makes the URL invalid."""
    url = f"https://github.com/o/r/pull/{digits}"
    assert extract_pr_info_from_url(url) is None


def test_extract_pr_info_number_at_digit_limit() -> None:
    """A PR number at int()'s digit limit still parses."""
    url = "https://github.com/o/r/pull/" + "9" * 4300
    assert extract_pr_info_from_url(url) == ("o", "r", int("9" * 4300))
