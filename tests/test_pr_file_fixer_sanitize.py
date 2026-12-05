# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Token redaction applied to git errors before they are shown."""

from __future__ import annotations

import pytest

from pull_request_fixer.github_client import GitHubClient
from pull_request_fixer.pr_file_fixer import PRFileFixer

FINE_GRAINED_PREFIX = "github_pat_" + "A" * 20
PARTIAL_TOKEN = "a classic token inside a fine-grained one splits it"
CUT_URL = "a token-like run cuts the https:// off a credential URL"
OVERLAP = "a match starting inside another of its pattern is skipped"

SANITIZE_CASES = [
    ("ghp_" + "a" * 36, "[REDACTED]"),
    ("ghs_" + "a" * 36 + " ghp_" + "b" * 36, "[REDACTED] [REDACTED]"),
    ("github_pat_" + "a" * 82, "[REDACTED]"),
    (
        "fatal: https://x-access-token:abc123@github.com/o/r.git",
        "fatal: [REDACTED]github.com/o/r.git",
    ),
    ("x-access-token:Abc123@github.com", "[REDACTED]github.com"),
    pytest.param(
        f"e {FINE_GRAINED_PREFIX}ghp_{'B' * 36}{'C' * 22} e",
        "e [REDACTED] e",
        marks=pytest.mark.xfail(strict=True, reason=PARTIAL_TOKEN),
    ),
    pytest.param(
        f"e {FINE_GRAINED_PREFIX}ghs_{'B' * 36}{'C' * 22} e",
        "e [REDACTED] e",
        marks=pytest.mark.xfail(strict=True, reason=PARTIAL_TOKEN),
    ),
    pytest.param(
        "e github_pat_" + "a" * 77 + "https://u:secret@ e",
        "e [REDACTED] e",
        marks=pytest.mark.xfail(strict=True, reason=CUT_URL),
    ),
    pytest.param(
        f"e {FINE_GRAINED_PREFIX}github_pat_{'B' * 82} e",
        "e [REDACTED] e",
        marks=pytest.mark.xfail(strict=True, reason=OVERLAP),
    ),
    pytest.param(
        "e https://u:xhttps://a@b:secret@ e",
        "e [REDACTED] e",
        marks=pytest.mark.xfail(strict=True, reason=OVERLAP),
    ),
]


@pytest.mark.parametrize(("message", "expected"), SANITIZE_CASES)
def test_sanitize_message_redacts_whole_credentials(
    message: str, expected: str
) -> None:
    """Each credential becomes one marker, with no piece left over."""
    fixer = PRFileFixer(GitHubClient("x"))
    assert fixer._sanitize_message(message) == expected
