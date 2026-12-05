# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Token redaction applied to git errors before they are shown."""

from __future__ import annotations

import time
import tracemalloc

import pytest

from pull_request_fixer.github_client import GitHubClient
from pull_request_fixer.pr_file_fixer import PRFileFixer

FINE_GRAINED_PREFIX = "github_pat_" + "A" * 20

SANITIZE_CASES = [
    ("ghp_" + "a" * 36, "[REDACTED]"),
    ("ghs_" + "a" * 36 + " ghp_" + "b" * 36, "[REDACTED] [REDACTED]"),
    ("github_pat_" + "a" * 82, "[REDACTED]"),
    (
        "fatal: https://x-access-token:abc123@github.com/o/r.git",
        "fatal: [REDACTED]github.com/o/r.git",
    ),
    ("x-access-token:Abc123@github.com", "[REDACTED]github.com"),
    (
        f"e {FINE_GRAINED_PREFIX}ghp_{'B' * 36}{'C' * 22} e",
        "e [REDACTED] e",
    ),
    (
        f"e {FINE_GRAINED_PREFIX}ghs_{'B' * 36}{'C' * 22} e",
        "e [REDACTED] e",
    ),
    ("e github_pat_" + "a" * 77 + "https://u:secret@ e", "e [REDACTED] e"),
    (f"e {FINE_GRAINED_PREFIX}github_pat_{'B' * 82} e", "e [REDACTED] e"),
    ("e https://u:xhttps://a@b:secret@ e", "e [REDACTED] e"),
    (
        "https://:p@ https://u:@ x-access-token:@",
        "https://:p@ https://u:@ x-access-token:@",
    ),
    ("https://u:@:p@ x-access-token:a:@", "https://u:@:p@ [REDACTED]"),
    ("https://u@h:p@h https://a/b:c@", "[REDACTED]h [REDACTED]"),
]


@pytest.mark.parametrize(("message", "expected"), SANITIZE_CASES)
def test_sanitize_message_redacts_whole_credentials(
    message: str, expected: str
) -> None:
    """Each credential becomes one marker, with no piece left over."""
    fixer = PRFileFixer(GitHubClient("x"))
    assert fixer._sanitize_message(message) == expected


# Explicit IDs keep these megabyte-long strings out of the test names.
SHARED_DELIMITER_MESSAGES = [
    pytest.param("https://u:" + "https://" * 100_000 + "@", id="https-url"),
    pytest.param("x-access-token:" * 100_000 + "@", id="access-token"),
]


@pytest.mark.parametrize("message", SHARED_DELIMITER_MESSAGES)
def test_sanitize_message_stays_linear(message: str) -> None:
    """Prefixes sharing one ":" and "@" do not each rescan up to them."""
    fixer = PRFileFixer(GitHubClient("x"))
    started = time.perf_counter()
    assert fixer._sanitize_message(message) == "[REDACTED]"
    # Linear work takes well under a tenth of this; quadratic, minutes.
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("message", SHARED_DELIMITER_MESSAGES)
def test_sanitize_message_streams_overlapping_spans(message: str) -> None:
    """Overlapping matches collapse as found, not after all are stored."""
    if tracemalloc.is_tracing():
        pytest.skip("tracemalloc already runs; its peak predates this test")
    fixer = PRFileFixer(GitHubClient("x"))
    tracemalloc.start()
    try:
        assert fixer._sanitize_message(message) == "[REDACTED]"
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    # Holding the 100,000 spans takes over 10 MB; streaming, a few KB.
    assert peak < 1_000_000
