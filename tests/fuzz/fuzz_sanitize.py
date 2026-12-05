# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Fuzz the token redaction applied to git errors before they are shown.

``PRFileFixer._sanitize_message`` is documented to "Remove sensitive
information from messages" and to return a "Sanitized message with
tokens removed". Its output reaches the console and the PR comments
posted when a fix fails, and its input is git's stderr, which can carry
the token embedded in the remote URL.

Each input plants one credential of a form the method's patterns name
(``ghp_`` and ``ghs_`` tokens, ``github_pat_`` tokens, an
``https://user:secret@`` URL, or ``x-access-token:secret@``) at a
fuzz-chosen position in fuzz-chosen text.

Contract checked:

* the planted credential does not appear in the output;
* the password of a URL or ``x-access-token:`` form is drawn from one
  of three alphabets. Two are reserved: the user name, the surrounding
  text, the form's own markers and ``[REDACTED]`` never hold them.
  They are Latin-1 letters and signs (U+00A1 to U+00FF), and ASCII
  digits and punctuation other than ``@:/-_[]``. With either, any
  password character in the output is a leak, a suffix as much as the
  whole. The third is ASCII letters and digits, as in the token git
  puts in its remote URL; text around such a password keeps those
  characters, so the framed check below decides its redaction;
* the secret part of the credential, a token's body after its marker
  or a URL or ``x-access-token:`` password of any alphabet, does not
  appear whole in the output unless the surrounding text or
  ``[REDACTED]`` holds it, so a secret left behind its stripped
  prefix fails whatever the surrounding text holds;
* sanitising is idempotent: ``s(s(m)) == s(m)``;
* when the credential's leading marker is the one marker in the
  message, named or not, the output is the message with the
  credential, and nothing else, replaced by ``[REDACTED]``. This
  checks the credential where it touches the surrounding text, which
  the framed check below separates from it with spaces;
* text holding none of the patterns' literal markers (``ghp_``,
  ``ghs_``, ``github_pat_``, ``https://``, ``x-access-token:``) comes
  back unchanged, alone and when it frames the credential, separated
  by a space on each side: the output of ``f"{text} {credential}
  {text}"`` is exactly ``f"{text} [REDACTED] {text}"``. The credential
  matches its pattern whole, so this keeps the diagnostic around it
  and leaves no piece of the credential, a token's included;
* a ``github_pat_`` token, whose body can hold its own marker, framed
  the same way behind a cut-short copy of itself that keeps the marker
  and at least one character of the body, comes back as one
  ``[REDACTED]``: both are matches and they overlap, so no piece of
  the second token may survive;
* a token of the other kind overlapping it does the same: a ``ghp_``
  or ``ghs_`` token framed behind ``github_pat_`` and a body that runs
  1 to 39 characters into it, and a ``github_pat_`` token behind
  ``ghp_`` or ``ghs_`` and a body that runs 1 to 6 characters into
  ``github``, each come back as one ``[REDACTED]``, with no tail of
  the second token left.

The checks on unchanged and framed text use the surrounding text as
planted when it holds no marker, named or not, so a diagnostic keeps
its punctuation. Otherwise they use it with every ``_`` and ``:``
removed: each marker holds one, so what is left holds none, and they
assert on every input. The first checks use the text as planted.

Credential forms the patterns do not name (``gho_``, ``ghu_``, ``ghr_``,
or credentials in an ``http://`` URL) are deliberately not asserted:
neither their redaction nor its absence.

Run ``python tests/fuzz/fuzz_sanitize.py`` from the repository root to
fuzz from the seeds, or pass files to replay them.

Input layout: byte 0 picks the credential form (modulo the number of
forms) and, for the password forms, the alphabet (the quotient modulo
three: 0 for Latin-1, 1 for ASCII, 2 for letters and digits), bytes 1-2
the insertion position (little-endian, modulo the text length plus
one), bytes 3-4 the user and password lengths of the URL forms (byte 3 also
sets how much of a ``github_pat_`` token its copy keeps, and how far
tokens of the two kinds overlap), then
the credential's own characters (one byte per character), and the
remaining bytes, decoded as UTF-8 with lone surrogates kept and, for a
reserved password alphabet, that alphabet removed, are the surrounding
text. Missing bytes read as zero, so every input is checked.
"""

from __future__ import annotations

import os
from pathlib import Path
import string
import sys

_ROOT = Path(__file__).resolve().parents[2]
for _path in (_ROOT / "src", _ROOT):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from pull_request_fixer.github_client import GitHubClient  # noqa: E402
from pull_request_fixer.pr_file_fixer import PRFileFixer  # noqa: E402
from tests.fuzz._runner import decode, fuzz  # noqa: E402

TOKEN_CHARS = string.ascii_letters + string.digits
PAT_CHARS = TOKEN_CHARS + "_"
PRINTABLE = "".join(chr(code) for code in range(0x21, 0x7F))
USER_CHARS = "".join(c for c in PRINTABLE if c not in ":@/")
REDACTION = "[REDACTED]"
# Password alphabets, each absent from the markers and REDACTION.
LATIN1_SECRET_CHARS = "".join(chr(code) for code in range(0xA1, 0x100))
ASCII_SECRET_CHARS = "".join(
    c for c in PRINTABLE if not c.isalpha() and c not in "@:/-_[]"
)
RESERVED_ALPHABETS = (LATIN1_SECRET_CHARS, ASCII_SECRET_CHARS)
SECRET_ALPHABETS = (*RESERVED_ALPHABETS, TOKEN_CHARS)
MARKERS = ("ghp_", "ghs_", "github_pat_", "https://", "x-access-token:")
UNNAMED_MARKERS = ("gho_", "ghu_", "ghr_", "http://")
FORMS = ("ghp", "ghs", "github_pat", "https", "x-access-token")
PAT_MARKER = "github_pat_"
MARKER_SEPARATORS = dict.fromkeys(map(ord, "_:"))
HEADER_LEN = 5

# The method reads no state from its client; this one makes no request.
_FIXER = PRFileFixer(GitHubClient("x"))


def _seed(
    form: int,
    position: int,
    secret: bytes,
    text: str,
    lengths: tuple[int, int] = (7, 15),
) -> bytes:
    return (
        bytes((form,))
        + position.to_bytes(2, "little")
        + bytes(lengths)
        + secret
        + text.encode("utf-8", "surrogatepass")
    )


SEEDS: tuple[bytes, ...] = (
    _seed(0, 0, bytes(range(36)), ""),
    _seed(1, 8, bytes(range(36, 72)), "fatal: could not read from remote"),
    _seed(2, 3, bytes(range(82)), "remote: \n"),
    _seed(3, 20, bytes(range(22)), "fatal: unable to access 'github.com/o/r'"),
    _seed(4, 6, bytes(range(16)), "git clone https://github.com/o/r.git"),
    _seed(0, 4, bytes(36), "ghp_" + "a" * 35),
    _seed(3, 31, bytes(range(22)), "github_pat_" + "b" * 77),
    _seed(3, 5, bytes(range(22)), "https://a"),
    _seed(4, 2, bytes(range(16)), "https://h:x\udcff\ud800"),
    _seed(2, 1, bytes(82), "gho_" + "c" * 36 + " http://u:p@h"),
    _seed(1, 500, bytes(36), "é\u2028\x00" * 1400),
    _seed(8, 20, bytes(range(22)), "fatal: unable to access 'o/r' 403"),
    _seed(9, 6, bytes(range(16)), "git clone https://github.com/o/r.git"),
    _seed(8, 4, bytes(range(22)), "a1:b2@ [REDACTED] \xa7\xff"),
    _seed(13, 30, bytes(range(24)), "fatal: Authentication failed for 'o/r'"),
    _seed(14, 8, bytes(range(30, 46)), "remote: Invalid username or password."),
    # A fine-grained token holding a classic one: "github_pat_" + "A" * 20
    # + "ghp_" + "B" * 36 + "C" * 22.
    _seed(
        2,
        14,
        bytes([26] * 20 + [6, 7, 15, 62] + [27] * 36 + [28] * 22),
        "remote: denied",
    ),
    # A run read as a fine-grained token reaching into "https://".
    _seed(3, 88, bytes(range(24)), "github_pat_" + "a" * 77),
    # A fine-grained token behind a copy of itself cut to one body
    # character, and to 81.
    _seed(2, 0, bytes(range(82)), "remote: denied", (0, 0)),
    _seed(2, 0, bytes(range(82)), "remote: denied", (80, 0)),
    # Tokens of the two kinds overlapping by one character and by 39.
    _seed(0, 7, bytes(range(36)), "remote: denied", (38, 0)),
    _seed(1, 7, bytes(range(36, 72)), "remote: denied", (39, 0)),
    _seed(2, 7, bytes(range(82)), "remote: denied", (11, 0)),
)


def plant(data: bytes) -> tuple[str, str, str, str]:
    """Return (message, credential, private characters, surrounding text).

    The private characters are the password's when it is drawn from a
    reserved alphabet, and none otherwise: no output may hold any.
    """
    padded = data + bytes(max(0, HEADER_LEN - len(data)))
    form = FORMS[padded[0] % len(FORMS)]
    alphabet = SECRET_ALPHABETS[padded[0] // len(FORMS) % 3]
    reserved = alphabet in RESERVED_ALPHABETS
    position = int.from_bytes(padded[1:3], "little")
    user_len = padded[3] % 32 + 1
    password_len = padded[4] % 64 + 1

    def chars(alphabet: str, start: int, count: int) -> str:
        raw = padded[start : start + count].ljust(count, b"\0")
        return "".join(alphabet[byte % len(alphabet)] for byte in raw)

    body = HEADER_LEN
    if form in ("ghp", "ghs"):
        token = f"{form}_{chars(TOKEN_CHARS, body, 36)}"
        secret, used = "", 36
    elif form == "github_pat":
        token = f"github_pat_{chars(PAT_CHARS, body, 82)}"
        secret, used = "", 82
    elif form == "https":
        user_chars = USER_CHARS
        if reserved:
            user_chars = "".join(c for c in USER_CHARS if c not in alphabet)
        user = chars(user_chars, body, user_len)
        secret = chars(alphabet, body + user_len, password_len)
        token = f"https://{user}:{secret}@"
        used = user_len + password_len
    else:
        secret = chars(alphabet, body, password_len)
        token = f"x-access-token:{secret}@"
        used = password_len
    text = decode(padded[body + used :])
    private = secret if reserved else ""
    if private:
        text = text.translate(dict.fromkeys(map(ord, alphabet)))
    position %= len(text) + 1
    return text[:position] + token + text[position:], token, private, text


def verify_redacted(
    token: str, private: str, text: str, once: str, twice: str
) -> None:
    """Raise AssertionError unless ``once`` hides the credential, stably.

    ``text`` is the surrounding text the credential was planted in.
    """
    if type(once) is not str or token in once:
        raise AssertionError(f"credential {token!r} survives in {once!r}")
    # A reserved alphabet occurs nowhere else in the message.
    if any(char in once for char in private):
        raise AssertionError(f"secret {private!r} leaks into {once!r}")
    # Output is pieces of the text joined by markers, and no secret
    # holds "[" or "]", so a whole secret found nowhere in either can
    # only have come from the credential.
    secret = secret_part(token)
    if secret not in text and secret not in REDACTION and secret in once:
        raise AssertionError(f"secret {secret!r} leaks into {once!r}")
    if twice != once:
        raise AssertionError(f"not idempotent: {once!r} became {twice!r}")


def sole_marker(message: str) -> bool:
    """Return whether ``message`` holds one marker, the credential's.

    The planted credential starts with a marker, so a single one leaves
    none in its body, none in the surrounding text and none across its
    edges: no other match can start, and the credential's own ends
    where the credential does. The markers the patterns do not name
    count too, so no unnamed credential is required to pass through.
    """
    markers = MARKERS + UNNAMED_MARKERS
    return sum(message.count(marker) for marker in markers) == 1


def verify_in_place(message: str, token: str, once: str) -> None:
    """Raise AssertionError unless ``once`` swaps the credential alone.

    ``message`` holds ``token`` as its sole credential, so the first
    occurrence is the planted one, and the output must be the message
    with it, and only it, replaced by ``[REDACTED]``.
    """
    expected = message.replace(token, REDACTION, 1)
    if once != expected:
        at = len(os.path.commonprefix([once, expected]))
        raise AssertionError(
            f"credential at {message.find(token)} not redacted in place:"
            f" output differs at {at}: {once[at : at + 20]!r}"
        )


def secret_part(token: str) -> str:
    """Return a token's body after its marker, or a URL's password."""
    if token.endswith("@"):
        return token.rpartition(":")[2][:-1]
    for marker in (PAT_MARKER, "ghp_", "ghs_"):
        if token.startswith(marker):
            return token[len(marker) :]
    raise ValueError(f"no credential form: {token!r}")


def _marked(text: str) -> bool:
    return any(marker in text for marker in MARKERS + UNNAMED_MARKERS)


def unmarked(text: str) -> str:
    """Return ``text`` without "_" and ":", which every marker holds."""
    return text.translate(MARKER_SEPARATORS)


def probe_text(text: str) -> str:
    """Return the marker-free text the unchanged and framed checks use.

    That is ``text`` itself when it holds no marker, punctuation and
    all, and ``text`` without "_" and ":" otherwise.
    """
    return unmarked(text) if _marked(text) else text


def verify_untouched(text: str, sanitized: str) -> None:
    """Raise AssertionError if marker-free ``text`` was altered."""
    if sanitized != text:
        raise AssertionError(f"{text!r} changed to {sanitized!r}")


def frame(text: str, token: str) -> str:
    """Return ``token`` framed by ``text`` and a space on each side."""
    return f"{text} {token} {text}"


def verify_framed(text: str, sanitized: str) -> None:
    """Raise AssertionError unless a framed credential became the marker.

    ``text`` holds no marker, so the credential is the one match, and
    the output must keep the text and replace the credential, whole.
    """
    if sanitized != frame(text, REDACTION):
        raise AssertionError(f"{sanitized!r} is not {text!r} redacted")


def overlapped(token: str, data: bytes) -> str | None:
    """Return a ``github_pat_`` token behind a cut-short copy of itself.

    The copy keeps the marker and 1 to 81 body characters, chosen by
    byte 3, so it reads as a token that runs into the second one. Other
    forms return None.
    """
    if not token.startswith(PAT_MARKER):
        return None
    choice = (data[3:4] or b"\0")[0]
    body = len(token) - len(PAT_MARKER)
    return token[: len(PAT_MARKER) + 1 + choice % (body - 1)] + token


def mixed(token: str, data: bytes) -> str | None:
    """Return a token behind a token of the other kind that overlaps it.

    A ``ghp_`` or ``ghs_`` token goes behind ``github_pat_`` and 43 to
    81 body characters, so the fine-grained token's 82 run 1 to 39 into
    it. A ``github_pat_`` token goes behind ``ghp_`` or ``ghs_`` and 30
    to 35 characters, so that token's 36 run 1 to 6 into ``github``.
    Byte 3 picks the overlap and the marker. Other forms return None.
    """
    choice = (data[3:4] or b"\0")[0]
    if token.startswith(("ghp_", "ghs_")):
        return f"{PAT_MARKER}{'0' * (43 + choice % 39)}{token}"
    if token.startswith(PAT_MARKER):
        marker = ("ghp_", "ghs_")[choice // 6 % 2]
        return f"{marker}{'0' * (30 + choice % 6)}{token}"
    return None


def check(data: bytes) -> None:
    """Run one fuzz input through the sanitiser and its oracles."""
    message, token, private, text = plant(data)
    once = _FIXER._sanitize_message(message)
    verify_redacted(token, private, text, once, _FIXER._sanitize_message(once))
    if sole_marker(message):
        verify_in_place(message, token, once)
    bare = probe_text(text)
    verify_untouched(bare, _FIXER._sanitize_message(bare))
    verify_framed(bare, _FIXER._sanitize_message(frame(bare, token)))
    for pair in (overlapped(token, data), mixed(token, data)):
        if pair is not None:
            verify_framed(bare, _FIXER._sanitize_message(frame(bare, pair)))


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
