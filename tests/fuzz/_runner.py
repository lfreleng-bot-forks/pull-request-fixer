# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Start-up shared by the fuzz harnesses in this directory.

Each harness keeps its seeds as literals. When no argument names an
existing file, they are written to a fresh temporary directory, which
is appended after any corpus directories given on the command line.
That directory, with any inputs libFuzzer kept in it, is removed once
fuzzing ends, even when the harness is killed.
"""

from __future__ import annotations

import codecs
import contextlib
import os
from pathlib import Path
import shlex
import string
import subprocess
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

_ERRORS = "pull_request_fixer.fuzz"


def _keep_surrogates(error: UnicodeError) -> tuple[str, int]:
    """Decode an encoded surrogate as itself, else escape one byte."""
    if not isinstance(error, UnicodeDecodeError):
        raise error
    start = error.start
    chunk = error.object[start : start + 3]
    try:
        text = chunk.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        text = ""
    if len(text) == 1 and "\ud800" <= text <= "\udfff":
        return text, start + 3
    return chr(0xDC00 + error.object[start]), start + 1


codecs.register_error(_ERRORS, _keep_surrogates)


def decode(data: bytes) -> str:
    """Turn fuzz bytes into text, keeping lone surrogates.

    A surrogate encoded as UTF-8 (``\\xed\\xa0\\x80`` for U+D800) decodes
    to itself; any other invalid byte becomes a low surrogate, as with
    ``surrogateescape``.
    """
    return data.decode("utf-8", _ERRORS)


def fuzz(
    argv: Sequence[str],
    seeds: Sequence[bytes],
    start: Callable[[list[str]], object],
) -> int:
    """Run ``start`` on ``argv`` in this process; return the status.

    ``-ignore_remaining_args`` makes it exit first: libFuzzer reads no
    argument after it, so it would hide the named files or the seed
    directory and change the mode libFuzzer runs in.

    When an argument names an existing file, ``start`` replays the
    files, each once and whole. libFuzzer replays only when every
    argument that is no option names a file, so a mix of files and
    other paths makes it exit instead. On replay, the options that make
    libFuzzer run a named input more than once (``-runs``, ``-jobs`` and
    ``-workers``), cut it short (``-max_len``) or Atheris stop before
    the last (``-atheris_runs``) are dropped, and the others, such as
    ``-timeout`` and ``-rss_limit_mb``, kept. An option that replaces
    the replay with another mode (``-help``, ``-minimize_crash``,
    ``-minimize_crash_internal_step`` or ``-cleanse_crash``) makes it
    exit instead.

    Otherwise the seeds go in a temporary directory that is appended to
    ``argv``, and ``argv[0]`` becomes a shell command that runs the
    harness under this interpreter (see ``relaunch_command``). The
    directory is removed when ``start`` returns or raises, and, as
    Atheris ends the process when fuzzing stops, when this process
    exits by any means (see ``_seed_dir``). Corpus directories given in
    ``argv`` are left as they are.

    Fuzzing stays in this process, in the caller's process group, so a
    signal sent to the harness or its group, Ctrl-C and a job timeout's
    ``SIGKILL`` included, reaches libFuzzer and the workers it starts as
    it would any libFuzzer binary.
    """
    args = list(argv)
    _refuse_ignored_arguments(args)
    named = [arg for arg in args[1:] if not arg.startswith("-")]
    if any(Path(arg).is_file() for arg in named):
        _refuse_mixed_inputs(named)
        _refuse_other_modes(args)
        start(args[:1] + [a for a in args[1:] if not _dropped_on_replay(a)])
        return 0
    if args:
        args[0] = relaunch_command(args[0])
    with _seed_dir() as seed_dir:
        for index, seed in enumerate(seeds):
            (seed_dir / f"seed-{index:03d}").write_bytes(seed)
        args.append(str(seed_dir))
        _refuse_split_arguments(args)
        start(args)
    return 0


def relaunch_command(harness: str) -> str:
    """Return a shell command that runs ``harness`` under this Python.

    libFuzzer's ``-merge=1``, ``-fork`` and ``-jobs`` start workers by
    passing ``argv[0]`` and the options to ``sh``. A harness is a
    regular ``.py`` file, so ``argv[0]`` alone fails to run there, and a
    merge with no worker writes nothing to its destination.
    """
    return f"{shlex.quote(sys.executable)} {shlex.quote(harness)}"


# Options that run a named input more than once, stop before the last,
# or cut each input to a length before running it.
_REPLAY_DROPPED = ("runs", "jobs", "workers", "atheris_runs", "max_len")
# libFuzzer options that do something other than run the named inputs.
_MODE_OPTIONS = (
    "help",
    "minimize_crash",
    "minimize_crash_internal_step",
    "cleanse_crash",
)
# libFuzzer options that start workers through ``sh``.
_WORKER_OPTIONS = ("fork", "jobs", "workers", "merge", "set_cover_merge")
# Characters ``sh`` reads as part of a word, as ``shlex.quote`` has them.
_SHELL_WORD = frozenset(string.ascii_letters + string.digits + "@%+=:,./_-")


def _option(arg: str) -> tuple[str, str] | None:
    """Return the name and value of a ``-name=value`` libFuzzer option."""
    if not arg.startswith("-") or "=" not in arg:
        return None
    name, _, value = arg[1:].partition("=")
    return name, value


def _dropped_on_replay(arg: str) -> bool:
    option = _option(arg)
    return option is not None and option[0] in _REPLAY_DROPPED


def _enabled(value: str) -> bool:
    """Return whether ``value`` may turn the option on.

    Any non-zero number does; a value that is no number is taken to as
    well, so that the check errs towards refusing.
    """
    try:
        return int(value or "0") != 0
    except ValueError:
        return True


def _refuse_ignored_arguments(args: Sequence[str]) -> None:
    """Exit if libFuzzer would stop reading arguments part way.

    With ``-ignore_remaining_args`` on, libFuzzer takes no argument after
    it, so files named after it would not be replayed, and the seed
    directory appended to ``argv`` would not be read.
    """
    for arg in args[1:]:
        option = _option(arg)
        if (
            option is not None
            and option[0] == "ignore_remaining_args"
            and _enabled(option[1])
        ):
            raise SystemExit(
                f"{arg}: libFuzzer would ignore the arguments after it,"
                " named files and seed directory included"
            )


def _refuse_mixed_inputs(named: Sequence[str]) -> None:
    """Exit unless every named input is a file.

    libFuzzer replays its inputs only when each is a file, and otherwise
    fuzzes with them all as corpus directories, so a file named beside a
    directory would not be replayed once, and the seeds would be missing.
    """
    for arg in named:
        if not Path(arg).is_file():
            raise SystemExit(
                f"{arg}: name files alone to replay them, or directories"
                " alone to fuzz"
            )


def _refuse_other_modes(args: Sequence[str]) -> None:
    """Exit if an option would replace the replay of the named files."""
    for arg in args[1:]:
        option = _option(arg)
        if (
            option is not None
            and option[0] in _MODE_OPTIONS
            and _enabled(option[1])
        ):
            raise SystemExit(
                f"{arg}: the harness replays named files, each once,"
                " and runs no other libFuzzer mode on them"
            )


def _refuse_split_arguments(args: Sequence[str]) -> None:
    """Exit if a worker would get an argument the shell splits.

    libFuzzer builds a worker's command by joining the options and
    corpus paths with spaces, unquoted, and runs it with ``sh``. A path
    holding a space or another character the shell reads would reach
    the worker cut or changed, so refuse to start instead.
    """
    if not any(
        (option := _option(arg)) is not None
        and option[0] in _WORKER_OPTIONS
        and _enabled(option[1])
        for arg in args[1:]
    ):
        return
    for arg in args[1:]:
        if not arg or any(c.isascii() and c not in _SHELL_WORD for c in arg):
            raise SystemExit(
                f"{arg!r}: libFuzzer passes it to its workers unquoted;"
                " use a path holding no space or shell character"
            )


_JANITOR = """\
import os, shutil, sys, tempfile
path = tempfile.mkdtemp(prefix="pull-request-fixer-seeds-")
try:
    with open(sys.stdout.fileno(), "wb") as out:
        out.write(os.fsencode(path))
    sys.stdin.buffer.read()
finally:
    shutil.rmtree(path, ignore_errors=True)
"""


@contextlib.contextmanager
def _seed_dir() -> Iterator[Path]:
    """Yield a temporary directory removed once this process lets go.

    A janitor process in a session of its own makes the directory and
    removes it when its stdin reads empty: when the block ends, or when
    this process exits, even by ``SIGKILL`` to its process group. The
    pipe is not inherited, so the workers libFuzzer starts do not hold
    it open.
    """
    janitor = subprocess.Popen(
        [sys.executable, "-I", "-c", _JANITOR],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        start_new_session=True,
    )
    if janitor.stdin is None or janitor.stdout is None:
        raise RuntimeError("janitor started without pipes")
    try:
        path = os.fsdecode(janitor.stdout.read())
        if not path:
            raise RuntimeError("janitor made no seed directory")
        yield Path(path)
    finally:
        janitor.stdin.close()
        janitor.stdout.close()
        janitor.wait()
