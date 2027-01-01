"""Keep text we did not write from being read as a command by the CI runner.

A runner scans what a job prints. GitHub Actions acts on a line that starts
with ``::`` (``::add-mask::``, ``::stop-commands::``), and it and TeamCity act on
``##[...]`` and ``##teamcity[...]`` anywhere in a line. A package name, a
licence string or a tool's error output can hold any of these.

Where a line starts is only known once the text is rendered: Rich wraps, and
``print`` writes in pieces. So the check sits on stdout and stderr themselves,
which every print, log record, Rich table and traceback goes through.
"""

import re
import sys
import threading
from typing import Any

from .redaction import mask_passwords

# A zero-width space before the character that completes a command keeps the
# text readable and stops the runner from parsing it. The runner skips
# whitespace before ``::``, so this does too.
_COMMAND_RE = re.compile(r"(?:^|(?<=[\r\n]))[^\S\r\n]*:(?=:)|##(?:vso|teamcity)?(?=\[)", re.IGNORECASE)

#: Enough of the current line to recognise ``##teamcity`` split over two writes.
_TAIL = len("##teamcity")


def defuse_commands(text: str) -> str:
    """Return ``text`` with nothing in it that a runner reads as a command."""
    return _COMMAND_RE.sub("\\g<0>\u200b", text)


class GuardedStream:
    """A text stream that defuses runner commands, except those we send on purpose.

    It masks the passwords of our addresses as well, because all output passes here.
    """

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._lock = threading.Lock()
        # What the current line holds so far, shortened to what matters.
        self._line = ""

    def write(self, text: str) -> int:
        """Write ``text``, taking into account how the current line began."""
        with self._lock:
            seen = self._line
            safe = defuse_commands(seen + mask_passwords(text))
            self._stream.write(safe[len(seen) :])
            line = safe[max(safe.rfind("\n"), safe.rfind("\r")) + 1 :].lstrip()
            # The "x" stands for the part cut off, so that the rest is not
            # taken for the start of the line.
            self._line = line if len(line) <= _TAIL else "x" + line[-_TAIL:]
        return len(text)

    def writelines(self, lines: Any) -> None:
        """Write each of ``lines`` through :meth:`write`."""
        for line in lines:
            self.write(line)

    def command(self, text: str) -> None:
        """Write one runner command of our own, on a line of its own."""
        with self._lock:
            self._stream.write(f"{text}\n")
            self._line = ""

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def guard_output() -> None:
    """Put the guard on this process's stdout and stderr."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is not None and not isinstance(stream, GuardedStream):
            setattr(sys, name, GuardedStream(stream))


def send_command(text: str) -> None:
    """Print a runner command of our own, past the guard when there is one."""
    if isinstance(sys.stdout, GuardedStream):
        sys.stdout.command(text)
    else:
        print(text)
