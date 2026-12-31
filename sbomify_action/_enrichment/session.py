"""The session that the sources are asked with, and the time there is for it."""

import io
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.cookiejar import DefaultCookiePolicy
from typing import Any
from urllib.parse import urlsplit

import requests
from urllib3 import HTTPResponse
from urllib3.exceptions import HTTPError, InvalidHeader
from urllib3.util import Retry

from sbomify_action.http_client import USER_AGENT
from sbomify_action.logging_config import logger

from .cache import _ttl
from .exceptions import OutOfTimeError, ThrottledError

# How many packages to ask one public service about at a time: as many as a
# browser opens connections to one host. It is not for a source whose operator
# allows less. crates.io and Repology want one request a second.
PARALLEL_REQUESTS = 6

# How long a source is left alone after a failure, and twice as long after each further one.
FIRST_PAUSE_SECONDS = 0.5

# A host that wants to be left alone for longer than this is not waited for.
LONGEST_PAUSE_SECONDS = 60

# How long the sources are asked for in one run. Failing sources are given up on
# long before, so this is for those that answer, but slowly. 0 asks none of them.
TIME_LIMIT_ENV_VAR = "SBOMIFY_ENRICHMENT_TIME_LIMIT"
DEFAULT_TIME_LIMIT_SECONDS = 60 * 60

# The time used up, for the process: a Yocto build enriches every package on its own.
_spent = 0.0
_since: float | None = None


def time_limit() -> int:
    """Seconds there are for asking the sources in one run."""
    return _ttl(TIME_LIMIT_ENV_VAR, DEFAULT_TIME_LIMIT_SECONDS)


def time_left() -> float:
    """Seconds that are left of it."""
    return time_limit() - _spent - (0 if _since is None else time.monotonic() - _since)


def reset_time() -> None:
    """Start with the whole time again."""
    global _spent
    _spent = 0.0


@contextmanager
def enriching() -> Iterator[None]:
    """Count the time this block takes."""
    global _spent, _since
    _since = time.monotonic()
    try:
        yield
    finally:
        _spent += time.monotonic() - _since
        _since = None


def pause_after(failures: int) -> None:
    """Leave a source alone that failed so many times in a row, as long as there is time."""
    time.sleep(max(0, min(FIRST_PAUSE_SECONDS * 2 ** (failures - 1), time_left())))


def _requested_pause(response: requests.Response) -> float | None:
    """Seconds a throttling host wants to be left alone, or None if it does not say."""
    if response.status_code not in (429, 503):
        return None
    try:
        return Retry().parse_retry_after(response.headers["Retry-After"])
    except (KeyError, InvalidHeader):
        return None


def _read(response: requests.Response, *args: Any, **kwargs: Any) -> None:
    """Read the body, as long as there is time.

    The timeout of a request is for each piece of its answer, so it does not end
    an answer that keeps coming. What is left without a limit is the headers:
    http.client reads up to 100 lines of 64 KB each, and only that timeout is
    between two pieces of them.
    """
    raw = response.raw
    body = []
    while True:
        try:
            # What is there already. read() would wait until there is as much as it was asked
            # for, and so would decoding: a compressed body can take long to give its first byte.
            piece = raw.read1(16 * 1024, decode_content=False)
        except HTTPError as e:
            raise requests.exceptions.ConnectionError(e) from None
        if time_left() <= 0:
            response.close()
            raise OutOfTimeError("The time for enrichment is used up")
        if not piece:
            break
        body.append(piece)
    response.raw = HTTPResponse(io.BytesIO(b"".join(body)), headers=raw.headers, preload_content=False)


class SourceSession(requests.Session):
    """A session for several threads that leaves a host alone for as long as it asks to be."""

    def __init__(self) -> None:
        super().__init__()
        self.headers["User-Agent"] = USER_AGENT
        # No source needs a cookie, and a jar is not safe to read while another thread fills it.
        self.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))
        # A hook, because requests reads the body of a redirect itself on its way to the next address.
        self.hooks["response"].append(_read)
        self._not_before: dict[str, float] = {}
        self._lock = threading.Lock()

    def request(self, method: str | bytes, url: str | bytes, *args: Any, **kwargs: Any) -> requests.Response:
        """Send a request, after the pause if the host asked for one.

        Raises:
            OutOfTimeError: If the time for enrichment is used up
            ThrottledError: If the host asks for a pause, or for one that is too long to wait for
        """
        # Without a user and password, since the host is named in the log.
        host = str(urlsplit(str(url)).netloc).rpartition("@")[2]
        self._wait_for(host)
        response = super().request(method, url, *args, **kwargs)
        pause = _requested_pause(response)
        if pause is not None:
            with self._lock:
                now = time.monotonic()
                if self._not_before.get(host, 0) <= now:
                    logger.info(f"{host} asks to be left alone for {pause:.0f} seconds")
                self._not_before[host] = max(self._not_before.get(host, 0), now + pause)
        if response.status_code == 429 or pause is not None:
            raise ThrottledError(f"HTTP {response.status_code} from {host}")
        return response

    def _wait_for(self, host: str) -> None:
        while (left := time_left()) > 0:
            pause = self._not_before.get(host, 0) - time.monotonic()
            if pause <= 0:
                return
            if pause > LONGEST_PAUSE_SECONDS:
                raise ThrottledError(f"{host} asks to be left alone for another {pause:.0f} seconds")
            time.sleep(min(pause, left))
        raise OutOfTimeError("The time for enrichment is used up")
