"""The session that the sources are asked with."""

import time
from typing import Any
from urllib.parse import urlsplit

import requests
from urllib3.exceptions import InvalidHeader
from urllib3.util import Retry

from sbomify_action.http_client import USER_AGENT
from sbomify_action.logging_config import logger

from .exceptions import TransientSourceError

# A host that wants to be left alone for longer than this is not waited for.
LONGEST_PAUSE_SECONDS = 60


def _requested_pause(response: requests.Response) -> float | None:
    """Seconds a throttling host wants to be left alone, or None if it does not say."""
    if response.status_code not in (429, 503):
        return None
    try:
        return Retry().parse_retry_after(response.headers["Retry-After"])
    except (KeyError, InvalidHeader):
        return None


class SourceSession(requests.Session):
    """A session that leaves a host alone for as long as it asks to be."""

    def __init__(self) -> None:
        super().__init__()
        self.headers["User-Agent"] = USER_AGENT
        self._not_before: dict[str, float] = {}

    def request(self, method: str | bytes, url: str | bytes, *args: Any, **kwargs: Any) -> requests.Response:
        """Send a request, and once more after the pause if the host asks for one.

        Raises:
            TransientSourceError: If the host asked for a pause that is too long to wait for
        """
        host = str(urlsplit(str(url)).netloc)
        for _ in range(2):
            self._wait_for(host)
            response = super().request(method, url, *args, **kwargs)
            pause = _requested_pause(response)
            if pause is None:
                break
            now = time.monotonic()
            if self._not_before.get(host, 0) <= now:
                logger.info(f"{host} asks to be left alone for {pause:.0f} seconds")
            self._not_before[host] = max(self._not_before.get(host, 0), now + pause)
            if pause > LONGEST_PAUSE_SECONDS:
                break
        return response

    def _wait_for(self, host: str) -> None:
        while (pause := self._not_before.get(host, 0) - time.monotonic()) > 0:
            if pause > LONGEST_PAUSE_SECONDS:
                raise TransientSourceError(f"{host} asks to be left alone for another {pause:.0f} seconds")
            time.sleep(pause)
