"""Secret scrubbing for text that may end up in logs or exception messages.

Upstreams occasionally echo request payloads or include credentials in debug
responses, and CI log lines outlive the 15-minute lifetime of an OIDC-minted
token. Anything derived from a remote response body goes through here first.
"""

import os
import re

# Redact Bearer tokens and JWT-shaped substrings.
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-+/=]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")


# The addresses that are set by the user and may hold a name and a password.
_ADDRESSES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "API_BASE_URL", "DTRACK_API_URL")
_LOGIN_RE = re.compile(r"(?:[A-Za-z][\w+.-]*://)?([^:/]*):(?!//)(.+)@")


def mask_passwords(text: str) -> str:
    """Take the passwords out of the addresses this run was given.

    A runner masks a secret only where all of it is shown. An error about an
    address quotes a part of it: a password with an unescaped ``#``, ``/``,
    ``?`` or ``@`` is cut in two there, and the rest can be taken for the host.
    """
    for name in _ADDRESSES:
        for value in (os.environ.get(name), os.environ.get(name.lower())):
            if not value or not (login := _LOGIN_RE.match(value)):
                continue
            user, password = login.groups()
            parts = {password, *re.split(r"[@/?#\\]", password)} - {""}
            for part in sorted(parts, key=len, reverse=True):
                # A short part is masked only behind the name, or it would match unrelated text.
                before = "" if len(part) > 3 else f"{user}:"
                if before != ":":
                    text = re.sub(re.escape(before + part), lambda _: f"{before}[REDACTED]", text, flags=re.IGNORECASE)
    return text


def scrub_secrets(text: str) -> str:
    """Replace the passwords of our addresses, and anything that looks like a Bearer token or JWT."""
    text = mask_passwords(text)
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    text = _JWT_RE.sub("[REDACTED-JWT]", text)
    return text
