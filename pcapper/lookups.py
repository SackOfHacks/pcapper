"""Requests to the reputation and geolocation services, and their answers.

What every lookup needs, in one place: the API key goes to the service it
belongs to and nowhere else, an answer has a size limit, and a service that
stalls or answers nonsense costs that lookup, not the analysis.
"""

from __future__ import annotations

import http.client
import json
import urllib.request
from typing import Any, Optional

from .utils import plural

# The largest real answers (a VirusTotal object) are a few hundred KB.
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# Everything a lookup can fail with. ``URLError`` alone is not it: a read that
# times out raises ``TimeoutError``, a connection closed early
# ``IncompleteRead``, and either one ended the whole --ips analysis.
LOOKUP_ERRORS = (OSError, http.client.HTTPException, ValueError, RecursionError)


def api_request(
    url: str,
    *,
    secrets: Optional[dict[str, str]] = None,
    headers: Optional[dict[str, str]] = None,
    data: Optional[bytes] = None,
) -> urllib.request.Request:
    """A request whose ``secrets`` headers (API keys) stay with ``url``.

    urllib copies a request's headers onto the request that follows a
    redirect, to whatever host the redirect names; unredirected headers are
    the ones it leaves behind.
    """
    req = urllib.request.Request(url, data=data, headers=dict(headers or {}))
    for name, value in (secrets or {}).items():
        req.add_unredirected_header(name, value)
    return req


def read_json(resp: Any) -> Any:
    """The JSON a response carries; ``ValueError`` when it is not JSON or is
    larger than :data:`MAX_RESPONSE_BYTES`."""
    raw = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError(f"answer larger than {plural(MAX_RESPONSE_BYTES, 'byte')}")
    return json.loads(raw.decode("utf-8", errors="ignore"))


def vt_attributes(payload: Any) -> dict[str, Any]:
    """``data.attributes`` of a VirusTotal answer; empty when it has none."""
    data = payload.get("data") if isinstance(payload, dict) else None
    attrs = data.get("attributes") if isinstance(data, dict) else None
    return attrs if isinstance(attrs, dict) else {}
