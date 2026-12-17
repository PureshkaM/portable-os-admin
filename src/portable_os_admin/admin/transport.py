"""Общий транспорт административных запросов к единственной службе."""
from __future__ import annotations

import urllib.parse
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def endpoint(url, error):
    try:
        parts = urllib.parse.urlsplit(url)
        local = parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1")
        if (not parts.hostname or parts.port == 0 or parts.username is not None
                or (parts.scheme != "https" and not local) or parts.query or parts.fragment
                or "\\" in url or any(c.isspace() or ord(c) < 32 for c in url)):
            raise ValueError
    except (ValueError, TypeError, AttributeError) as exc:
        raise error("Укажите адрес HTTPS без пароля и параметров.") from exc
    return url.rstrip("/")


def direct(request, *, timeout):
    return urllib.request.build_opener(_NoRedirect()).open(request, timeout=timeout)
