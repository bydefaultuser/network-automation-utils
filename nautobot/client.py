"""
Nautobot REST API client.

Thin wrapper around httpx that handles auth, pagination, and retries so
callers can focus on querying devices/prefixes/interfaces rather than HTTP.
"""

from __future__ import annotations

import logging
from typing import Any, Iterator
from urllib.parse import urljoin

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

log = logging.getLogger(__name__)

DEFAULT_PAGE_SIZE = 100
MAX_RETRIES = 3


class NautobotClient:
    """Synchronous Nautobot API client with pagination and retry support."""

    def __init__(self, base_url: str, token: str, timeout: float = 30.0) -> None:
        self._base = base_url.rstrip("/") + "/api/"
        self._session = httpx.Client(
            headers={
                "Authorization": f"Token {token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            timeout=timeout,
        )

    # ------------------------------------------------------------------
    # Core HTTP helpers
    # ------------------------------------------------------------------

    @retry(
        stop=stop_after_attempt(MAX_RETRIES),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        reraise=True,
    )
    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        url = urljoin(self._base, path.lstrip("/"))
        response = self._session.get(url, params=params)
        response.raise_for_status()
        return response.json()

    @retry(
        stop=stop_after_attempt(MAX_RETRIES),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        reraise=True,
    )
    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = urljoin(self._base, path.lstrip("/"))
        response = self._session.post(url, json=payload)
        response.raise_for_status()
        return response.json()

    def _paginate(
        self, path: str, params: dict[str, Any] | None = None
    ) -> Iterator[dict[str, Any]]:
        """Yield every object across all pages for a list endpoint."""
        params = dict(params or {})
        params.setdefault("limit", DEFAULT_PAGE_SIZE)
        params["offset"] = 0

        while True:
            page = self._get(path, params)
            results: list[dict[str, Any]] = page.get("results", [])
            yield from results

            if page.get("next") is None:
                break
            params["offset"] += len(results)

    # ------------------------------------------------------------------
    # Device queries
    # ------------------------------------------------------------------

    def get_devices(self, **filters: Any) -> list[dict[str, Any]]:
        """Return all devices matching keyword filters (site, role, status, …)."""
        return list(self._paginate("dcim/devices/", filters))

    def get_device(self, device_id: int) -> dict[str, Any]:
        return self._get(f"dcim/devices/{device_id}/")

    def get_interfaces(self, device_id: int) -> list[dict[str, Any]]:
        return list(self._paginate("dcim/interfaces/", {"device_id": device_id}))

    # ------------------------------------------------------------------
    # IP / prefix queries
    # ------------------------------------------------------------------

    def get_prefixes(self, **filters: Any) -> list[dict[str, Any]]:
        return list(self._paginate("ipam/prefixes/", filters))

    def get_ip_addresses(self, **filters: Any) -> list[dict[str, Any]]:
        return list(self._paginate("ipam/ip-addresses/", filters))

    # ------------------------------------------------------------------
    # Config contexts
    # ------------------------------------------------------------------

    def get_config_context(self, device_name: str) -> dict[str, Any]:
        """Fetch the rendered config context for a single device."""
        devices = list(
            self._paginate("dcim/devices/", {"name": device_name, "limit": 1})
        )
        if not devices:
            raise ValueError(f"Device not found: {device_name!r}")
        device_id = devices[0]["id"]
        return self._get(f"dcim/devices/{device_id}/", {"format": "json"}).get(
            "config_context", {}
        )

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "NautobotClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
