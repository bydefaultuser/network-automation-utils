"""
CVE lookup utilities using the NIST NVD API v2.

Given a vendor/product/version, fetch relevant CVEs with CVSS scores and
return them sorted by severity so engineers can triage quickly.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

log = logging.getLogger(__name__)

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}


@dataclass
class CVE:
    cve_id: str
    description: str
    cvss_score: float | None
    severity: str
    published: str
    references: list[str]

    def __str__(self) -> str:
        score_str = f"{self.cvss_score:.1f}" if self.cvss_score is not None else "N/A"
        return f"[{self.severity}] {self.cve_id} (CVSS {score_str}) — {self.description[:120]}"


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str]:
    """Pull the highest-version CVSS score and severity label from a metrics block."""
    for version_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(version_key, [])
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or entries[0].get("baseSeverity", "NONE")
            return score, severity.upper()
    return None, "NONE"


def _parse_cve(item: dict[str, Any]) -> CVE:
    cve_data = item["cve"]
    cve_id: str = cve_data["id"]
    published: str = cve_data.get("published", "")

    descriptions = cve_data.get("descriptions", [])
    description = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"), ""
    )

    metrics = cve_data.get("metrics", {})
    cvss_score, severity = _extract_cvss(metrics)

    references = [r["url"] for r in cve_data.get("references", [])]

    return CVE(
        cve_id=cve_id,
        description=description,
        cvss_score=cvss_score,
        severity=severity,
        published=published,
        references=references,
    )


@retry(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=2, max=10),
    reraise=True,
)
def _fetch_page(
    client: httpx.Client,
    params: dict[str, Any],
    start_index: int,
) -> dict[str, Any]:
    response = client.get(NVD_BASE, params={**params, "startIndex": start_index})
    response.raise_for_status()
    # NVD rate-limits to ~5 req/30s without an API key
    time.sleep(0.6)
    return response.json()


def lookup_cves(
    keyword: str | None = None,
    cpe_name: str | None = None,
    cvss_v3_severity: str | None = None,
    max_results: int = 50,
    api_key: str | None = None,
) -> list[CVE]:
    """
    Search NIST NVD for CVEs matching a keyword or CPE string.

    Args:
        keyword:          Free-text search (e.g. "cisco ios xe 17.3").
        cpe_name:         CPE 2.3 URI (e.g. "cpe:2.3:o:cisco:ios_xe:17.3.1:*:*:*:*:*:*:*").
        cvss_v3_severity: Filter by severity: CRITICAL, HIGH, MEDIUM, LOW.
        max_results:      Maximum CVEs to return.
        api_key:          NVD API key (removes the 5 req/30s rate limit).

    Returns:
        List of CVE objects sorted from most to least severe.

    Example:
        >>> cves = lookup_cves(keyword="cisco ios xe 17.3", cvss_v3_severity="HIGH")
        >>> for cve in cves:
        ...     print(cve)
    """
    if not keyword and not cpe_name:
        raise ValueError("Provide at least one of: keyword, cpe_name")

    params: dict[str, Any] = {"resultsPerPage": min(max_results, 2000)}
    if keyword:
        params["keywordSearch"] = keyword
    if cpe_name:
        params["cpeName"] = cpe_name
    if cvss_v3_severity:
        params["cvssV3Severity"] = cvss_v3_severity.upper()

    headers = {"apiKey": api_key} if api_key else {}

    results: list[CVE] = []
    with httpx.Client(headers=headers, timeout=30) as client:
        page = _fetch_page(client, params, 0)
        total = page.get("totalResults", 0)
        log.info("NVD returned %d total results", total)

        for item in page.get("vulnerabilities", []):
            results.append(_parse_cve(item))

        # Paginate if needed
        fetched = len(page.get("vulnerabilities", []))
        while fetched < min(total, max_results):
            page = _fetch_page(client, params, fetched)
            batch = page.get("vulnerabilities", [])
            if not batch:
                break
            for item in batch:
                results.append(_parse_cve(item))
            fetched += len(batch)

    results.sort(key=lambda c: (_SEVERITY_ORDER.get(c.severity, 99), -(c.cvss_score or 0)))
    return results[:max_results]
