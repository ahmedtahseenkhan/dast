"""Crawler / spider.

Static crawler (httpx + BeautifulSoup) that discovers links and forms from an
in-scope seed and extracts injectable inputs, respecting the ScopeManager on every
discovered URL; a dynamic Playwright crawler for SPAs and client-side routes.
Both draw extra candidates from ``discovery`` (robots/sitemaps, JavaScript
bundles, JSON responses, identifier-bearing paths) behind the same scope gates.
"""

from __future__ import annotations

from .crawler import CrawlConfig, Crawler, CrawlResult
from .dynamic import DynamicCrawler

__all__ = ["CrawlConfig", "CrawlResult", "Crawler", "DynamicCrawler"]
