#!/usr/bin/env python3
"""
BountyForge v2.0 - Network Fetcher Module
Multi-threaded HTTP fetcher with proxy rotation, rate limiting,
stealth headers, and retry logic.
"""

import time
import random
import threading
import collections
import urllib.parse
import urllib.request
import urllib.error
import concurrent.futures

from .display import log, progress_bar, CY, G, Y, R, BR, DM, RS

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

# ─── User-Agent Pool for Stealth ─────────────────────────────
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
]

# ─── Stealth Header Profiles ─────────────────────────────────
def get_stealth_headers(url=None):
    """Generate realistic browser headers with random User-Agent."""
    ua = random.choice(USER_AGENTS)
    headers = {
        "User-Agent": ua,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "DNT": "1",
        "Cache-Control": "max-age=0",
    }
    # Add referer for JS files
    if url and url.endswith('.js'):
        parsed = urllib.parse.urlparse(url)
        headers["Referer"] = f"{parsed.scheme}://{parsed.netloc}/"
        headers["Accept"] = "*/*"
        headers["Sec-Fetch-Dest"] = "script"
        headers["Sec-Fetch-Mode"] = "no-cors"
    return headers


class RateLimiter:
    """Token bucket rate limiter for controlled request pacing."""

    def __init__(self, requests_per_second=0, burst=1):
        """
        Args:
            requests_per_second: Max requests per second (0 = unlimited)
            burst: Max burst size
        """
        self.rate = requests_per_second
        self.burst = burst
        self.tokens = burst
        self.last_time = time.monotonic()
        self._lock = threading.Lock()
        self.enabled = requests_per_second > 0

    def acquire(self):
        """Wait until a request is allowed."""
        if not self.enabled:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self.last_time
            self.last_time = now
            self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
            if self.tokens < 1:
                sleep_time = (1 - self.tokens) / self.rate
                time.sleep(sleep_time)
                self.tokens = 0
            else:
                self.tokens -= 1


class ProxyRotator:
    """Rotate through a list of proxies."""

    def __init__(self, proxy_file=None, proxies=None):
        self.proxies = []
        self._index = 0
        self._lock = threading.Lock()
        self._failed = set()

        if proxy_file:
            try:
                with open(proxy_file) as f:
                    self.proxies = [l.strip() for l in f if l.strip() and not l.startswith('#')]
                log("STEALTH", f"Loaded {G}{len(self.proxies)}{RS} proxies from {proxy_file}")
            except Exception as e:
                log("WARN", f"Failed to load proxy file: {e}")
        elif proxies:
            self.proxies = proxies

    def get_next(self):
        """Get next working proxy in rotation."""
        if not self.proxies:
            return None
        with self._lock:
            attempts = 0
            while attempts < len(self.proxies):
                proxy = self.proxies[self._index % len(self.proxies)]
                self._index += 1
                if proxy not in self._failed:
                    return self._format_proxy(proxy)
                attempts += 1
            # All failed, reset and try again
            self._failed.clear()
            return self._format_proxy(self.proxies[0])

    def mark_failed(self, proxy_url):
        """Mark a proxy as failed."""
        with self._lock:
            # Extract the raw proxy string from the URL
            for p in self.proxies:
                if p in proxy_url:
                    self._failed.add(p)
                    break

    def _format_proxy(self, proxy):
        """Format proxy string as dict for requests."""
        if not proxy.startswith(('http://', 'https://', 'socks')):
            proxy = f"http://{proxy}"
        return {"http": proxy, "https": proxy}

    @property
    def available(self):
        return len(self.proxies) > 0


class JSFetcher:
    """
    Multi-threaded JS file fetcher with:
    - Proxy rotation
    - Rate limiting
    - Stealth headers (random UA, realistic headers)
    - Retry with exponential backoff
    - Connection pooling
    """

    def __init__(self, threads=20, timeout=15, retries=3,
                 rate_limit=0, proxy_file=None, stealth=False,
                 delay_range=(0, 0), verify_tls=True):
        self.threads = threads
        self.timeout = timeout
        self.retries = retries
        self.stealth = stealth
        self.verify_tls = verify_tls
        self.delay_range = delay_range
        self._lock = threading.Lock()
        self.stats = collections.Counter()

        # Rate limiter
        self.rate_limiter = RateLimiter(rate_limit)

        # Proxy rotator
        self.proxy_rotator = ProxyRotator(proxy_file=proxy_file)

        # Connection pool (thread-local)
        self._local = threading.local()

    def _get_session(self):
        """Get or create a thread-local requests session."""
        if not HAS_REQUESTS:
            return None
        if not hasattr(self._local, 'session') or self._local.session is None:
            s = requests.Session()
            retry = Retry(
                total=self.retries,
                backoff_factor=0.5,
                status_forcelist=[429, 500, 502, 503, 504],
                allowed_methods=["GET", "HEAD"],
            )
            adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=10)
            s.mount("http://", adapter)
            s.mount("https://", adapter)
            self._local.session = s
        return self._local.session

    def _apply_delay(self):
        """Apply random delay between requests for stealth."""
        if self.delay_range and self.delay_range[1] > 0:
            delay = random.uniform(self.delay_range[0], self.delay_range[1])
            time.sleep(delay)

    def _fetch_one(self, url):
        """Fetch a single URL with all stealth/retry/proxy features."""
        # Rate limiting
        self.rate_limiter.acquire()

        # Random delay for stealth
        if self.stealth:
            self._apply_delay()

        session = self._get_session()
        headers = get_stealth_headers(url) if self.stealth else {
            "User-Agent": random.choice(USER_AGENTS),
            "Accept": "*/*",
        }

        # Get proxy if available
        proxies = None
        if self.proxy_rotator.available:
            proxies = self.proxy_rotator.get_next()

        try:
            if session:
                resp = session.get(
                    url,
                    headers=headers,
                    timeout=self.timeout,
                    verify=self.verify_tls,
                    allow_redirects=True,
                    proxies=proxies,
                    stream=False,
                )
                if resp.status_code == 200:
                    content = resp.text
                    # Basic content validation
                    if len(content) < 10:
                        with self._lock:
                            self.stats["empty"] += 1
                        return url, None
                    with self._lock:
                        self.stats["success"] += 1
                        self.stats["bytes"] += len(content)
                    return url, content
                elif resp.status_code == 403 and proxies:
                    # Proxy might be blocked, mark as failed
                    self.proxy_rotator.mark_failed(str(proxies.get("http", "")))
                    with self._lock:
                        self.stats["blocked"] += 1
                    return url, None
                elif resp.status_code == 429:
                    with self._lock:
                        self.stats["rate_limited"] += 1
                    return url, None
                else:
                    with self._lock:
                        self.stats["error"] += 1
                        self.stats[f"http_{resp.status_code}"] += 1
                    return url, None
            else:
                # Fallback to urllib
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    content = resp.read().decode("utf-8", errors="replace")
                    with self._lock:
                        self.stats["success"] += 1
                        self.stats["bytes"] += len(content)
                    return url, content
        except Exception:
            with self._lock:
                self.stats["error"] += 1
            return url, None

    def fetch_all(self, urls, progress_cb=None):
        """
        Fetch all URLs using thread pool.

        Args:
            urls: List of URLs to fetch
            progress_cb: Optional callback(done, total)

        Returns:
            Dict[url, content]
        """
        results = {}
        total = len(urls)
        if total == 0:
            return results

        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_url = {executor.submit(self._fetch_one, url): url for url in urls}
            for future in concurrent.futures.as_completed(future_to_url):
                url, content = future.result()
                if content:
                    results[url] = content
                done += 1
                if progress_cb:
                    progress_cb(done, total)
                elif done % max(1, total // 20) == 0 or done == total:
                    progress_bar(done, total, color=CY)

        if total > 0:
            print()  # Newline after progress bar

        return results

    def check_cors(self, urls, threads=None):
        """
        Check CORS misconfiguration on a list of URLs.

        Tests:
        1. Origin: null (should not be reflected)
        2. Origin: evil.com (should not be reflected)
        3. Origin: target.com.evil.com (subdomain bypass)
        4. Credentials: Access-Control-Allow-Credentials: true

        Returns:
            List of CORS findings
        """
        if not HAS_REQUESTS:
            log("WARN", "requests library required for CORS checks")
            return []

        findings = []
        threads = threads or min(self.threads, 20)

        def check_one_cors(url):
            """Check a single URL for CORS misconfiguration."""
            parsed = urllib.parse.urlparse(url)
            origin = f"{parsed.scheme}://{parsed.netloc}"
            results = []

            test_origins = [
                ("null", "Null Origin Reflected"),
                ("https://evil.com", "Arbitrary Origin Reflected"),
                (f"https://{parsed.netloc}.evil.com", "Subdomain Bypass"),
                (f"https://evil{parsed.netloc}", "Prefix Bypass"),
            ]

            session = self._get_session()
            if not session:
                return results

            for test_origin, vuln_type in test_origins:
                try:
                    headers = get_stealth_headers(url)
                    headers["Origin"] = test_origin

                    resp = session.get(
                        url, headers=headers, timeout=self.timeout,
                        verify=self.verify_tls, allow_redirects=True
                    )

                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    acac = resp.headers.get("Access-Control-Allow-Credentials", "")

                    if acao and (acao == test_origin or acao == "*"):
                        severity = "HIGH" if acac.lower() == "true" else "MEDIUM"
                        results.append({
                            "url": url,
                            "type": vuln_type,
                            "severity": severity,
                            "origin_tested": test_origin,
                            "acao": acao,
                            "credentials": acac.lower() == "true",
                        })
                except Exception:
                    pass

            return results

        log("CORS", f"Checking CORS on {CY}{len(urls)}{RS} URLs with {Y}{threads}{RS} threads")
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(check_one_cors, url): url for url in urls}
            done = 0
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                findings.extend(result)
                done += 1
                if done % max(1, len(urls) // 10) == 0 or done == len(urls):
                    progress_bar(done, len(urls), color=Y)

        print()
        return findings
