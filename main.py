#!/usr/bin/env python3
"""cf_clearance scraper for POST-protected endpoints.

Rewritten from https://github.com/Xewdy444/CF-Clearance-Scraper (GET -> POST).

The navigation is issued as a real POST document request: the navigation is
paused in the CDP Fetch domain and resumed with method="POST", a base64 encoded
body and rewritten headers. No in-page fetch() workaround.

Challenge solving is delegated to zendriver's own verify_cf() helper.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import html as html_lib
import json
import logging
import os
import random
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

import zendriver
from zendriver import cdp
from zendriver.cdp.emulation import UserAgentBrandVersion, UserAgentMetadata
from zendriver.cdp.fetch import (
    AuthChallengeResponse,
    AuthRequired,
    HeaderEntry,
    RequestPattern,
    RequestPaused,
    RequestStage,
)
from zendriver.cdp.network import ResourceType, T_JSON_DICT
from zendriver.core.connection import Connection, ProtocolException

BUILD = "cf-post-clearance build 21"

# False shows the browser window. --headed overrides this without editing.
HEADLESS = True

# True leaves the browser open after the run until Enter is pressed.
KEEP_OPEN = True

# How long to wait for a challenge marker after the navigation.
CHALLENGE_GRACE = 15.0
CHALLENGE_POLL = 1.0

# Entries kept per domain in the --file output (0 = unlimited).
MAX_ENTRIES = 10

CHALLENGE_MARKERS = (
    "cf-please-wait",
    "challenge-platform",
    "cdn-cgi/challenge-platform",
    "challenge-running",
    "challenge-error-text",
    "_cf_chl_opt",
)

TRACE_URLS = (
    "https://1.1.1.1/cdn-cgi/trace",
    "https://cloudflare.com/cdn-cgi/trace",
    "https://www.cloudflare.com/cdn-cgi/trace",
)

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; ) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/83.0.4103.97 Safari/537.36,gzip(gfe)"
)

# Makes the navigation look like an XHR so API-side WAF rules behave.
API_MODE_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Site": "same-site",
    "X-Requested-With": "XMLHttpRequest",
}

_UA_VERSION_RE = re.compile(r"Chrome/(\d+)\.(\d+)\.(\d+)\.(\d+)")
_HOP_HEADERS = {"content-length", "host", "connection"}


# --------------------------------------------------------------------------- #
# User agent metadata (version aware: GREASE brands only exist from Chrome 90)
# --------------------------------------------------------------------------- #
def build_user_agent_metadata(user_agent: str) -> Optional[UserAgentMetadata]:
    match = _UA_VERSION_RE.search(user_agent)
    if match is None:
        return None

    major = int(match.group(1))
    full_version = ".".join(match.group(i) for i in range(1, 5))

    if major >= 90:
        brands = [
            UserAgentBrandVersion(brand="Not)A;Brand", version="8"),
            UserAgentBrandVersion(brand="Chromium", version=str(major)),
            UserAgentBrandVersion(brand="Google Chrome", version=str(major)),
        ]
    else:
        brands = [
            UserAgentBrandVersion(brand="Chromium", version=str(major)),
            UserAgentBrandVersion(brand="Google Chrome", version=str(major)),
        ]

    fields = dict(
        architecture="x86",
        bitness="64",
        brands=brands,
        full_version_list=brands,
        mobile=False,
        model="",
        platform="Windows",
        platform_version="10.0.0",
        full_version=full_version,
        wow64=False,
    )

    try:
        return UserAgentMetadata(form_factors=["Desktop"], **fields)
    except TypeError:
        return UserAgentMetadata(**fields)


# --------------------------------------------------------------------------- #
# Proxy
# --------------------------------------------------------------------------- #
@dataclass
class Proxy:
    scheme: str
    host: str
    port: Optional[int] = None
    username: Optional[str] = None
    password: Optional[str] = None

    @classmethod
    def parse(cls, proxy_url: str, auth: Optional[str] = None) -> "Proxy":
        parsed = urlparse(proxy_url)
        scheme = (parsed.scheme or "http").lower()

        if scheme not in ("http", "https", "socks4", "socks5"):
            raise ValueError(f"unsupported proxy scheme: {scheme!r}")

        username, password = parsed.username, parsed.password

        if auth is not None:
            if ":" not in auth:
                raise ValueError("--proxy-auth must be USER:PASS")
            username, password = auth.split(":", 1)

        if not parsed.hostname:
            raise ValueError(f"invalid proxy URL: {proxy_url!r}")

        return cls(
            scheme=scheme,
            host=parsed.hostname,
            port=parsed.port,
            username=username,
            password=password,
        )

    @property
    def host_port(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host

    @property
    def url(self) -> str:
        """Chrome rejects credentials inline in --proxy-server."""
        return f"{self.scheme}://{self.host_port}"

    @property
    def has_auth(self) -> bool:
        return self.username is not None


# --------------------------------------------------------------------------- #
# Challenge
# --------------------------------------------------------------------------- #
class ChallengePlatform(Enum):
    JAVASCRIPT = "non-interactive"
    MANAGED = "managed"
    INTERACTIVE = "interactive"


CHALLENGE_MESSAGES = {
    ChallengePlatform.JAVASCRIPT: "Solving Cloudflare challenge [JavaScript]...",
    ChallengePlatform.MANAGED: "Solving Cloudflare challenge [Managed]...",
    ChallengePlatform.INTERACTIVE: "Solving Cloudflare challenge [Interactive]...",
}


def same_resource(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (
        pa.scheme == pb.scheme
        and pa.netloc.lower() == pb.netloc.lower()
        and pa.path.rstrip("/") == pb.path.rstrip("/")
        and pa.query == pb.query
    )


def literal_pattern(url: str) -> str:
    """Escape CDP wildcards so only this exact document is intercepted."""
    return url.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def detect_block(html: str) -> Optional[Tuple[Optional[str], Optional[str]]]:
    """Return (error code, ray id) if the page is a WAF block, not a challenge."""
    if "_cf_chl_opt" in html or "cType: '" in html:
        return None

    title = re.search(r"<title>(.*?)</title>", html, re.I | re.S)
    text = re.sub(r"<(script|style)\b.*?</\1>|<[^>]+>", " ", html, flags=re.I | re.S)
    text = " ".join(html_lib.unescape(text).split())

    code = re.search(r"\bError(?: code)?:? ?(10\d\d)\b", text, re.I)
    ray = re.search(r"Ray ID:? ?([0-9a-f]{12,})", text, re.I)
    attention = title is not None and "Attention Required" in title.group(1)

    if not attention and not (code and ray):
        return None

    return (code.group(1) if code else None, ray.group(1) if ray else None)


async def wait_for_enter() -> None:
    """Cancellable replacement for input(); returns at once without a terminal."""
    if not sys.stdin or not sys.stdin.isatty():
        return

    loop = asyncio.get_running_loop()
    done = loop.create_future()

    def on_input() -> None:
        sys.stdin.readline()
        if not done.done():
            done.set_result(None)

    print("\nEnter zum Beenden... ", end="", flush=True)
    try:
        loop.add_reader(sys.stdin.fileno(), on_input)
    except NotImplementedError:  # Windows
        input()
        return

    try:
        await done
    finally:
        loop.remove_reader(sys.stdin.fileno())


def snippet(text: str, limit: int = 400) -> str:
    return " ".join(text.split())[:limit]


# --------------------------------------------------------------------------- #
# Solver
# --------------------------------------------------------------------------- #
class CloudflareSolver:
    def __init__(
        self,
        *,
        user_agent: str,
        timeout: float,
        http2: bool,
        http3: bool,
        headless: bool,
        no_sandbox: bool,
        browser_path: Optional[str],
        proxy: Optional[Proxy],
        method: str,
        body: bytes,
        content_type: str,
        extra_headers: Dict[str, str],
        humanize: bool,
    ) -> None:
        config = zendriver.Config(
            headless=headless, browser_executable_path=browser_path
        )
        config.add_argument("--disable-blink-features=AutomationControlled")

        if not http2:
            config.add_argument("--disable-http2")
        if not http3:
            config.add_argument("--disable-quic")
        if no_sandbox:
            config.add_argument("--no-sandbox")
        if proxy is not None:
            config.add_argument(f"--proxy-server={proxy.url}")

        self._user_agent = user_agent
        self._proxy = proxy
        self._method = method.upper()
        self._body = body
        self._content_type = content_type
        self._extra_headers = extra_headers
        self._timeout = timeout
        self._humanize = humanize
        self._post_issued = False
        self._target = ""
        self._prepare: Optional[Callable[[Any], Any]] = None
        self._class_patched = False
        self._fetch_active = False
        self._handlers_added = False
        self._fetch_handlers_added = False
        self.last_status: Optional[int] = None
        self.navigation_failed = False
        self.block: Optional[Tuple[Optional[str], Optional[str]]] = None
        # (status, from, to) of every document redirect that started at the target
        self.redirects: List[Tuple[int, str, str]] = []
        self._cf_ray: Optional[str] = None

        self.driver = zendriver.Browser(config)

    async def __aenter__(self) -> "CloudflareSolver":
        try:
            await self.driver.start()
        except BaseException:
            await self._stop()
            raise
        return self

    async def __aexit__(self, exc_type: Any, *_: Any) -> None:
        if exc_type is not None:
            # the browser may already be gone; its complaints are just noise
            logging.getLogger("zendriver").setLevel(logging.CRITICAL)
        await self._stop()

    async def _stop(self) -> None:
        try:
            await self.driver.stop()
        except Exception as error:  # noqa: BLE001
            logging.debug("browser stop failed: %s", error)

    # -- CDP handlers ------------------------------------------------------- #
    async def _on_auth_required(self, event: AuthRequired) -> None:
        if event.auth_challenge.source == "Proxy" and self._proxy is not None:
            response = AuthChallengeResponse(
                response="ProvideCredentials",
                username=self._proxy.username,
                password=self._proxy.password,
            )
        else:
            response = AuthChallengeResponse(response="Default")

        try:
            await self.driver.main_tab.send(
                cdp.fetch.continue_with_auth(event.request_id, response)
            )
        except Exception as error:  # noqa: BLE001
            logging.debug("auth handling skipped: %s", error)

    async def _on_response(self, event: Any) -> None:
        try:
            if event.type_ != ResourceType.DOCUMENT:
                return
            if urlparse(event.response.url).netloc.lower() != urlparse(
                self._target
            ).netloc.lower():
                return
            self.last_status = event.response.status
            self._cf_ray = next(
                (v for k, v in event.response.headers.items() if k.lower() == "cf-ray"),
                None,
            )
            logging.debug("Document response: HTTP %s", self.last_status)
        except Exception:
            pass

    async def _on_request_will_be_sent(self, event: Any) -> None:
        previous = event.redirect_response
        if previous is None or event.type_ != ResourceType.DOCUMENT:
            return
        start = self.redirects[-1][2] if self.redirects else self._target
        # a 307/308 onto the same URL keeps method and body: nothing to report
        if previous.status in (307, 308) and same_resource(previous.url, event.request.url):
            return
        if same_resource(previous.url, start):
            self.redirects.append((previous.status, previous.url, event.request.url))

    async def _on_request_paused(self, event: RequestPaused) -> None:
        tab = self.driver.main_tab
        request = event.request

        try:
            if self._post_issued or not same_resource(request.url, self._target):
                await tab.send(cdp.fetch.continue_request(request_id=event.request_id))
                return

            self._post_issued = True

            merged: Dict[str, str] = {}
            for name, value in request.headers.items():
                if name.lower() in _HOP_HEADERS:
                    continue
                merged[name] = value

            # our headers win, case-insensitively
            for name, value in self._extra_headers.items():
                for existing in [k for k in merged if k.lower() == name.lower()]:
                    merged.pop(existing)
                merged[name] = value

            if self._content_type and not any(
                k.lower() == "content-type" for k in merged
            ):
                merged["Content-Type"] = self._content_type

            logging.debug(
                "Rewriting navigation to %s %s (%d byte body)",
                self._method,
                request.url,
                len(self._body),
            )
            if logging.getLogger().isEnabledFor(logging.DEBUG):
                logging.debug("Headers: %s", sorted(merged))

            await tab.send(
                cdp.fetch.continue_request(
                    request_id=event.request_id,
                    url=request.url,
                    method=self._method,
                    post_data=(
                        base64.b64encode(self._body).decode("ascii")
                        if self._method not in ("GET", "HEAD")
                        else None
                    ),
                    headers=[HeaderEntry(name=n, value=v) for n, v in merged.items()],
                )
            )
        except Exception as error:  # noqa: BLE001 - stale request ids, closed session
            logging.debug("request handling skipped: %s", error)

    # -- browser setup ------------------------------------------------------ #
    def _install_user_agent_override(self) -> None:
        metadata = build_user_agent_metadata(self._user_agent)
        user_agent = self._user_agent

        async def prepare(connection: Any) -> None:
            if getattr(connection, "_prep_headless_done", False):
                return
            connection._prep_headless_done = True
            await connection.send(
                cdp.network.set_user_agent_override(
                    user_agent,
                    accept_language="en-US,en;q=0.9",
                    platform="Win32",
                    user_agent_metadata=metadata,
                )
            )
            if connection.type_ in ("page", "iframe"):
                await connection._auto_attach_children()

        self._prepare = prepare

        try:
            type.__setattr__(Connection, "_prepare_headless", prepare)
            self._class_patched = True
        except Exception as error:  # noqa: BLE001
            logging.debug("class patch failed, falling back to instance: %s", error)
            self._class_patched = False

    def _add_handlers(self) -> None:
        tab = self.driver.main_tab

        if not self._handlers_added:
            self._handlers_added = True
            tab.add_handler(cdp.network.ResponseReceived, self._on_response)
            tab.add_handler(cdp.network.RequestWillBeSent, self._on_request_will_be_sent)

        if not self._fetch_handlers_added:
            self._fetch_handlers_added = True
            tab.add_handler(RequestPaused, self._on_request_paused)
            if self._proxy is not None and self._proxy.has_auth:
                tab.add_handler(AuthRequired, self._on_auth_required)

    async def _enable_fetch(self) -> None:
        self._add_handlers()
        tab = self.driver.main_tab

        # zendriver enables the domains of new handlers along with the next
        # command (Fetch without any pattern), so ours has to come after that
        try:
            await tab.send(cdp.network.enable())
        except ProtocolException as error:
            logging.debug("network.enable failed: %s", error)

        await tab.send(
            cdp.fetch.enable(
                patterns=[
                    RequestPattern(
                        url_pattern=literal_pattern(self._target),
                        resource_type=ResourceType.DOCUMENT,
                        request_stage=RequestStage.REQUEST,
                    )
                ],
                handle_auth_requests=bool(self._proxy and self._proxy.has_auth),
            )
        )
        self._fetch_active = True

    async def _rearm_fetch(self) -> None:
        if self._fetch_active:
            try:
                await self.driver.main_tab.send(cdp.fetch.disable())
            except Exception as error:  # noqa: BLE001
                logging.debug("fetch.disable failed: %s", error)
            self._fetch_active = False
        await self._enable_fetch()

    async def _release_fetch(self) -> None:
        if self._proxy is not None and self._proxy.has_auth:
            return
        # with the handler left in place zendriver would re-enable Fetch for
        # every request on the next command
        self.driver.main_tab.remove_handlers(RequestPaused, self._on_request_paused)
        self._fetch_handlers_added = False
        try:
            await self.driver.main_tab.send(cdp.fetch.disable())
        except Exception as error:  # noqa: BLE001
            logging.debug("fetch.disable failed: %s", error)
        self._fetch_active = False

    async def check_proxy(self) -> int:
        self._install_user_agent_override()
        tab = self.driver.main_tab

        for url in TRACE_URLS:
            self._target = url
            await self._rearm_fetch()

            try:
                await self.driver.get(url)
            except Exception as error:  # noqa: BLE001
                logging.debug("%s did not load: %s", url, error)
                continue

            current = await tab.evaluate("location.href")
            if isinstance(current, str) and current.startswith("chrome-error://"):
                logging.debug("%s failed", url)
                continue

            logging.info("Proxy reachable via %s", url)

            text = await tab.get_content()
            for line in text.replace("<br>", "\n").splitlines():
                line = line.strip()
                if line.startswith(("ip=", "loc=", "colo=", "http=")):
                    logging.info("%s", line)

            if "ip=" not in text:
                logging.info("No trace fields on this endpoint, but the tunnel works.")
            return 0

        logging.error("No trace endpoint loaded — proxy unreachable or auth rejected.")
        return 1

    async def resolve_redirect(self, url: str) -> str:
        """Follow redirects with a plain GET and return where they end."""
        self._install_user_agent_override()
        await self.driver.get()
        self._target = url
        self._post_issued = True  # let the GET pass through unchanged
        await self._rearm_fetch()
        await self.driver.get(url)

        final = self.redirects[-1][2] if self.redirects else url

        self._post_issued = False
        self.redirects = []
        self.last_status = None
        return final

    async def navigate(self, url: str) -> None:
        self._target = url

        self._install_user_agent_override()
        await self.driver.get()

        if not self._class_patched and self._prepare is not None:
            await self._prepare(self.driver.main_tab)
        elif not self.driver.config.headless:
            await self.driver.main_tab._prepare_headless()

        await self._rearm_fetch()
        await self.driver.get(url)

        current = await self.driver.main_tab.evaluate("location.href")
        if isinstance(current, str):
            if current.startswith("chrome-error://"):
                self.navigation_failed = True
                logging.error("Navigation failed — page did not load (proxy or DNS).")
            elif not same_resource(current, url):
                logging.info("Landed on %s", current)

        if self.redirects:
            status, source, target = self.redirects[0][0], url, self.redirects[-1][2]
            lost = (
                " The request became a GET and the body was dropped."
                if self._method == "POST" and any(r[0] in (301, 302, 303) for r in self.redirects)
                else ""
            )
            logging.warning(
                "Redirect (HTTP %s) from %s to %s.%s Try --resolve-redirect.",
                status, source, target, lost,
            )

        if self._post_issued:
            await self._release_fetch()

    # -- cookies / challenge ------------------------------------------------ #
    async def get_cookies(self) -> Optional[List[T_JSON_DICT]]:
        """None means the browser session is gone."""
        try:
            return [cookie.to_json() for cookie in await self.driver.cookies.get_all()]
        except (ProtocolException, ConnectionError) as error:
            logging.debug("could not read cookies: %s", error)
            return None

    async def require_cookies(self) -> List[T_JSON_DICT]:
        cookies = await self.get_cookies()
        if cookies is None:
            raise ProtocolException("browser session lost")
        return cookies

    @staticmethod
    def extract_clearance_cookie(
        cookies: Optional[Iterable[T_JSON_DICT]],
    ) -> Optional[T_JSON_DICT]:
        for cookie in cookies or ():
            if cookie["name"] == "cf_clearance":
                return cookie
        return None

    async def detect_challenge(self) -> Optional[ChallengePlatform]:
        """Also records a WAF block in self.block. HTTP 200 is not even read."""
        if self.last_status == 200:
            return None

        try:
            html = await self.driver.main_tab.get_content()
        except Exception:
            return None

        block = detect_block(html)
        if block is not None:
            code, ray = block
            if ray is None and self._cf_ray:
                ray = self._cf_ray.split("-")[0]
            self.block = (code, ray)
            return None

        for platform in ChallengePlatform:
            if f"cType: '{platform.value}'" in html:
                return platform

        if self.last_status in (403, 503):
            for marker in CHALLENGE_MARKERS:
                if marker in html:
                    logging.debug("Challenge marker %r found", marker)
                    return ChallengePlatform.MANAGED

        return None

    async def wait_for_challenge(self, timeout: float) -> Optional[ChallengePlatform]:
        started = datetime.now()

        while (datetime.now() - started).total_seconds() < timeout:
            cookies = await self.get_cookies()
            if cookies is None or self.extract_clearance_cookie(cookies) is not None:
                return None

            platform = await self.detect_challenge()
            if platform is not None:
                return platform
            if self.block is not None or self.last_status == 200:
                return None

            await asyncio.sleep(CHALLENGE_POLL)

        return None

    async def dump_page(self, name: str = "cf_failure.html") -> str:
        try:
            html = await self.driver.main_tab.get_content()
        except Exception as error:  # noqa: BLE001
            return f"could not read page: {error}"

        try:
            with open(name, "w", encoding="utf-8") as handle:
                handle.write(html)
        except Exception as error:  # noqa: BLE001
            logging.debug("could not write %s: %s", name, error)

        return snippet(html)

    async def solve_challenge(self) -> None:
        tab = self.driver.main_tab
        deadline = datetime.now() + timedelta(seconds=self._timeout)
        attempt = 0

        while datetime.now() < deadline:
            cookies = await self.get_cookies()
            if cookies is None or self.extract_clearance_cookie(cookies) is not None:
                return

            await self.detect_challenge()
            if self.block is not None:
                return

            attempt += 1
            remaining = (deadline - datetime.now()).total_seconds()
            if remaining <= 0:
                break

            logging.debug("Solve attempt %d, %.0fs left", attempt, remaining)

            try:
                await tab.verify_cf(click_delay=2, timeout=min(10, max(remaining, 1)))
            except Exception as error:  # noqa: BLE001
                logging.debug("verify_cf: %s", error)

            if self.extract_clearance_cookie(await self.get_cookies()) is not None:
                return

            await asyncio.sleep(random.uniform(0.4, 0.9) if self._humanize else 0.4)


# --------------------------------------------------------------------------- #
# CLI helpers
# --------------------------------------------------------------------------- #
def build_body(args: argparse.Namespace) -> Tuple[bytes, str]:
    if args.json is not None:
        return args.json.encode("utf-8"), "application/json"

    if args.data_file is not None:
        with open(args.data_file, "rb") as handle:
            return handle.read(), "application/x-www-form-urlencoded"

    if args.data is not None:
        if args.data.startswith("@"):
            with open(args.data[1:], "rb") as handle:
                return handle.read(), "application/x-www-form-urlencoded"
        return args.data.encode("utf-8"), "application/x-www-form-urlencoded"

    return b"", ""


def parse_headers(raw: List[str]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for item in raw:
        if ":" not in item:
            raise SystemExit(f"invalid header (expected 'Name: value'): {item!r}")
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def log_block(block: Tuple[Optional[str], Optional[str]]) -> None:
    code, ray = block
    logging.error(
        "Blocked by a Cloudflare WAF rule, this is not a solvable challenge. "
        "Error code: %s, Ray ID: %s",
        code or "none shown",
        ray or "none shown",
    )


def write_body(body: bytes, result_file: Optional[str]) -> None:
    """Write the body.bin that the printed curl command refers to."""
    path = os.path.join(os.path.dirname(result_file or ""), "body.bin")
    with open(path, "wb") as handle:
        handle.write(body)
    logging.debug("Body written to %s", path)


async def run(args: argparse.Namespace) -> int:
    try:
        return await _run(args)
    except asyncio.CancelledError:  # Ctrl-C
        return 130
    except Exception as error:
        # Ctrl-C also reaches Chrome, which can fail a command before the
        # cancellation arrives
        task = asyncio.current_task()
        if getattr(task, "cancelling", lambda: 0)():
            return 130
        if isinstance(error, ProtocolException):
            logging.error("Browser session failed: %s", error)
            return 1
        raise


async def _run(args: argparse.Namespace) -> int:
    body, content_type = build_body(args)
    if args.content_type is not None:
        content_type = args.content_type

    extra_headers = parse_headers(args.header)

    if args.api_mode:
        for name, value in API_MODE_HEADERS.items():
            if not any(k.lower() == name.lower() for k in extra_headers):
                extra_headers[name] = value

    proxy: Optional[Proxy] = None
    proxy_url = args.proxy or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    if proxy_url:
        try:
            proxy = Proxy.parse(proxy_url, args.proxy_auth)
        except ValueError as error:
            logging.error("%s", error)
            return 2

    headless = HEADLESS and not args.headed
    keep_open = KEEP_OPEN or args.keep_open

    if keep_open and headless:
        logging.info("KEEP_OPEN with a headless browser: no window to look at.")

    logging.info("%s", BUILD)
    logging.info("Launching %s browser...", "headless" if headless else "headed")
    if proxy is not None:
        logging.info("Proxy: %s%s", proxy.url, " (with auth)" if proxy.has_auth else "")

    async with CloudflareSolver(
        user_agent=args.user_agent,
        timeout=args.timeout,
        http2=not args.disable_http2,
        http3=not args.disable_http3,
        headless=headless,
        no_sandbox=args.no_sandbox,
        browser_path=args.browser_path,
        proxy=proxy,
        method=args.method,
        body=body,
        content_type=content_type,
        extra_headers=extra_headers,
        humanize=args.humanize,
    ) as solver:
        if args.check_proxy:
            code = await solver.check_proxy()
            if keep_open:
                await wait_for_enter()
            return code

        if args.resolve_redirect:
            final = await solver.resolve_redirect(args.url)
            if final != args.url:
                logging.info("Redirect resolved: %s -> %s", args.url, final)
                args.url = final

        logging.info("%s %s (%d byte body)...", args.method.upper(), args.url, len(body))

        try:
            await solver.navigate(args.url)
        except asyncio.TimeoutError as error:
            logging.error("Navigation timed out: %s", error)
            return 1

        all_cookies = await solver.require_cookies()
        clearance = solver.extract_clearance_cookie(all_cookies)

        if clearance is None and not solver.navigation_failed:
            if solver.last_status is not None:
                logging.info("Document response status: HTTP %s", solver.last_status)

            logging.info("Waiting up to %.0fs for a challenge...", CHALLENGE_GRACE)
            platform = await solver.wait_for_challenge(CHALLENGE_GRACE)

            all_cookies = await solver.require_cookies()
            clearance = solver.extract_clearance_cookie(all_cookies)

            if clearance is None and solver.block is not None:
                log_block(solver.block)
                await solver.dump_page()
                if keep_open:
                    await wait_for_enter()
                return 1

            if clearance is None and platform is None:
                body_snippet = await solver.dump_page()
                logging.info("Response body: %s", body_snippet)
                logging.error(
                    "No Cloudflare challenge on the page — the status above is the "
                    "endpoint's own answer, not a challenge."
                )
                if keep_open:
                    await wait_for_enter()
                return 1

            if clearance is None and platform is not None:
                logging.info(CHALLENGE_MESSAGES[platform])
                try:
                    await solver.solve_challenge()
                except asyncio.TimeoutError:
                    pass

                all_cookies = await solver.require_cookies()
                clearance = solver.extract_clearance_cookie(all_cookies)

                if clearance is None:
                    await solver.dump_page()
                    if solver.block is not None:
                        log_block(solver.block)
                    else:
                        logging.error("Challenge was not solved. Page in cf_failure.html")

        actual_user_agent = await solver.driver.main_tab.evaluate("navigator.userAgent")

        if clearance is not None:
            result_snippet = await solver.dump_page("cf_result.html")
            if solver.last_status is not None:
                logging.info("Document response status: HTTP %s", solver.last_status)
            logging.info("Page after clearance: %s", result_snippet)

        if keep_open:
            await wait_for_enter()

    if clearance is None:
        logging.error("Failed to obtain a cf_clearance cookie.")
        return 1

    full_cookie_header = "; ".join(f'{c["name"]}={c["value"]}' for c in all_cookies)
    cookie_header = (
        full_cookie_header
        if args.all_cookies
        else f'cf_clearance={clearance["value"]}'
    )
    proxy_flag = f"--proxy {proxy.url} " if proxy is not None else ""
    header_flags = " ".join(f'-H "{k}: {v}"' for k, v in extra_headers.items())
    type_flag = f'-H "Content-Type: {content_type}" ' if content_type else ""
    data_flag = "--data-binary @body.bin " if body else ""

    if body:
        write_body(body, args.file)

    logging.info("cf_clearance: %s", clearance["value"])
    logging.info("User agent: %s", actual_user_agent)
    logging.info(
        'curl -X %s %s%s-H "User-Agent: %s" -H "Cookie: %s" %s%s"%s"',
        args.method.upper(),
        proxy_flag,
        header_flags,
        actual_user_agent,
        cookie_header,
        type_flag,
        data_flag,
        args.url,
    )

    if args.file is None:
        return 0

    logging.info("Writing clearance info to %s...", args.file)
    try:
        with open(args.file, encoding="utf-8") as handle:
            data = json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError):
        data: Dict[str, List[Dict[str, Any]]] = {}

    local_tz = datetime.now(timezone.utc).astimezone().tzinfo
    expires_unix = clearance["expires"] - timedelta(days=365).total_seconds()

    entries = data.setdefault(clearance["domain"], [])
    entries.append(
        {
            "unix_timestamp": int(expires_unix),
            "timestamp": datetime.fromtimestamp(expires_unix, tz=local_tz).isoformat(),
            "cf_clearance": clearance["value"],
            "cookies": all_cookies,
            "user_agent": actual_user_agent,
            "proxy": proxy.url if proxy is not None else None,
            "request": {
                "method": args.method.upper(),
                "url": args.url,
                "content_type": content_type,
                "body": body.decode("utf-8", "replace"),
                "headers": extra_headers,
            },
        }
    )

    if args.max_entries > 0:
        del entries[: -args.max_entries]

    temporary = f"{args.file}.tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=4)
    os.replace(temporary, args.file)

    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Obtain a Cloudflare cf_clearance cookie by issuing a POST document request"
    )
    parser.add_argument("url", metavar="URL", nargs="?", default="")
    parser.add_argument("-X", "--method", default="POST", help="HTTP method (default: POST)")
    parser.add_argument("-d", "--data", help="raw request body ('@file' reads a file)")
    parser.add_argument("--data-file", help="file containing the request body")
    parser.add_argument("--json", help="JSON body (sets Content-Type: application/json)")
    parser.add_argument("--content-type", help="override the Content-Type header")
    parser.add_argument(
        "-H", "--header", action="append", default=[], metavar="'Name: value'",
        help="extra request header (repeatable, overrides browser defaults)",
    )
    parser.add_argument(
        "--api-mode", action="store_true",
        help="send XHR-style Accept and Sec-Fetch headers instead of navigation ones",
    )
    parser.add_argument(
        "-ua", "--user-agent", default=DEFAULT_USER_AGENT,
        help="user agent (default: the fixed Chrome 83 string)",
    )
    parser.add_argument(
        "-p", "--proxy", help="http/https/socks4/socks5 proxy URL (default: $HTTPS_PROXY / $HTTP_PROXY)"
    )
    parser.add_argument("--proxy-auth", metavar="USER:PASS", help="proxy credentials")
    parser.add_argument(
        "--check-proxy", action="store_true",
        help="only prove the proxy works and report the exit IP, then exit",
    )
    parser.add_argument("-t", "--timeout", type=float, default=90, help="solve timeout in seconds")
    parser.add_argument("-f", "--file", help="write clearance info to this JSON file")
    parser.add_argument(
        "--max-entries", type=int, default=MAX_ENTRIES,
        help=f"entries kept per domain in --file, 0 = unlimited (default: {MAX_ENTRIES})",
    )
    parser.add_argument(
        "--resolve-redirect", action="store_true",
        help="follow redirects with a GET first and send the request to the final URL",
    )
    parser.add_argument("--disable-http2", action="store_true")
    parser.add_argument("--disable-http3", action="store_true")
    parser.add_argument("--headed", action="store_true", help="override HEADLESS for this run")
    parser.add_argument("--keep-open", action="store_true", help="keep the browser open")
    parser.add_argument("--humanize", action="store_true", help="randomize the pause between solve attempts")
    parser.add_argument("--no-sandbox", action="store_true")
    parser.add_argument("--browser-path", help="path to the Chrome binary")
    parser.add_argument("-ac", "--all-cookies", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")

    args = parser.parse_args()

    logging.basicConfig(
        format="[%(asctime)s] [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        level=logging.DEBUG if args.verbose else logging.INFO,
    )
    logging.getLogger("zendriver").setLevel(logging.WARNING)

    if not args.url and not args.check_proxy:
        raise SystemExit("URL required unless --check-proxy is used")

    try:
        sys.exit(asyncio.run(run(args)))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()