import asyncio
import heapq
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import (
    urljoin,
    urlparse,
    urldefrag,
    parse_qsl,
    urlencode,
)

from playwright.async_api import async_playwright


# ============================================================
# CONFIG
# ============================================================

START_URL = "http://54.214.7.161/"
HOST = "54.214.7.161"

USERNAME = "khoa.trinh"
PASSWORD = "5271255baec619df89bb"

TARGET_PASSWORDS = 8

NAV_TIMEOUT = 15_000
SETTLE_MS = 800

# We don't arbitrarily stop the crawl.
# This is only protection against pathological loops.
MAX_INTERACTIONS_PER_STATE = 50

OUTPUT_DIR = Path("visualping_output")

PASSWORD_RE = re.compile(
    rb"VISUALPING\{[0-9a-fA-F]{16}\}"
)

# URL-like strings in JS / CSS / HTML.
ABSOLUTE_URL_RE = re.compile(
    r"""https?://[^\s"'`<>\\]+""",
    re.IGNORECASE,
)

ROOT_URL_RE = re.compile(
    r"""["'`](/[^"'`<>\\\s]+)["'`]"""
)


# ============================================================
# CRAWLER
# ============================================================

class Crawler:

    def __init__(self):

        self.queue = []
        self.counter = 0

        # URLs waiting to be processed.
        self.queued = set()

        # Navigation states we've actually processed.
        self.visited = set()

        # Resources we've inspected.
        self.resources = set()

        # Browser responses already processed.
        self.responses = set()

        # Interactive actions already attempted.
        self.actions = set()

        # Password -> source.
        self.passwords = {}

        # URL family -> discovered page numbers.
        self.pagination = defaultdict(set)

        # Statistics.
        self.stats = {
            "states_discovered": 0,
            "states_explored": 0,
            "responses": 0,
            "resources": 0,
            "interactions": 0,
        }

        self.stopped = False

        OUTPUT_DIR.mkdir(
            exist_ok=True
        )

        self.log_file = (
            OUTPUT_DIR / "crawl.log"
        )

        self.password_file = (
            OUTPUT_DIR / "passwords.txt"
        )

        self.report_file = (
            OUTPUT_DIR / "crawl_report.txt"
        )

        self.discovered_file = (
            OUTPUT_DIR / "discovered_urls.txt"
        )

        self.log_file.write_text(
            "",
            encoding="utf-8"
        )

        self.discovered_file.write_text(
            "",
            encoding="utf-8"
        )

    # ========================================================
    # LOGGING
    # ========================================================

    def log(self, text):

        print(text)

        with self.log_file.open(
            "a",
            encoding="utf-8"
        ) as f:

            f.write(text + "\n")

    # ========================================================
    # URL NORMALIZATION
    # ========================================================

    def normalize(
        self,
        url,
        base=None
    ):

        if not url:
            return None

        url = url.strip()

        if not url:
            return None

        if base:
            url = urljoin(
                base,
                url
            )

        # Remove #fragment.
        url, _ = urldefrag(url)

        parsed = urlparse(url)

        if parsed.scheme not in (
            "http",
            "https",
        ):
            return None

        if parsed.hostname != HOST:
            return None

        path = parsed.path or "/"

        # Remove default port.
        netloc = parsed.netloc

        if netloc.endswith(":80"):
            netloc = netloc[:-3]

        parsed = parsed._replace(
            netloc=netloc,
            path=path
        )

        return parsed.geturl()

    # ========================================================
    # IS PAGINATION?
    # ========================================================

    def pagination_info(
        self,
        url
    ):

        parsed = urlparse(url)

        params = parse_qsl(
            parsed.query,
            keep_blank_values=True
        )

        page_key = None
        page_value = None

        for key, value in params:

            if key.lower() in {
                "page",
                "p",
                "page_num",
                "page_number",
            }:

                if value.isdigit():

                    page_key = key
                    page_value = int(value)

                    break

        if page_key is None:
            return None

        family = []

        for key, value in params:

            if key == page_key:

                family.append(
                    (key, "{PAGE}")
                )

            else:

                family.append(
                    (key, value)
                )

        family_id = (
            parsed.path,
            tuple(family)
        )

        return family_id, page_value

    # ========================================================
    # PRIORITY
    # ========================================================

    def priority(
        self,
        url
    ):

        parsed = urlparse(url)

        path = parsed.path.lower()

        # ----------------------------------------------------
        # Pagination is LOW priority.
        #
        # It is not blocked.
        # ----------------------------------------------------

        if self.pagination_info(url):
            return 100

        # ----------------------------------------------------
        # Structured resources are HIGH priority.
        # ----------------------------------------------------

        if path.endswith(
            (
                ".json",
                ".xml",
                ".svg",
                ".txt",
                ".map",
            )
        ):
            return 5

        # ----------------------------------------------------
        # Code/resources.
        # ----------------------------------------------------

        if path.endswith(
            (
                ".js",
                ".mjs",
                ".css",
            )
        ):
            return 7

        # ----------------------------------------------------
        # Normal HTML.
        # ----------------------------------------------------

        if (
            path == "/"
            or path.endswith("/")
            or "." not in path.rsplit(
                "/",
                1
            )[-1]
        ):
            return 10

        return 20

    # ========================================================
    # ADD URL
    # ========================================================

    def add_url(
        self,
        url,
        base=None,
        priority=None
    ):

        url = self.normalize(
            url,
            base
        )

        if not url:
            return

        if url in self.queued:
            return

        if url in self.visited:
            return

        # ----------------------------------------------------
        # Track pagination, but DON'T arbitrarily limit it.
        # ----------------------------------------------------

        page_info = self.pagination_info(
            url
        )

        if page_info:

            family, page = page_info

            self.pagination[
                family
            ].add(page)

        if priority is None:
            priority = self.priority(url)

        self.counter += 1

        heapq.heappush(
            self.queue,
            (
                priority,
                self.counter,
                url
            )
        )

        self.queued.add(url)

        self.stats[
            "states_discovered"
        ] += 1

        with self.discovered_file.open(
            "a",
            encoding="utf-8"
        ) as f:

            f.write(
                url + "\n"
            )

    # ========================================================
    # PASSWORD SCANNING
    # ========================================================

    def scan(
        self,
        data,
        source
    ):

        if data is None:
            return

        if isinstance(data, str):

            data = data.encode(
                "utf-8",
                errors="ignore"
            )

        for match in PASSWORD_RE.findall(
            data
        ):

            password = match.decode(
                "ascii"
            )

            if password in self.passwords:
                continue

            self.passwords[
                password
            ] = source

            self.log("")
            self.log(
                "!" * 75
            )
            self.log(
                "PASSWORD FOUND"
            )
            self.log(
                password
            )
            self.log(
                f"Source: {source}"
            )
            self.log(
                f"Progress: "
                f"{len(self.passwords)}/"
                f"{TARGET_PASSWORDS}"
            )
            self.log(
                "!" * 75
            )
            self.log("")

            self.save_passwords()

            if len(
                self.passwords
            ) >= TARGET_PASSWORDS:

                self.stopped = True

    # ========================================================
    # SAVE PASSWORDS
    # ========================================================

    def save_passwords(self):

        with self.password_file.open(
            "w",
            encoding="utf-8"
        ) as f:

            for password in sorted(
                self.passwords
            ):

                f.write(
                    password + "\n"
                )

    # ========================================================
    # EXTRACT URLS FROM TEXT
    # ========================================================

    def extract_text_urls(
        self,
        text,
        base
    ):

        if not text:
            return

        # ----------------------------------------------------
        # Absolute URLs.
        # ----------------------------------------------------

        for url in ABSOLUTE_URL_RE.findall(
            text
        ):

            self.add_url(
                url,
                base
            )

        # ----------------------------------------------------
        # Root-relative URLs.
        # ----------------------------------------------------

        for url in ROOT_URL_RE.findall(
            text
        ):

            self.add_url(
                url,
                base
            )

        # ----------------------------------------------------
        # CSS url(...)
        # ----------------------------------------------------

        for url in re.findall(
            r"""
            url
            \(
                \s*
                ["']?
                ([^"')\s]+)
                ["']?
                \s*
            \)
            """,
            text,
            re.IGNORECASE | re.VERBOSE
        ):

            self.add_url(
                url,
                base
            )

        # ----------------------------------------------------
        # fetch / axios / import / location.
        # ----------------------------------------------------

        for url in re.findall(
            r"""
            (?:
                fetch
                |
                axios\.(?:get|post|put|delete|patch)
                |
                import
                |
                location(?:\.href)?
            )
            \s*
            (?:\()?
            \s*
            ["'`]
            ([^"'`]+)
            ["'`]
            """,
            text,
            re.IGNORECASE | re.VERBOSE
        ):

            self.add_url(
                url,
                base
            )

    # ========================================================
    # PROCESS BROWSER RESPONSE
    # ========================================================

    async def process_response(
        self,
        response
    ):

        if self.stopped:
            return

        url = self.normalize(
            response.url
        )

        if not url:
            return

        if url in self.responses:
            return

        self.responses.add(
            url
        )

        self.stats[
            "responses"
        ] += 1

        content_type = (
            response.headers.get(
                "content-type",
                ""
            )
        )

        resource_type = (
            response.request.resource_type
        )

        self.log(
            f"[{response.status}] "
            f"{resource_type:<10} "
            f"{content_type:<30} "
            f"{url}"
        )

        # ----------------------------------------------------
        # Headers.
        # ----------------------------------------------------

        try:

            headers = await response.all_headers()

            for name, value in headers.items():

                self.scan(
                    value,
                    f"HEADER {name} {url}"
                )

        except Exception:
            pass

        if self.stopped:
            return

        # ----------------------------------------------------
        # Body.
        # ----------------------------------------------------

        try:

            body = await response.body()

        except Exception:
            return

        self.scan(
            body,
            f"BODY {url}"
        )

        if self.stopped:
            return

        # ----------------------------------------------------
        # Text extraction.
        # ----------------------------------------------------

        text_like = (
            "text/" in content_type.lower()
            or any(
                value in content_type.lower()
                for value in (
                    "json",
                    "javascript",
                    "xml",
                    "svg",
                    "css",
                )
            )
            or resource_type in {
                "document",
                "script",
                "stylesheet",
                "xhr",
                "fetch",
                "manifest",
            }
        )

        if text_like:

            text = body.decode(
                "utf-8",
                errors="ignore"
            )

            self.extract_text_urls(
                text,
                url
            )

    # ========================================================
    # RESPONSE CALLBACK
    # ========================================================

    def response_callback(
        self,
        response
    ):

        asyncio.create_task(
            self.process_response(
                response
            )
        )

    # ========================================================
    # INSPECT DOM
    # ========================================================

    async def inspect_dom(
        self,
        page
    ):

        if self.stopped:
            return

        try:

            html = await page.content()

        except Exception:
            html = ""

        if html:

            self.scan(
                html,
                f"DOM {page.url}"
            )

            self.extract_text_urls(
                html,
                page.url
            )

        # ----------------------------------------------------
        # Inspect every DOM attribute.
        # ----------------------------------------------------

        try:

            elements = await page.locator(
                "*"
            ).evaluate_all(
                """
                elements => elements.map(el => {
                    const attrs = {};

                    for (const attr of el.attributes) {
                        attrs[attr.name] = attr.value;
                    }

                    return {
                        tag: el.tagName,
                        attrs
                    };
                })
                """
            )

        except Exception:

            return

        for element in elements:

            attrs = element[
                "attrs"
            ]

            for name, value in attrs.items():

                # Every attribute is scanned.
                self.scan(
                    value,
                    (
                        f"ATTRIBUTE "
                        f"{name} "
                        f"{page.url}"
                    )
                )

                lname = name.lower()

                # ------------------------------------------------
                # URL-bearing attributes.
                # ------------------------------------------------

                if lname in {
                    "href",
                    "src",
                    "action",
                    "data",
                    "poster",
                    "cite",
                    "formaction",
                    "manifest",
                    "background",
                    "data-url",
                    "data-href",
                    "data-src",
                    "data-link",
                }:

                    self.add_url(
                        value,
                        page.url
                    )

                # ------------------------------------------------
                # srcset.
                # ------------------------------------------------

                elif lname == "srcset":

                    for item in value.split(","):

                        item = item.strip()

                        if not item:
                            continue

                        candidate = (
                            item.split()[0]
                        )

                        self.add_url(
                            candidate,
                            page.url
                        )

                # ------------------------------------------------
                # Event handlers.
                # ------------------------------------------------

                if lname.startswith("on"):

                    self.extract_text_urls(
                        value,
                        page.url
                    )

    # ========================================================
    # FIND INTERACTIVE ELEMENTS
    # ========================================================

    async def interactive_elements(
        self,
        page
    ):

        selectors = [
            "button",
            "[role='button']",
            "[onclick]",
            "summary",
            "input[type='button']",
            "input[type='submit']",
        ]

        result = []

        for selector in selectors:

            try:

                count = await page.locator(
                    selector
                ).count()

            except Exception:

                continue

            for i in range(count):

                if len(result) >= (
                    MAX_INTERACTIONS_PER_STATE
                ):
                    return result

                element = page.locator(
                    selector
                ).nth(i)

                try:

                    visible = (
                        await element.is_visible()
                    )

                except Exception:

                    continue

                if not visible:
                    continue

                try:

                    enabled = (
                        await element.is_enabled()
                    )

                except Exception:

                    enabled = True

                if not enabled:
                    continue

                # ------------------------------------------------
                # Build a reasonably stable action ID.
                # ------------------------------------------------

                try:

                    tag = await element.evaluate(
                        "el => el.outerHTML"
                    )

                except Exception:

                    tag = f"{selector}:{i}"

                action_id = (
                    page.url,
                    selector,
                    i,
                    tag[:1000]
                )

                result.append(
                    (
                        action_id,
                        element
                    )
                )

        return result

    # ========================================================
    # EXPLORE INTERACTIONS
    # ========================================================

    async def explore_interactions(
        self,
        context,
        page
    ):

        if self.stopped:
            return

        elements = await self.interactive_elements(
            page
        )

        for action_id, element in elements:

            if self.stopped:
                return

            if action_id in self.actions:
                continue

            self.actions.add(
                action_id
            )

            self.stats[
                "interactions"
            ] += 1

            # ------------------------------------------------
            # Capture original URL.
            # ------------------------------------------------

            before = page.url

            try:

                text = await element.inner_text(
                    timeout=500
                )

            except Exception:

                text = ""

            self.log(
                f"[ACTION] "
                f"{text[:100]!r} "
                f"on {before}"
            )

            # ------------------------------------------------
            # Click.
            # ------------------------------------------------

            try:

                await element.click(
                    timeout=3000,
                    no_wait_after=True
                )

            except Exception as e:

                self.log(
                    f"[CLICK FAILED] {e}"
                )

                continue

            # ------------------------------------------------
            # Allow JS and network activity.
            # ------------------------------------------------

            await page.wait_for_timeout(
                SETTLE_MS
            )

            # ------------------------------------------------
            # Inspect resulting state.
            # ------------------------------------------------

            await self.inspect_dom(
                page
            )

            if self.stopped:
                return

            after = page.url

            # ------------------------------------------------
            # A click may navigate.
            # ------------------------------------------------

            if after != before:

                self.add_url(
                    after,
                    priority=1
                )

                # Try to return to the original state.
                try:

                    await page.go_back(
                        wait_until="domcontentloaded",
                        timeout=5000
                    )

                except Exception:

                    try:

                        await page.goto(
                            before,
                            wait_until="domcontentloaded",
                            timeout=5000
                        )

                    except Exception:
                        pass

            else:

                # ------------------------------------------------
                # Click may have changed DOM without navigation.
                # ------------------------------------------------

                await self.inspect_dom(
                    page
                )

    # ========================================================
    # CRAWL ONE NAVIGATION STATE
    # ========================================================

    async def crawl_state(
        self,
        context,
        url
    ):

        if self.stopped:
            return

        if url in self.visited:
            return

        self.visited.add(
            url
        )

        self.stats[
            "states_explored"
        ] += 1

        self.log("")
        self.log(
            "=" * 75
        )
        self.log(
            f"STATE "
            f"{self.stats['states_explored']}: "
            f"{url}"
        )
        self.log(
            f"Queue remaining: "
            f"{len(self.queue)}"
        )
        self.log(
            f"Passwords: "
            f"{len(self.passwords)}/"
            f"{TARGET_PASSWORDS}"
        )
        self.log(
            "=" * 75
        )

        page = await context.new_page()

        try:

            try:

                await page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=NAV_TIMEOUT
                )

            except Exception as e:

                self.log(
                    f"[NAVIGATION ERROR] "
                    f"{url}: {e}"
                )

            if self.stopped:
                return

            # ------------------------------------------------
            # Initial DOM.
            # ------------------------------------------------

            await self.inspect_dom(
                page
            )

            if self.stopped:
                return

            # ------------------------------------------------
            # Allow asynchronous JS.
            # ------------------------------------------------

            await page.wait_for_timeout(
                SETTLE_MS
            )

            if self.stopped:
                return

            # ------------------------------------------------
            # DOM after JS.
            # ------------------------------------------------

            await self.inspect_dom(
                page
            )

            if self.stopped:
                return

            # ------------------------------------------------
            # Explore interactive states.
            # ------------------------------------------------

            await self.explore_interactions(
                context,
                page
            )

        finally:

            try:
                await page.close()
            except Exception:
                pass

    # ========================================================
    # RUN
    # ========================================================

    async def run(self):

        async with async_playwright() as pw:

            browser = await pw.chromium.launch(
                headless=True
            )

            context = await browser.new_context(
                http_credentials={
                    "username": USERNAME,
                    "password": PASSWORD,
                },
                ignore_https_errors=True,
            )

            # ------------------------------------------------
            # IMPORTANT:
            #
            # Every browser request/response is observed.
            # ------------------------------------------------

            context.on(
                "response",
                self.response_callback
            )

            self.add_url(
                START_URL,
                priority=0
            )

            # ------------------------------------------------
            # Main graph traversal.
            # ------------------------------------------------

            while (
                self.queue
                and not self.stopped
            ):

                priority, _, url = (
                    heapq.heappop(
                        self.queue
                    )
                )

                self.queued.discard(
                    url
                )

                if url in self.visited:
                    continue

                # ------------------------------------------------
                # We deliberately process everything through
                # the browser rather than trying to guess whether
                # a URL is HTML.
                #
                # This avoids missing unusual endpoints.
                # ------------------------------------------------

                await self.crawl_state(
                    context,
                    url
                )

                # ------------------------------------------------
                # Give response handlers time to finish.
                # ------------------------------------------------

                await asyncio.sleep(
                    0.1
                )

            # ------------------------------------------------
            # Let outstanding response handlers finish.
            # ------------------------------------------------

            await asyncio.sleep(
                0.5
            )

            await browser.close()

        self.write_report()

    # ========================================================
    # REPORT
    # ========================================================

    def write_report(self):

        lines = []

        lines.append(
            "VISUALPING CRAWLER REPORT"
        )

        lines.append(
            "=" * 60
        )

        lines.append("")

        lines.append(
            f"Passwords found: "
            f"{len(self.passwords)}/"
            f"{TARGET_PASSWORDS}"
        )

        lines.append(
            f"States discovered: "
            f"{self.stats['states_discovered']}"
        )

        lines.append(
            f"States explored: "
            f"{self.stats['states_explored']}"
        )

        lines.append(
            f"Network responses: "
            f"{self.stats['responses']}"
        )

        lines.append(
            f"Resources: "
            f"{self.stats['resources']}"
        )

        lines.append(
            f"Interactive actions: "
            f"{self.stats['interactions']}"
        )

        lines.append(
            f"Queue remaining: "
            f"{len(self.queue)}"
        )

        lines.append("")

        lines.append(
            "PASSWORDS"
        )

        lines.append(
            "-" * 60
        )

        for password, source in sorted(
            self.passwords.items()
        ):

            lines.append(
                password
            )

            lines.append(
                f"  {source}"
            )

        lines.append("")

        lines.append(
            "PAGINATION FAMILIES"
        )

        lines.append(
            "-" * 60
        )

        for family, pages in self.pagination.items():

            lines.append(
                f"{family}: "
                f"{len(pages)} states"
            )

        lines.append("")

        if (
            not self.queue
            and len(self.passwords)
            < TARGET_PASSWORDS
        ):

            lines.append(
                "CRAWL COMPLETE: "
                "reachable-state queue exhausted."
            )

        elif (
            len(self.passwords)
            >= TARGET_PASSWORDS
        ):

            lines.append(
                "SUCCESS: "
                "all target passwords found."
            )

        else:

            lines.append(
                "CRAWL STOPPED."
            )

        self.report_file.write_text(
            "\n".join(lines),
            encoding="utf-8"
        )

        print()
        print()
        print(
            "=" * 75
        )
        print(
            "FINAL RESULT"
        )
        print(
            "=" * 75
        )

        print(
            f"Passwords: "
            f"{len(self.passwords)}/"
            f"{TARGET_PASSWORDS}"
        )

        for password, source in sorted(
            self.passwords.items()
        ):

            print(
                f"\n{password}"
            )

            print(
                f"  Source: {source}"
            )

        print()
        print(
            f"States discovered: "
            f"{self.stats['states_discovered']}"
        )

        print(
            f"States explored: "
            f"{self.stats['states_explored']}"
        )

        print(
            f"Network responses: "
            f"{self.stats['responses']}"
        )

        print(
            f"Interactive actions: "
            f"{self.stats['interactions']}"
        )

        print(
            f"Queue remaining: "
            f"{len(self.queue)}"
        )

        print()
        print(
            f"Report: "
            f"{self.report_file.absolute()}"
        )

        print(
            "=" * 75
        )


# ============================================================
# MAIN
# ============================================================

async def main():
    crawler = Crawler()

    try:
        await crawler.run()

    except KeyboardInterrupt:
        print("\n")
        print("=" * 75)
        print("CRAWLER FORCED TO STOP")
        print("=" * 75)

        print(
            f"Passwords found: "
            f"{len(crawler.passwords)}/{TARGET_PASSWORDS}"
        )

        print()

        if crawler.passwords:
            print("PASSWORDS FOUND")
            print("-" * 75)

            for password, source in sorted(
                crawler.passwords.items()
            ):
                print(password)
                print(f"  Source: {source}")
                print()

        else:
            print("No passwords found yet.")

        print("-" * 75)

        print(
            f"States discovered: "
            f"{crawler.stats['states_discovered']}"
        )

        print(
            f"States explored: "
            f"{crawler.stats['states_explored']}"
        )

        print(
            f"Network responses: "
            f"{crawler.stats['responses']}"
        )

        print(
            f"Interactive actions: "
            f"{crawler.stats['interactions']}"
        )

        print(
            f"Queue remaining: "
            f"{len(crawler.queue)}"
        )

        print()

        if crawler.queue:
            print("NEXT ITEMS IN QUEUE")
            print("-" * 75)

            # Don't print thousands; just show the first 20.
            for priority, _, url in crawler.queue[:20]:
                print(
                    f"[priority={priority}] {url}"
                )

        print("=" * 75)

        # Save whatever we found.
        crawler.save_passwords()
        crawler.write_report()


if __name__ == "__main__":
    try:
        asyncio.run(main())

    except KeyboardInterrupt:
        # Extra protection for Ctrl+C occurring while
        # asyncio itself is shutting down.
        print("\nCrawler interrupted.")