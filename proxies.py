#!/usr/bin/env python3
"""AutoProxyCheck: concurrently check HTTP proxy exit IPs and Scamalytics fraud scores.

Zero third-party dependencies (Python 3.9+ standard library only).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable, Optional

VERSION = "2.0.0"
DEFAULT_TIMEOUT = 15.0
DEFAULT_WORKERS = 10
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
IP_LOOKUP_URL = "https://ip.nf/me.json"
SCAMALYTICS_URL = "https://scamalytics.com/ip/{ip}"

SEPARATOR = "-" * 64
BLUE_COLOR = "\033[34m"
RESET_COLOR = "\033[0m"


@dataclass(frozen=True)
class ProxyConfig:
    host: str
    port: str
    username: Optional[str] = None
    password: Optional[str] = None

    @property
    def raw(self) -> str:
        if self.username is not None and self.password is not None:
            return f"{self.host}:{self.port}:{self.username}:{self.password}"
        return f"{self.host}:{self.port}"

    @property
    def url(self) -> str:
        if self.username is not None and self.password is not None:
            user = urllib.parse.quote(self.username, safe="")
            pwd = urllib.parse.quote(self.password, safe="")
            return f"http://{user}:{pwd}@{self.host}:{self.port}"
        return f"http://{self.host}:{self.port}"


@dataclass(frozen=True)
class CheckResult:
    proxy: ProxyConfig
    ip: Optional[str] = None
    score: Optional[int] = None
    country: str = ""
    region: str = ""
    city: str = ""
    error: Optional[str] = None


class _ScamalyticsParser(HTMLParser):
    """Stdlib HTML parser extracting the <pre> JSON block and first <table> key-value rows."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.pre_blocks: list[str] = []
        self.fields: dict[str, str] = {}
        self._in_pre = False
        self._pre_buf: list[str] = []
        self._table_depth = 0
        self._first_table_done = False
        self._in_tr = False
        self._cell_tag: Optional[str] = None
        self._th_buf: list[str] = []
        self._td_buf: list[str] = []
        self._has_th = False
        self._has_td = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag == "pre":
            self._in_pre = True
            self._pre_buf = []
        elif tag == "table" and not self._first_table_done:
            self._table_depth += 1
        elif self._table_depth == 1:
            if tag == "tr":
                self._in_tr = True
                self._th_buf = []
                self._td_buf = []
                self._has_th = False
                self._has_td = False
            elif self._in_tr and tag in ("th", "td"):
                self._cell_tag = tag
                if tag == "th":
                    self._has_th = True
                else:
                    self._has_td = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "pre" and self._in_pre:
            self._in_pre = False
            self.pre_blocks.append("".join(self._pre_buf).strip())
        elif tag == "table" and self._table_depth > 0:
            self._table_depth -= 1
            if self._table_depth == 0:
                self._first_table_done = True
        elif self._table_depth == 1:
            if tag == self._cell_tag:
                self._cell_tag = None
            elif tag == "tr" and self._in_tr:
                self._in_tr = False
                if self._has_th and self._has_td:
                    key = " ".join("".join(self._th_buf).split())
                    val = " ".join("".join(self._td_buf).split())
                    if key:
                        self.fields[key] = val

    def handle_data(self, data: str) -> None:
        if self._in_pre:
            self._pre_buf.append(data)
        if self._cell_tag == "th":
            self._th_buf.append(data)
        elif self._cell_tag == "td":
            self._td_buf.append(data)


def parse_proxy(line: str) -> Optional[ProxyConfig]:
    """Parse `host:port`, `host:port:user:pass`, or `http://[user:pass@]host:port`."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None

    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or not parsed.port:
            return None
        username = urllib.parse.unquote(parsed.username) if parsed.username is not None else None
        password = urllib.parse.unquote(parsed.password) if parsed.password is not None else None
        return ProxyConfig(
            host=parsed.hostname,
            port=str(parsed.port),
            username=username,
            password=password,
        )

    parts = text.split(":", 3)
    if len(parts) == 2:
        host, port = parts
        if not host or not port.isdigit():
            return None
        return ProxyConfig(host=host, port=port)

    if len(parts) == 4:
        host, port, username, password = parts
        if not host or not port.isdigit():
            return None
        return ProxyConfig(host=host, port=port, username=username, password=password)

    return None


def parse_scamalytics_html(html_content: str) -> tuple[Optional[int], str, str, str]:
    """Extract (fraud_score, country_code, region, city) from Scamalytics HTML."""
    parser = _ScamalyticsParser()
    parser.feed(html_content)
    parser.close()

    score: Optional[int] = None
    for raw_text in parser.pre_blocks:
        if not raw_text:
            continue
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and "score" in payload:
            try:
                score = int(str(payload["score"]).strip())
                break
            except (TypeError, ValueError):
                continue

    return (
        score,
        parser.fields.get("Country Code", ""),
        parser.fields.get("Region", ""),
        parser.fields.get("City", ""),
    )


def build_proxy_opener(proxy: ProxyConfig) -> urllib.request.OpenerDirector:
    """Create an isolated per-request opener (never mutates urllib global state)."""
    handler = urllib.request.ProxyHandler({"http": proxy.url, "https": proxy.url})
    return urllib.request.build_opener(handler)


def _fetch_text(opener: urllib.request.OpenerDirector, url: str, timeout: float) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})
    with opener.open(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def check_proxy(
    proxy: ProxyConfig,
    timeout: float = DEFAULT_TIMEOUT,
    opener_factory=build_proxy_opener,
) -> CheckResult:
    """Query proxy exit IP and its Scamalytics fraud score."""
    opener = opener_factory(proxy)
    try:
        ip_body = _fetch_text(opener, IP_LOOKUP_URL, timeout=timeout)
        ip_payload = json.loads(ip_body)
        ip_address = str(ip_payload.get("ip", {}).get("ip", "")).strip()
        if not ip_address:
            return CheckResult(proxy=proxy, error="Could not determine exit IP")

        scam_url = SCAMALYTICS_URL.format(ip=urllib.parse.quote(ip_address, safe=".:"))
        scam_html = _fetch_text(opener, scam_url, timeout=timeout)
        score, country, region, city = parse_scamalytics_html(scam_html)
        if score is None:
            return CheckResult(proxy=proxy, ip=ip_address, error="Score not found in response")

        return CheckResult(
            proxy=proxy,
            ip=ip_address,
            score=score,
            country=country,
            region=region,
            city=city,
        )
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return CheckResult(proxy=proxy, error=str(exc))


def load_proxies_from_lines(lines: Iterable[str]) -> tuple[list[ProxyConfig], int]:
    proxies: list[ProxyConfig] = []
    invalid = 0
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parsed = parse_proxy(stripped)
        if parsed is None:
            invalid += 1
        else:
            proxies.append(parsed)
    return proxies, invalid


def prompt_interactive() -> tuple[list[ProxyConfig], int]:
    print(f"自动检测 HTTP 代理欺诈数值工具 v{VERSION}")
    print(f"AutoProxyCheck v{VERSION}\n")
    print("请输入 HTTP 代理（格式 host:port:user:pass 或 host:port），直接回车结束输入：")
    print("Enter HTTP proxies (host:port:user:pass or host:port), blank line to finish:\n")

    proxies: list[ProxyConfig] = []
    while True:
        try:
            line = input().strip()
        except EOFError:
            break
        if not line:
            break
        parsed = parse_proxy(line)
        if parsed is None:
            print("输入的代理格式不正确，请重新输入 / Invalid proxy format, please retry.")
            continue
        proxies.append(parsed)

    while True:
        try:
            raw_score = input(
                "\n请设置允许的最大欺诈分数（0-100，含边界）/ Max fraud score (0-100): "
            ).strip()
        except EOFError:
            raw_score = "50"
        try:
            max_score = int(raw_score)
            if 0 <= max_score <= 100:
                break
        except ValueError:
            pass
        print("请输入 0 到 100 之间的整数 / Please enter an integer between 0 and 100.")

    return proxies, max_score


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Concurrently check HTTP proxy exit IPs and Scamalytics fraud scores."
    )
    parser.add_argument("-f", "--file", type=Path, help="Path to a text file with one proxy per line.")
    parser.add_argument(
        "-m",
        "--max-score",
        type=int,
        default=None,
        help="Maximum acceptable fraud score inclusive (0-100, default: 50 when --file is set).",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Concurrent worker threads (default: {DEFAULT_WORKERS}).",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument("-o", "--output", type=Path, help="Optional file path to save passing proxies.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in output.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print failed or filtered proxies.")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.file is not None:
        if not args.file.is_file():
            print(f"Error: proxy file not found: {args.file}", file=sys.stderr)
            return 2
        lines = args.file.read_text(encoding="utf-8").splitlines()
        proxies, invalid = load_proxies_from_lines(lines)
        if invalid:
            print(f"Warning: skipped {invalid} invalid proxy line(s).", file=sys.stderr)
        max_score = 50 if args.max_score is None else args.max_score
    else:
        try:
            proxies, max_score = prompt_interactive()
        except KeyboardInterrupt:
            print("\nCancelled.")
            return 130

    if not 0 <= max_score <= 100:
        print("Error: --max-score must be between 0 and 100.", file=sys.stderr)
        return 2

    if not proxies:
        print("No valid proxies to check.")
        return 0

    use_color = (not args.no_color) and sys.stdout.isatty()
    c_start = BLUE_COLOR if use_color else ""
    c_end = RESET_COLOR if use_color else ""

    print(f"\n{'ip':<16}{'fraud':<7}{'country':<9}{'region':<16}{'city':<18}")
    print(SEPARATOR)

    lock = threading.Lock()
    passed: list[CheckResult] = []
    filtered = 0
    failed = 0

    workers = max(1, min(args.workers, len(proxies)))
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [
                executor.submit(check_proxy, proxy, args.timeout)
                for proxy in proxies
            ]
            for future in concurrent.futures.as_completed(futures):
                res = future.result()
                with lock:
                    if res.error is not None or res.score is None:
                        failed += 1
                        if args.verbose:
                            print(f"[FAIL] {res.proxy.host}:{res.proxy.port} -> {res.error}")
                        continue

                    if res.score <= max_score:
                        passed.append(res)
                        print(
                            f"{c_start}{res.ip:<16}{res.score:<7}{res.country:<9}"
                            f"{res.region:<16}{res.city:<18}{c_end}\n{res.proxy.raw}\n"
                        )
                    else:
                        filtered += 1
                        if args.verbose:
                            print(
                                f"[SKIP] {res.ip} score={res.score} (> {max_score}) "
                                f"{res.proxy.host}:{res.proxy.port}"
                            )
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130

    if args.output is not None:
        args.output.write_text(
            "\n".join(item.proxy.raw for item in passed) + ("\n" if passed else ""),
            encoding="utf-8",
        )

    print(SEPARATOR)
    print(
        f"Done: total={len(proxies)}, passed={len(passed)} (score <= {max_score}), "
        f"filtered={filtered}, failed={failed}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
