import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import proxies


class FakeResponse:
    def __init__(self, body: str):
        self._data = body.encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class ProxyCheckTests(unittest.TestCase):
    def test_parse_proxy_variants(self):
        p1 = proxies.parse_proxy("1.2.3.4:8080:alice:p@ss:w#rd")
        self.assertIsNotNone(p1)
        self.assertEqual(p1.host, "1.2.3.4")
        self.assertEqual(p1.port, "8080")
        self.assertEqual(p1.username, "alice")
        self.assertEqual(p1.password, "p@ss:w#rd")
        self.assertEqual(p1.url, "http://alice:p%40ss%3Aw%23rd@1.2.3.4:8080")

        p2 = proxies.parse_proxy("5.6.7.8:3128")
        self.assertEqual(p2, proxies.ProxyConfig("5.6.7.8", "3128"))
        self.assertEqual(p2.url, "http://5.6.7.8:3128")

        p3 = proxies.parse_proxy("http://bob:sec%40ret@9.9.9.9:8888")
        self.assertEqual(p3.username, "bob")
        self.assertEqual(p3.password, "sec@ret")

        self.assertIsNone(proxies.parse_proxy("not-a-proxy"))
        self.assertIsNone(proxies.parse_proxy("1.2.3.4:notaport"))
        self.assertIsNone(proxies.parse_proxy("# comment"))

    def test_parse_scamalytics_html(self):
        html = """
        <html><body>
          <pre>{"ip": "1.2.3.4", "score": "12", "risk": "low"}</pre>
          <table>
            <tr><th>Country Code</th><td>JP</td></tr>
            <tr><th>Region</th><td>Tokyo</td></tr>
            <tr><th>City</th><td>Shinjuku</td></tr>
          </table>
        </body></html>
        """
        score, country, region, city = proxies.parse_scamalytics_html(html)
        self.assertEqual((score, country, region, city), (12, "JP", "Tokyo", "Shinjuku"))

    def test_concurrent_opener_isolation(self):
        """Two proxies checked concurrently must never interfere with each other's opener."""
        barrier = threading.Barrier(2)
        mapping = {
            "10.0.0.1": ("198.51.100.1", 0, "JP"),
            "10.0.0.2": ("203.0.113.2", 85, "US"),
        }

        class FakeOpener:
            def __init__(self, proxy: proxies.ProxyConfig):
                self.proxy = proxy

            def open(self, req, timeout=None):
                self.timeout = timeout
                ip, score, cc = mapping[self.proxy.host]
                if req.full_url == proxies.IP_LOOKUP_URL:
                    barrier.wait(timeout=3)
                    return FakeResponse(json.dumps({"ip": {"ip": ip}}))
                html = f'<pre>{{"score": "{score}"}}</pre><table><tr><th>Country Code</th><td>{cc}</td></tr></table>'
                return FakeResponse(html)

        p1 = proxies.ProxyConfig("10.0.0.1", "8080")
        p2 = proxies.ProxyConfig("10.0.0.2", "8080")
        with mock.patch.object(
            proxies.urllib.request,
            "install_opener",
            side_effect=AssertionError("global opener mutated"),
        ):
            with proxies.concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                r1, r2 = list(
                    ex.map(lambda p: proxies.check_proxy(p, timeout=5.0, opener_factory=FakeOpener), [p1, p2])
                )

        self.assertEqual((r1.ip, r1.score, r1.country), ("198.51.100.1", 0, "JP"))
        self.assertEqual((r2.ip, r2.score, r2.country), ("203.0.113.2", 85, "US"))

    def test_cli_file_and_output_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            in_file = Path(tmp) / "in.txt"
            out_file = Path(tmp) / "out.txt"
            in_file.write_text("# header\n10.0.0.1:8080\n10.0.0.2:8080\nbadline\n", encoding="utf-8")

            def fake_check(proxy, timeout):
                if proxy.host == "10.0.0.1":
                    return proxies.CheckResult(proxy, ip="1.1.1.1", score=0, country="SG", region="SG", city="SG")
                return proxies.CheckResult(proxy, ip="2.2.2.2", score=10, country="US", region="CA", city="LA")

            with mock.patch.object(proxies, "check_proxy", side_effect=fake_check):
                rc = proxies.main(["-f", str(in_file), "-m", "0", "-o", str(out_file), "--no-color"])

            self.assertEqual(rc, 0)
            self.assertEqual(out_file.read_text(encoding="utf-8").strip(), "10.0.0.1:8080")


if __name__ == "__main__":
    unittest.main()
