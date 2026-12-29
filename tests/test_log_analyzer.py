import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from log_analyzer import analyze, parse_line  # noqa: E402


def entry(ip="203.0.113.1", path="/", status=200, ua="Mozilla/5.0"):
    return {"ip": ip, "time": "-", "method": "GET", "path": path,
            "status": status, "ua": ua}


class TestLogAnalyzer(unittest.TestCase):
    def test_parse_line(self):
        line = ('192.168.1.10 - - [29/Dec/2026:10:00:00 -0300] '
                '"GET /login HTTP/1.1" 401 123 "-" "Mozilla/5.0"')
        parsed = parse_line(line)
        self.assertEqual(parsed["ip"], "192.168.1.10")
        self.assertEqual(parsed["status"], 401)
        self.assertIsNone(parse_line("linha invalida"))

    def test_brute_force_and_scan(self):
        entries = [entry(status=401) for _ in range(10)]
        entries += [entry(ip="198.51.100.2", path=f"/x{i}", status=404)
                    for i in range(20)]
        tipos = {f.tipo for f in analyze(entries)}
        self.assertIn("possivel_forca_bruta", tipos)
        self.assertIn("possivel_varredura", tipos)

    def test_sqli_xss_and_scanner(self):
        entries = [
            entry(path="/busca?q=' OR 1=1--"),
            entry(path="/c?t=<script>alert(1)</script>"),
            entry(ua="sqlmap/1.8"),
        ]
        tipos = {f.tipo for f in analyze(entries)}
        self.assertTrue(
            {"sql_injection", "xss", "scanner_conhecido"} <= tipos)

    def test_clean_traffic_has_no_findings(self):
        entries = [entry(path="/"), entry(path="/sobre")]
        self.assertEqual(analyze(entries), [])


if __name__ == "__main__":
    unittest.main()
