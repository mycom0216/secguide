import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secguide import cli
from secguide.bm25 import tokenize
from secguide.chunker import split_markdown
from secguide.evaluate import run_eval
from secguide.rag import SecGuide
from secguide.scanner import RULES, scan_text
from secguide.server import make_handler

FAKE_SECRET = "hunter2-fake-value"
FAKE_TOKEN = "ghp_fake_not_a_real_token_1234"


class TestRag(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mate = SecGuide.from_dir()

    def test_tokenize_korean_bigrams_and_stop(self):
        self.assertEqual(tokenize("쿠키"), ["쿠키"])
        self.assertNotIn("나요", tokenize("설정하나요"))
        self.assertIn("sql", tokenize("SQL 쿼리"))

    def test_chunk_ids_are_doc_hash_heading(self):
        cs = split_markdown("d", "# T\n## A\nx\n## B\ny")
        self.assertEqual([c.id for c in cs], ["d#A", "d#B"])

    def test_corpus_has_seven_docs_and_unique_ids(self):
        ids = [c.id for c in self.mate.chunks]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len({c.doc for c in self.mate.chunks}), 7)

    def test_answer_cites_source(self):
        a = self.mate.ask("세션 쿠키에는 어떤 속성을 설정해야 하나요?")
        self.assertFalse(a.abstained)
        self.assertEqual(a.citations[0].chunk_id, "session#쿠키 설정")
        self.assertIn(a.citations[0].chunk_id, a.text)

    def test_abstains_far_out_of_scope(self):
        self.assertTrue(self.mate.ask("점심 메뉴 추천해줘").abstained)
        self.assertTrue(self.mate.ask("쿠버네티스 노드 업그레이드 절차를 알려줘").abstained)

    def test_golden_quality_gate(self):
        r = run_eval(self.mate)
        self.assertEqual(r["hit@3"], 1.0, r["misses"])
        self.assertEqual(r["false_abstain_rate"], 0.0)
        # 알려진 한계: 주제가 가까운 범위 밖 질문(CSRF)은 기권하지 못한다.
        self.assertGreaterEqual(r["abstain_accuracy"], 0.8, r["not_abstained"])
        self.assertGreaterEqual(r["near_topic_abstain_accuracy"], 0.5)


class TestScanner(unittest.TestCase):
    def rules(self, code):
        return [f.rule for f in scan_text(code)]

    def test_each_rule_detects(self):
        self.assertEqual(self.rules('password = "abcdef123"'), ["SG001"])
        self.assertEqual(self.rules('q = "SELECT * FROM t WHERE id=" + uid'), ["SG002"])
        self.assertEqual(self.rules('q = f"select * from t where id={uid}"'), ["SG002"])
        self.assertEqual(self.rules("x = eval(s)"), ["SG003"])
        self.assertEqual(self.rules("requests.get(u, verify=False)"), ["SG004"])
        self.assertEqual(self.rules("hashlib.md5(b).hexdigest()"), ["SG005"])
        self.assertEqual(self.rules('crypto.createHash("sha1")'), ["SG005"])

    def test_safe_code_has_no_findings(self):
        safe = (ROOT / "samples" / "safe.py").read_text(encoding="utf-8")
        self.assertEqual(scan_text(safe), [])

    def test_regex_exec_and_execute_not_flagged(self):
        self.assertEqual(self.rules('m = re.exec("ab")'), [])
        self.assertEqual(self.rules('cursor.execute("SELECT 1")'), [])

    def test_line_numbers(self):
        code = "a = 1\n\nb = eval(x)\n"
        self.assertEqual([(f.rule, f.line) for f in scan_text(code)], [("SG003", 3)])

    def test_every_rule_cites_an_existing_guide_section(self):
        ids = SecGuide.from_dir().chunk_ids()
        for r in RULES:
            self.assertIn(r["guide"], ids, r["id"])

    def test_report_never_contains_source_text(self):
        code = (ROOT / "samples" / "risky.py").read_text(encoding="utf-8")
        code += (ROOT / "samples" / "risky.js").read_text(encoding="utf-8")
        blob = json.dumps([f.to_dict() for f in scan_text(code)], ensure_ascii=False)
        self.assertNotIn(FAKE_SECRET, blob)
        self.assertNotIn(FAKE_TOKEN, blob)
        self.assertNotIn("SELECT", blob)

    def test_sample_counts(self):
        py = scan_text((ROOT / "samples" / "risky.py").read_text(encoding="utf-8"))
        js = scan_text((ROOT / "samples" / "risky.js").read_text(encoding="utf-8"))
        self.assertEqual(sorted(f.rule for f in py),
                         ["SG001", "SG002", "SG003", "SG004", "SG005"])
        self.assertEqual(sorted(f.rule for f in js),
                         ["SG001", "SG002", "SG004", "SG005"])


class TestCli(unittest.TestCase):
    def run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(argv)
        return code, buf.getvalue()

    def test_scan_exit_codes_and_no_secret_in_output(self):
        code, out = self.run_cli(["scan", str(ROOT / "samples" / "risky.py")])
        self.assertEqual(code, 1)
        self.assertNotIn(FAKE_SECRET, out)
        code, out = self.run_cli(["scan", str(ROOT / "samples" / "safe.py")])
        self.assertEqual(code, 0)

    def test_scan_json_and_missing_file(self):
        code, out = self.run_cli(["scan", str(ROOT / "samples" / "risky.py"),
                                  "--format", "json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)[0]["rule"], "SG001")
        with contextlib.redirect_stderr(io.StringIO()):
            code, _ = self.run_cli(["scan", str(ROOT / "samples" / "nope.py")])
        self.assertEqual(code, 2)

    def test_ask_cli(self):
        code, out = self.run_cli(["ask", "세션 쿠키에는 어떤 속성을 설정해야 하나요?"])
        self.assertEqual(code, 0)
        self.assertIn("session#쿠키 설정", out)


class TestServer(unittest.TestCase):
    def test_ask_and_scan_endpoints(self):
        srv = HTTPServer(("127.0.0.1", 0), make_handler(SecGuide.from_dir()))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/api/ask?q=" + urllib.request.quote(
                "세션 쿠키에는 어떤 속성을 설정해야 하나요?")
            with urllib.request.urlopen(url) as resp:
                j = json.loads(resp.read().decode("utf-8"))
            self.assertFalse(j["abstained"])
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/scan",
                                         data=b"x = eval(s)\n", method="POST")
            with urllib.request.urlopen(req) as resp:
                f = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(f[0]["rule"], "SG003")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
