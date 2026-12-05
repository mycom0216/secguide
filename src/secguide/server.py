"""표준 라이브러리 http.server 기반 데모 UI + /api/ask(GET), /api/scan(POST, 본문=코드)."""
from __future__ import annotations
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from .rag import SecGuide
from .scanner import scan_text

PAGE = """<!doctype html><meta charset="utf-8"><title>SecGuide</title>
<body style="font-family:sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem">
<h1>SecGuide</h1><p>보안 가이드 질문 → 근거 인용 답변 (근거 없으면 기권)</p>
<form onsubmit="go(event)"><input id="q" style="width:75%;padding:.5rem" placeholder="예: 세션 쿠키 속성은?">
<button>질문</button></form><pre id="out" style="white-space:pre-wrap"></pre>
<script>
async function go(e) {
  e.preventDefault();
  const r = await fetch("/api/ask?q=" + encodeURIComponent(q.value));
  const j = await r.json();
  out.textContent = j.text + "\\n\\n" +
    (j.abstained ? "(기권)" : "근거: " + j.citations.map(c => c.chunk_id).join(", "));
}
</script>"""


def make_handler(mate: SecGuide):
    class H(BaseHTTPRequestHandler):
        def _send(self, body: str, ctype: str) -> None:
            data = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/api/ask":
                q = parse_qs(u.query).get("q", [""])[0]
                self._send(json.dumps(mate.ask(q).to_dict(), ensure_ascii=False),
                           "application/json")
            else:
                self._send(PAGE, "text/html")

        def do_POST(self):
            if urlparse(self.path).path != "/api/scan":
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", "0"))
            code = self.rfile.read(length).decode("utf-8", errors="replace")
            self._send(json.dumps([f.to_dict() for f in scan_text(code)], ensure_ascii=False),
                       "application/json")

        def log_message(self, *a):
            pass
    return H


def serve(mate: SecGuide, port: int = 8000) -> None:
    print(f"SecGuide on http://127.0.0.1:{port}")
    # 수업용 HTTP 화면은 루프백 주소에서만 연다. 같은 컴퓨터에서 브라우저로 확인하는 용도이며 일반 공개 서버가 아니다.
    HTTPServer(("127.0.0.1", port), make_handler(mate)).serve_forever()
