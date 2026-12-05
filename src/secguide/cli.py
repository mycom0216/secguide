from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

from .evaluate import run_eval
from .rag import SecGuide
from .scanner import has_high, scan_text, to_markdown
from .server import serve


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="secguide")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("ask")
    a.add_argument("question")
    s = sub.add_parser("scan")
    s.add_argument("file", help="코드 파일 경로 (- 이면 stdin)")
    s.add_argument("--format", choices=["md", "json"], default="md")
    sub.add_parser("eval")
    sv = sub.add_parser("serve")
    sv.add_argument("--port", type=int, default=8000)
    args = p.parse_args(argv)

    if args.cmd == "scan":
        try:
            code = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(
                encoding="utf-8", errors="replace")
        except OSError as e:
            print(f"입력 오류: {e}", file=sys.stderr)
            return 2
        findings = scan_text(code)
        if args.format == "json":
            print(json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2))
        else:
            print(to_markdown(findings, args.file))
        # 출력 형식과 CI 판정을 나눈다. 심각도 HIGH가 있으면 1, 입력 파일을 못 읽으면 이전 분기에서 2를 반환한다.
        return 1 if has_high(findings) else 0

    mate = SecGuide.from_dir()
    if args.cmd == "ask":
        r = mate.ask(args.question)
        print(r.text)
        print("\n(기권)" if r.abstained else "\n근거: " + ", ".join(c.chunk_id for c in r.citations))
    elif args.cmd == "eval":
        print(json.dumps(run_eval(mate), ensure_ascii=False, indent=2))
    else:
        serve(mate, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
