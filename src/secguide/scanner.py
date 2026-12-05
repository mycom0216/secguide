"""코드 조각에서 위험 패턴을 정규식으로 찾고 관련 가이드 섹션을 연결한다.

리포트에는 소스 줄 원문을 절대 넣지 않는다(규칙 ID, 줄 번호, 고정 문구만).
"""
from __future__ import annotations
import re
from dataclasses import dataclass, asdict

_SQL_KW = r"(select|insert\s+into|update|delete\s+from)"

RULES = [
    {
        "id": "SG001", "severity": "HIGH", "guide": "secrets#저장 위치",
        "message": "비밀값으로 보이는 문자열이 코드에 직접 들어 있습니다.",
        "patterns": [re.compile(
            r"(?i)(?<![A-Za-z0-9])(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)\w*"
            r"\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']")],
    },
    {
        "id": "SG002", "severity": "HIGH", "guide": "input-validation#SQL",
        "message": "SQL 문자열에 값을 이어 붙이거나 포맷팅하고 있습니다.",
        "patterns": [
            re.compile(r"(?i)\b" + _SQL_KW + r"\b.*[\"']\s*(\+|%)\s*\w"),
            re.compile(r"(?i)\bf[\"'][^\"']*\b" + _SQL_KW + r"\b[^\"']*\{"),
            re.compile(r"(?i)[\"'][^\"']*\b" + _SQL_KW + r"\b[^\"']*[\"']\s*\.format\("),
            re.compile(r"(?i)`[^`]*\b" + _SQL_KW + r"\b[^`]*\$\{"),
        ],
    },
    {
        "id": "SG003", "severity": "HIGH", "guide": "input-validation#코드 실행 금지",
        "message": "eval 또는 exec 호출이 있습니다.",
        "patterns": [re.compile(r"(?<![\w.])(eval|exec)\s*\(")],
    },
    {
        "id": "SG004", "severity": "MEDIUM", "guide": "auth#전송 보안",
        "message": "TLS 인증서 검증을 끄고 있습니다.",
        "patterns": [re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false")],
    },
    {
        "id": "SG005", "severity": "MEDIUM", "guide": "auth#비밀번호 저장",
        "message": "약한 해시(md5/sha1)를 사용하고 있습니다.",
        "patterns": [re.compile(
            r"hashlib\.(md5|sha1)\s*\(|createHash\(\s*[\"'](md5|sha1)[\"']\s*\)")],
    },
]

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


@dataclass
class Finding:
    rule: str
    severity: str
    line: int
    message: str
    citation: str

    def to_dict(self) -> dict:
        return asdict(self)


# 줄별로 패턴을 찾는 리뷰 보조 단계이며 코드 실행이나 구문 트리 분석은 하지 않는다. 규칙이 검출되지 않아도 안전 판정으로 해석하지 않는다.
def scan_text(code: str) -> list[Finding]:
    findings: list[Finding] = []
    for no, line in enumerate(code.splitlines(), start=1):
        for r in RULES:
            if any(p.search(line) for p in r["patterns"]):
                # 일치한 문자열은 Findings에 넣지 않는다. 같은 규칙의 여러 패턴이 맞아도 한 줄에 해당 규칙은 한 번만 남기므로 리포트에 입력 원문이 섞이지 않는다.
                findings.append(Finding(r["id"], r["severity"], no, r["message"], r["guide"]))
    return findings


def to_markdown(findings: list[Finding], name: str = "입력") -> str:
    lines = [f"# SecGuide 스캔 결과 - {name}", ""]
    if not findings:
        return "\n".join(lines + ["발견된 위험 패턴이 없습니다(정규식 기반이라 누락 가능)."])
    lines += ["| 규칙 | 심각도 | 줄 | 내용 | 근거 가이드 |", "|---|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f.rule} | {f.severity} | {f.line} | {f.message} | {f.citation} |")
    return "\n".join(lines)


def has_high(findings: list[Finding]) -> bool:
    return any(f.severity == "HIGH" for f in findings)
