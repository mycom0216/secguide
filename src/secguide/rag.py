"""검색 -> 근거 문장 추출 -> 인용 포함 답변. 근거가 약하면 기권한다."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .bm25 import BM25, tokenize
from .chunker import Chunk, load_chunks

DEFAULT_DATA = Path(__file__).resolve().parents[2] / "data" / "guides"
ABSTAIN_MSG = "근거 문서에서 답을 찾지 못했습니다. 보안 담당자에게 문의하세요."


@dataclass
class Citation:
    chunk_id: str
    doc: str
    heading: str
    score: float


@dataclass
class Answer:
    question: str
    abstained: bool
    text: str
    coverage: float
    citations: list[Citation] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


class SecGuide:
    def __init__(self, chunks: list[Chunk], min_coverage: float = 0.25, top_k: int = 3):
        self.chunks, self.min_coverage, self.top_k = chunks, min_coverage, top_k
        self.index = BM25([f"{c.doc} {c.title} {c.heading} {c.text}" for c in chunks])

    @classmethod
    def from_dir(cls, path: str | Path = DEFAULT_DATA, **kw) -> "SecGuide":
        return cls(load_chunks(path), **kw)

    def chunk_ids(self) -> set[str]:
        return {c.id for c in self.chunks}

    def _coverage(self, q_tokens: list[str], chunk_idx: int) -> float:
        """질의 용어 중 이 청크가 덮는 IDF 가중 비율. 코퍼스에 없는 용어는 미충족으로 계산."""
        uniq = set(q_tokens)
        total = sum(self.index.idf(t) for t in uniq)
        hit = sum(self.index.idf(t) for t in uniq if t in self.index.tf[chunk_idx])
        return hit / total if total else 0.0

    # BM25 후보가 없거나 최상위 후보의 질문 포괄도가 기준 미만이면 답을 보류한다. 이 경로는 스캔의 위험도와 별개로 문서 답변 근거를 판단한다.
    # 검색은 정책 문서의 관련 구절을 찾는 기능이며, 실제 환경에서 그 정책이 적용됐는지 검사하지는 않습니다.
    # 근거가 없거나 환경 정보가 빠진 질문의 답변을 준수 여부 판정과 구분하세요.
    def ask(self, question: str) -> Answer:
        hits = self.index.search(question, self.top_k)
        if not hits:
            return Answer(question, True, ABSTAIN_MSG, 0.0)
        q = tokenize(question)
        cov = self._coverage(q, hits[0][0])
        if cov < self.min_coverage:
            return Answer(question, True, ABSTAIN_MSG, round(cov, 3))
        cites = [Citation(self.chunks[i].id, self.chunks[i].doc,
                          self.chunks[i].heading, round(s, 3)) for i, s in hits]
        return Answer(question, False, self._compose(q, hits[:2]), round(cov, 3), cites)

    # 가이드 청크의 원문 문장만 뽑아서 붙인다. 질문에 어울리는 새 보안 조언을 임의로 생성하는 단계가 아니다.
    def _compose(self, q: list[str], hits: list[tuple[int, float]]) -> str:
        qs, parts = set(q), []
        for i, _ in hits:
            c = self.chunks[i]
            cand = [(len(qs & set(tokenize(l))), n, l.strip())
                    for n, l in enumerate(c.text.splitlines()) if l.strip()]
            top = sorted(cand, key=lambda x: (-x[0], x[1]))[:2]
            picked = [l for ov, _, l in sorted(top, key=lambda x: x[1]) if ov > 0]
            if picked:
                parts.append(f"[{c.id}]\n" + "\n".join(picked))
        return "\n\n".join(parts) or ABSTAIN_MSG
