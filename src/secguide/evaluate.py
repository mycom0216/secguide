"""골든셋 평가: hit@1/hit@3, 오기권율, 기권 정확도(전체/주제가 가까운 항목), 커버리지 여유."""
from __future__ import annotations
import json
from pathlib import Path

from .rag import SecGuide

DEFAULT_GOLDEN = Path(__file__).resolve().parents[2] / "eval" / "golden.json"


# 검색 답변이 인용해야 할 문서와 근거가 없어 보류해야 할 문항을 별도로 평가한다. 이 점수는 정적 스캐너가 취약점을 얼마나 잡는지와는 별개다.
def run_eval(mate: SecGuide, golden_path: str | Path = DEFAULT_GOLDEN) -> dict:
    items = json.loads(Path(golden_path).read_text(encoding="utf-8"))
    ans = [i for i in items if i["expect_doc"]]
    una = [i for i in items if not i["expect_doc"]]
    near = [i for i in una if i.get("near")]
    h1 = h3 = false_abstain = 0
    misses, ans_cov, una_cov = [], [], []
    for it in ans:
        a = mate.ask(it["question"])
        docs = [c.doc for c in a.citations]
        ans_cov.append(a.coverage)
        false_abstain += a.abstained
        h1 += docs[:1] == [it["expect_doc"]]
        if it["expect_doc"] in docs[:3]:
            h3 += 1
        else:
            misses.append(it["question"])
    abstained = {}
    for it in una:
        a = mate.ask(it["question"])
        una_cov.append(a.coverage)
        abstained[it["question"]] = a.abstained
    n = max(len(ans), 1)
    return {
        "answerable": len(ans), "unanswerable": len(una), "near_topic_unanswerable": len(near),
        "hit@1": round(h1 / n, 3), "hit@3": round(h3 / n, 3),
        "false_abstain_rate": round(false_abstain / n, 3),
        "abstain_accuracy": round(sum(abstained.values()) / max(len(una), 1), 3),
        "near_topic_abstain_accuracy": round(
            sum(abstained[i["question"]] for i in near) / max(len(near), 1), 3),
        "min_answerable_coverage": round(min(ans_cov), 3) if ans_cov else None,
        "max_unanswerable_coverage": round(max(una_cov), 3) if una_cov else None,
        "threshold": mate.min_coverage,
        "misses": misses,
        "not_abstained": [q for q, v in abstained.items() if not v],
    }
