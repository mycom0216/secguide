"""Markdown 가이드를 '## 제목' 단위 청크로 분할한다. 청크 ID는 '문서#섹션'."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Chunk:
    id: str
    doc: str
    heading: str
    text: str
    title: str = ""


def split_markdown(doc: str, text: str) -> list[Chunk]:
    chunks: list[Chunk] = []
    heading, buf, title = "개요", [], ""

    def flush() -> None:
        body = "\n".join(buf).strip()
        if body:
            chunks.append(Chunk(f"{doc}#{heading}", doc, heading, body, title))

    for line in text.splitlines():
        # 두 단계 제목이 문서 내부 인용 범위를 정한다. 먼저 쌓인 본문을 끝낸 뒤 새 제목으로 이동해야 규칙이 연결하는 링크가 올바르다.
        if line.startswith("## "):
            flush()
            heading, buf[:] = line[3:].strip(), []
        elif line.startswith("# "):
            title = line[2:].strip()
        else:
            buf.append(line)
    flush()
    return chunks


def load_chunks(root: str | Path) -> list[Chunk]:
    out: list[Chunk] = []
    for p in sorted(Path(root).glob("*.md")):
        out.extend(split_markdown(p.stem, p.read_text(encoding="utf-8")))
    return out
