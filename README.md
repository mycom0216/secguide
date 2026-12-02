# SecGuide

웹 보안 점검 가이드 RAG + 코드 위험 패턴 스캐너. **근거 인용 + 근거 없으면 기권**, 스캔 리포트에는 **소스 원문을 넣지 않음**. 외부 의존성 없음(Python 표준 라이브러리).

## 실행
```bash
cd secguide
set PYTHONPATH=src            # PowerShell: $env:PYTHONPATH="src"
python -m secguide ask "세션 쿠키에는 어떤 속성을 설정해야 하나요?"
python -m secguide scan samples/risky.py            # HIGH 발견 시 종료 코드 1
python -m secguide scan samples/risky.js --format json
python -m secguide eval                             # 골든셋 평가
python -m secguide serve                            # http://127.0.0.1:8000
python -I -m unittest discover -s tests
```

## 구조
```
data/guides/     가상 보안 가이드 7문서 / 21청크 (마크다운)
src/secguide/    chunker · bm25 · rag · scanner · evaluate · cli · server
eval/golden.json 골든셋 (답변 13 + 기권 5, 그중 주제가 가까운 2)
samples/         스캔 샘플 (risky.py, risky.js, safe.py; 비밀값은 모두 가짜)
docs/            요구사항 분석서·명세서, 개발일정표, 포트폴리오, 순서도, 데이터정의서
```

## 동작
- 질문 → 토큰화(한글 bigram, 어미 stop) → BM25 상위 3 청크 → IDF 가중 커버리지 검사(미달 시 기권) → 겹침 문장 추출 → `문서#섹션` 인용과 함께 답변
- 코드 → 줄 단위 정규식 SG001~SG005 → 규칙 ID·심각도·줄 번호 + 근거 가이드 섹션

## 현재 평가 (가상 코퍼스·골든셋, 회귀 방지용)
hit@1 1.0 · hit@3 1.0 · 오기권 0 · 기권 정확도 0.8(4/5) · 주제가 가까운 범위 밖 질문 기권 0.5(1/2)

알려진 한계: "CSRF 토큰은 어떻게 발급하나요?"는 기권되지 않는다(커버리지 0.322 > 답변 가능 최소 0.293). 스캐너는 줄 단위 정규식이라 오탐·누락이 있다. 자세한 내용은 [포트폴리오](docs/04_포트폴리오.md).

## 문서
- [요구사항 분석서](docs/01_요구사항분석서.md)
- [요구사항 명세서](docs/02_요구사항명세서.md)
- [개발 일정표](docs/03_개발일정표.md)
- [포트폴리오](docs/04_포트폴리오.md)
- [순서도](docs/05_순서도.md)
- [데이터 정의서](docs/06_데이터정의서.md)
