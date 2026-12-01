<p align="center">
  <img src="logo.png" alt="smiling hyena" width="420">
</p>

<p align="center">
  <b>오픈소스 생태계를 위한 근거 기반 악성 패키지 탐지</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white" alt="Python 3.12">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License: MIT">
  <img src="https://img.shields.io/badge/registry-npm%20·%20PyPI-orange" alt="npm · PyPI">
  <img src="https://img.shields.io/badge/reports-CC%20BY%204.0-blue" alt="Reports: CC BY 4.0">
</p>

<p align="center">
  <a href="apps/dashboard/README.md">Dashboard</a> ·
  <a href="https://github.com/smiling-hyena/malicious-package-reports">Report Repository</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="README.md">English</a>
</p>

---

**smiling-hyena**는 npm과 PyPI를 대상으로 악성 패키지 탐지 파이프라인을 구축하는 보안 연구 팀입니다. 정적 분석, 격리된 런타임 테스트, LLM 기반 평가를 결합하며, 모든 탐지 결과는 사람 검토를 거친 뒤에만 공개됩니다.

## 특징

- **다단계 분석** — SAST, 격리된 DAST(gVisor 샌드박스), LLM 기반 판정을 하나의 파이프라인으로 수행
- **npm & PyPI 지원** — JavaScript 실행 경로 추적과 Python AST 기반 호출 그래프 분석
- **격리된 동적 분석** — gVisor 샌드박스 컨테이너에서 패키지를 실행하고 네트워크 싱크홀로 트래픽 캡처
- **판정 검증** — 근거, 트리거, 분석 범위를 규칙 기반으로 확인한 뒤 자동 판정 확정
- **사람 검토 필수** — 소스 코드와 관측 결과를 직접 대조해야만 탐지 결과 공개
- **OpenSSF 기여** — 확정된 탐지 결과를 [malicious-packages 데이터베이스](https://github.com/ossf/malicious-packages)에 제출

## 안전 원칙

- 수집한 패키지는 호스트에서 설치·import·빌드·실행하지 않습니다. DAST 샌드박스(gVisor 컨테이너, 네트워크 싱크홀, 매 실행 전 증명)에서만 실행합니다.
- 호스트 Docker 소켓과 넓은 호스트 경로는 파이프라인 컨테이너와 공유하지 않습니다.
- 패키지 안의 텍스트는 분석 자료일 뿐 모델에 대한 지시가 아닙니다.
- 테스트는 합성 fixture만 사용합니다. 실제 표본은 Git에 두지 않습니다(`data/`는 무시됩니다).

상세: [아키텍처](docs/architecture.md), [DAST 안전 게이트](docs/security/dast-safety-gate.md).

## 시작하기

**요구 사항:** Python 3.12, [uv](https://docs.astral.sh/uv/), Docker (PostgreSQL / DAST sandbox용)

```bash
# 클론 및 설치
git clone https://github.com/smiling-hyena/hyena-supply-chain.git
cd hyena-supply-chain
make setup          # uv sync + pre-commit 훅 설정

# 로컬 PostgreSQL 실행
make compose-up

# 검증 실행 (CI와 동일)
make check          # lint + typecheck + schema + test + audit
```

`.env.example`을 `.env`로 복사한 뒤 필요한 환경 변수를 설정합니다.

## 사용법

### 단일 패키지 로컬 분석

`hyena-analyze`로 수집 완료된 아티팩트 하나에 대해 전체 분석(Preparer → SAST → DAST → LLM → Report)을 실행합니다:

```bash
# --manifest: ArtifactManifest JSON, --prepared-root: 압축 해제된 아카이브 디렉터리,
# --artifact-store: 로컬 아티팩트 저장소 경로, --output: 출력할 AnalysisReport
uv run hyena-analyze run \
  --manifest data/manifests/example.json \
  --prepared-root data/prepared/example/ \
  --artifact-store data/artifacts/ \
  --output data/reports/example-report.json
```

`HYENA_LLM_BASE_URL`이 없으면 LLM 단계는 결정적 stub(`insufficient_evidence`)을 반환합니다. 로컬 모델 사용 시:

```bash
export HYENA_LLM_BASE_URL="http://127.0.0.1:8080"
export HYENA_LLM_MODEL="cybersec-assistant-3b-q8_0"
```

### 개별 워커 역할 실행

각 파이프라인 역할은 `hyena-worker`로 개별 프로세스로 실행합니다:

```bash
# 레지스트리에서 새 패키지 폴링 (수집 열쇠 필요)
uv run hyena-worker poll --database-url "$DATABASE_URL"

# 아티팩트 다운로드 및 quarantine 저장
uv run hyena-worker collect --database-url "$DATABASE_URL" \
  --artifact-store data/artifacts/

# 큐에 있는 PREPARE 작업 분석 실행
uv run hyena-worker analyze --database-url "$DATABASE_URL" \
  --artifact-store data/artifacts/ \
  --prepared-root data/prepared/ \
  --reports-root data/reports/

# 기타 역할: reap, export, backup, restore, ingest, notify, prune, selftest
```

> **참고:** `poll`과 `collect`는 실제 레지스트리에 접속합니다. `HYENA_COLLECTOR_MODE=artifact-fetch`와 `HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED` 두 환경 변수가 모두 설정돼야 동작합니다. 수집은 명시적인 승인이 있어야만 시작합니다.

### 전체 파드 실행

`hyena-pod`는 하나의 컨테이너에서 PostgreSQL과 모든 역할을 통합 관리합니다:

```bash
uv run hyena-pod --workspace /workspace
```

역할 수명주기, 재시작, 상태 감시를 자동으로 처리합니다. 배포 구성은 [docs/architecture.md](docs/architecture.md)를 참고하세요.

### Dashboard에서 결과 확인

```bash
uv run hyena-dashboard-api --host 127.0.0.1 --port 8000
```

`http://localhost:8000`에서 분석 보고서를 확인할 수 있습니다. 관리자 로그인 후 사람 검토와 판정 제출이 가능합니다.

### 개발 명령어

```bash
make format         # 코드 포맷팅 (ruff)
make lint           # 린트 검사
make typecheck      # 타입 검사 (pyright)
make test           # 테스트 실행 (합성 fixture만 사용)
make schemas        # contracts에서 JSON Schema 재생성
make audit          # 의존성 취약점 감사
make check          # 위 전부 실행 (CI와 동일)
```

## 분석 파이프라인

```mermaid
flowchart TD
    A["npm · PyPI"] --> B["Collector<br/>수집 · 무결성 검증"]
    B --> C["Preparer<br/>아카이브 검증 · 파일 목록 생성"]
    C --> D["SAST<br/>정적 근거 추출"]
    D --> E{"DAST 적격성<br/>· 안전 조건 확인"}
    E -->|적격| F["DAST<br/>격리 런타임 관측"]
    E -->|생략 / 차단| G["근거 · 분석 상태"]
    F --> G
    G --> H["LLM 기반 평가"]
    H --> I["판정 검증"]
    I --> J["내부 분석 보고서"]
    J --> K["Dashboard · 알림"]
    K --> L["사람 검토"]
    L -. "확정된 탐지 결과" .-> M["OSV 보고서 공개"]
```

| 단계 | 하는 일 |
|---|---|
| **Collector** | 레지스트리 모니터링, 무결성 검증 후 아티팩트 다운로드, 위험 점수 기반 우선순위 |
| **Preparer** | 아카이브 검증, 파일 목록 생성 — 코드 실행 없음 |
| **SAST** | 실행 경로 추적, 명령 실행·네트워크 접근·인증 정보 코드 탐지 |
| **DAST** | gVisor 샌드박스 컨테이너에서 패키지 실행, 네트워크 싱크홀 캡처 |
| **LLM 평가** | 근거와 시그널 ID를 포함한 판정 반환, 형식·ID 존재 여부 검증 |
| **판정 검증** | 모델 초기 판정의 규칙 기반 조정, 전체 감사 추적 기록 |

각 단계의 상세 설명은 [문서](docs/README.md)를 참고하세요.

## 보고된 탐지 결과

확정된 탐지 결과는 [OpenSSF malicious-packages 데이터베이스](https://github.com/ossf/malicious-packages)에 제출합니다. 전체 보고서(행위 설명과 지표가 포함된 OSV JSON), 탐지 사례 표, 보고서 정정 절차는 [보고서 저장소](https://github.com/smiling-hyena/malicious-package-reports)에 있습니다.

## 아키텍처

| 구성 요소 | 역할 | 환경 |
|---|---|---|
| **분석 VM** | 수집 · 정적 분석 · 오케스트레이션 · Dashboard | 클라우드 VM |
| **DAST VM** | 격리 패키지 실행 · 런타임 관측 | 클라우드 VM (gVisor + 싱크홀) |
| **GPU 호스트** | LLM 판정 서빙 (vLLM) | GPU 호스트 |

배포 구성, 분석 흐름, 단계별 데이터 흐름, 모듈 경계, 작업·단계 상태 다이어그램은 [docs/architecture.md](docs/architecture.md)(영어)에 있습니다.

<details>
<summary>저장소 구조</summary>

```
hyena-supply-chain/
├─ apps/
│  ├─ orchestrator/      # 분석 단계 조합 라이브러리 + CLI (hyena-analyze)
│  ├─ worker/            # 운영 진입점 (hyena-pod) + 역할 데몬
│  ├─ dashboard/         # 보고서 화면 (정적 HTML)
│  └─ dashboard-api/     # 보고서 API + 관리자 검토
├─ modules/
│  ├─ collector/         # 레지스트리 피드 · 아티팩트 수집
│  ├─ preparer/          # 비실행 archive 준비
│  ├─ sast/              # npm/PyPI 정적 분석기
│  ├─ dast/              # 격리 동적 분석 어댑터 · runtime
│  ├─ llm/               # LLM 어댑터 + 판정 검증
│  └─ reporter/          # AnalysisReport 생성
├─ packages/
│  ├─ contracts/         # 공유 Pydantic 모델 · JSON Schema
│  └─ pipeline/          # PostgreSQL job · lease · ArtifactStore
├─ schemas/              # 생성된 공개 JSON Schema
├─ scripts/              # 평가 사이클 · 증명 · 운영 도구
├─ tests/                # 합성 fixture 기반 테스트
├─ infra/                # 로컬 compose (PostgreSQL) · 증명 예시 파일
└─ docs/                 # 문서 (색인: docs/README.md)
```

</details>

## 팀

smiling-hyena는 보안 연구 팀입니다. 구성원 목록은 [보고서 저장소](https://github.com/smiling-hyena/malicious-package-reports/blob/main/README.ko.md#팀)에 있습니다.

## 지원

- 버그와 질문: 이 저장소에 이슈를 열어 주세요.
- 이 프로젝트의 보안 취약점: 공개 이슈로 올리지 말고 저장소의 비공개 취약점 신고 기능을 사용해 주세요([SECURITY](SECURITY.md) 참고).
- 공개된 보고서가 틀렸다고 생각하는 경우: [보고서 저장소](https://github.com/smiling-hyena/malicious-package-reports)의 "잘못된 보고서를 발견하셨나요?"를 참고해 주세요.

## 라이선스

코드는 [MIT 라이선스](LICENSE)로 배포됩니다. [보고서 저장소](https://github.com/smiling-hyena/malicious-package-reports)의 보고서와 캠페인 파일은 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)으로 배포됩니다.
