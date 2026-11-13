# Native Analyzer

PodDump의 Linux x86-64 ELF Core와 manifest를 읽는 **실험용 C/C++ 네이티브 분석 백엔드**입니다. 입력 실행 파일을 실행하거나 디스크에서 다시 읽지 않습니다. 메모리의 ELF 메타데이터, 기계어, 스레드 레지스터, 포인터 후보, C++ RTTI 후보를 분석하고 원본 주소와 Core 오프셋을 기록합니다.

## 실행

Python 3.10 이상에서 `python -m pip install -e .`로 설치합니다.

```powershell
python -m native_backend --core "C:\path\to\target.core" --manifest "C:\path\to\manifest.json" --out "C:\path\to\new-results"
```

출력 폴더는 새 경로여야 합니다. `--max-functions`로 역어셈블할 함수 후보 수를 조절할 수 있으며 기본값은 1,200입니다. 종료 코드 `0`은 지원하는 분석 범위를 예산·읽기 오류 없이 처리했다는 뜻입니다. 예산 초과 또는 입력 범위 누락이 있으면 `status: partial`과 종료 코드 `2`를 반환합니다. C/C++에서 원래 복원할 수 없는 항목은 별도 `limitations` 또는 `unavailable`로 기록합니다.

| 출력 | 내용 |
| --- | --- |
| `memory-input.json` | PodDump 수집 범위, 프로세스 신원, Core·manifest 검증 |
| `metadata.json` | ELF 모듈, Build ID, 동적 심볼, FDE 함수 시작점, 수입 함수 |
| `runtime-state.json` | OS 스레드, 레지스터, 포인터 후보, C++ vptr·RTTI 후보 |
| `code-reconstruction.json` | 실제 코드 바이트의 역어셈블, 기본 블록, 분기와 정적 호출 |
| `artifacts.json` | URL 등 바이트 후보, 앱 코드의 API 참조, 위치가 기록된 관계 |

처리 흐름: `Core + manifest → 메모리·ELF 검증 → 함수·수입 함수 색인 → 스레드·전역·vptr 후보 → 기계어·CFG → 아티팩트와 근거 관계`.

## 범위와 해석

현재는 **Linux x86-64, PodDump manifest schema 2**를 대상으로 합니다. C와 C++을 보편적으로 확정하는 판독기는 아니며, 정의된 C++ 심볼, C++ 런타임 수입, 의존성 수입을 별도로 구분합니다. 함수 색인 수는 앱과 라이브러리의 시작점 후보를 모두 포함합니다. 문자열과 정적 CALL은 실행된 행위가 아닌 **후보·능력 근거**입니다.

C/C++에는 Go의 `moduledata`, `allgs`, GC 타입·힙 표에 해당하는 공통 런타임 표가 없습니다. 따라서 이 버전은 전체 힙의 타입·생존 판정, 지역변수명 복원, 모든 스택 프레임의 CFI 되감기, 과거 호출 실행 증명, FD·소켓 상태 확인을 제공하지 않습니다. C++ vptr은 동적 심볼 또는 메모리에 남은 Itanium ABI RTTI를 역추적해 후보로 확인합니다. RTTI가 없거나 필요한 페이지가 누락되면 보류합니다. 별도 DWARF나 KernelDump는 현재 입력에 결합하지 않습니다.

`examples/`에는 DWARF 없이 빌드해 PodDump로 수집할 수 있는 무해한 C/C++ 표본 소스가 있습니다. 원본 Core와 분석 JSON은 저장소에 포함하지 않습니다.
