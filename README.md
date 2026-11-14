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
| `code-reconstruction.json` | 실제 코드 바이트, CFG와 정적 호출. 앱 함수에는 IR·SSA의 조건식·대입문·호출 반환값을 정리한 `source_view` 포함 |
| `artifacts.json` | URL 등 바이트 후보, API 인자 스냅샷, C++ 필드 접근·객체 바이트 후보와 근거 관계 |

처리 흐름: `Core + manifest → 메모리·ELF 검증 → 함수·수입 함수 색인 → 스레드·전역·vptr 후보 → 기계어·CFG → 명령 IR·SSA → System V 인자·반환값 후보 → 조건·대입·분기 구성 → C/C++ 코드 보기 → 스냅샷 아티팩트와 근거 관계`.

앱 함수의 `source_view`는 통합 분석기의 x86-64 명령 IR·SSA 데이터 흐름 모듈을 별도 저장소 안에 맞춰 가져온 것입니다(`native_backend/semantic/`). 호출 이후에는 Linux System V의 보존 레지스터 규칙을 사용하고, Go 런타임 타입·Go 문법 단계는 사용하지 않습니다. `native_backend/pseudocode/`는 SSA 메모리 쓰기, 조건 분기, 호출 뒤 반환값 후보를 C/C++ 형태의 **분석용 코드 보기**로 바꿉니다. CFG를 안전하게 묶을 수 없으면 주소가 있는 분기 형태를 남깁니다. 모든 줄에는 원본 PC·Core 오프셋이 연결됩니다.

`native_backend/cpp_fields.py`는 검증된 RTTI/vptr 후보를 메서드의 `this+오프셋` 접근 및 Core 바이트와 연결합니다. 출력의 `this_candidate`, `field_0x8`은 생성된 후보 이름이며 일반 C++ 필드명이나 객체 사용 이력을 확정하지 않습니다. `source_view`의 인자 문자열과 객체 값은 정적 데이터 흐름과 덤프 순간 관측을 분리해 기록하며, 호출 실행의 증명이 아닙니다. 원본 C/C++ 소스, 정확한 변수명이나 함수 시그니처를 복원했다는 의미도 아닙니다.

최상위 `status: complete`는 선택된 함수와 수집 범위의 분석 절차가 예산·읽기 오류 없이 끝났다는 뜻입니다. 함수별 `source_view.status: partial`은 지원하지 않는 기계어, 호출 효과 또는 CFG 구간이 남았다는 뜻이며, 해당 구간은 근거가 없는 소스 문장으로 채우지 않습니다. 이 경로에 AI·LLM 호출은 없습니다.

## 범위와 해석

현재는 **Linux x86-64, PodDump manifest schema 2**를 대상으로 합니다. C와 C++을 보편적으로 확정하는 판독기는 아니며, 정의된 C++ 심볼, C++ 런타임 수입, 의존성 수입을 별도로 구분합니다. 함수 색인 수는 앱과 라이브러리의 시작점 후보를 모두 포함합니다. 문자열과 정적 CALL은 실행된 행위가 아닌 **후보·능력 근거**입니다.

C/C++에는 Go의 `moduledata`, `allgs`, GC 타입·힙 표에 해당하는 공통 런타임 표가 없습니다. 따라서 이 버전은 전체 힙의 타입·생존 판정, 지역변수명 복원, 모든 스택 프레임의 CFI 되감기, 과거 호출 실행 증명, FD·소켓 상태 확인을 제공하지 않습니다. C++ vptr은 동적 심볼 또는 메모리에 남은 Itanium ABI RTTI를 역추적해 후보로 확인합니다. RTTI가 없거나 필요한 페이지가 누락되면 보류합니다. 별도 DWARF나 KernelDump는 현재 입력에 결합하지 않습니다.

`examples/`에는 DWARF 없이 빌드해 PodDump로 수집할 수 있는 무해한 C/C++ 표본 소스가 있습니다. 원본 Core와 분석 JSON은 저장소에 포함하지 않습니다.
