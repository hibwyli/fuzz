#!/usr/bin/env bash

set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage:
  tool/fuzz_module.sh [module] [python-version] [output-dir] [budget-seconds] [cpu] [api-filter] [--per-api] [--snake-diversity N] [--snake-probe] [--snake-test-root DIR]

Examples:
  tool/fuzz_module.sh ssl python3.7
  tool/fuzz_module.sh ssl python3.7 /tmp/ssl-run 30 0
  tool/fuzz_module.sh ssl python3.7 /tmp/alpn-run 30 0 ssl.SSLContext.set_alpn_protocols
  tool/fuzz_module.sh calendar python3.7 /tmp/calendar-per-api 30 0 --per-api
  tool/fuzz_module.sh calendar python3.7 /tmp/calendar-snake 10 0 --snake-diversity 2
  PYRTF_SNAKE_PROBE=1 tool/fuzz_module.sh calendar python3.7 /tmp/calendar-probed 10 0 --snake-diversity 2 --snake-probe

The budget is passed to each Level-2 API run. In this PyRTFuzz build it is a
"no new coverage" timeout: every new PC resets the timer, so wall-clock time
for one API can be longer than this value. With --per-api, each API is run in
a fresh process and its coverage is reported independently. The script keeps
running until you stop it or it detects a crash/uncaught sanitizer or Python
error.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE="${1:-ssl}"
PY_VERSION="${2:-python3.7}"
OUTPUT_DIR="${3:-}"
BUDGET="${4:-30}"
CPU="${5:-0}"

die() {
    echo "ERROR: $*" >&2
    exit 2
}

API_FILTER=""
MODE="global"
SNAKE_DIVERSITY=0
SNAKE_PROBE=0
SNAKE_TEST_ROOT="${PYRTF_SNAKE_TEST_ROOT:-}"
EXPECT_DIVERSITY=0
EXPECT_TEST_ROOT=0
for EXTRA in "${@:6}"; do
    if [[ "$EXPECT_DIVERSITY" -eq 1 ]]; then
        SNAKE_DIVERSITY="$EXTRA"
        EXPECT_DIVERSITY=0
        continue
    fi
    if [[ "$EXPECT_TEST_ROOT" -eq 1 ]]; then
        SNAKE_TEST_ROOT="$EXTRA"
        EXPECT_TEST_ROOT=0
        continue
    fi
    case "$EXTRA" in
        --per-api) MODE="per-api" ;;
        --global) MODE="global" ;;
        --snake-diversity) EXPECT_DIVERSITY=1 ;;
        --snake-diversity=*)
            SNAKE_DIVERSITY="${EXTRA#*=}"
            ;;
        --snake-probe) SNAKE_PROBE=1 ;;
        --snake-test-root) EXPECT_TEST_ROOT=1 ;;
        --snake-test-root=*) SNAKE_TEST_ROOT="${EXTRA#*=}" ;;
        "") ;;
        *)
            [[ -z "$API_FILTER" ]] || die "only one API filter is allowed"
            API_FILTER="$EXTRA"
            ;;
    esac
done
[[ "$EXPECT_DIVERSITY" -eq 0 ]] || die "--snake-diversity requires a non-negative integer"
[[ "$EXPECT_TEST_ROOT" -eq 0 ]] || die "--snake-test-root requires a directory"

if [[ "$SNAKE_DIVERSITY" =~ ^[0-9]+$ ]]; then
    :
else
    die "--snake-diversity must be a non-negative integer"
fi

[[ "$MODULE" =~ ^[A-Za-z_][A-Za-z0-9_.]*$ ]] || die "invalid module name: $MODULE"
[[ "$BUDGET" =~ ^[1-9][0-9]*$ ]] || die "budget must be a positive integer"
[[ "$CPU" =~ ^[0-9]+$ ]] || die "cpu must be a non-negative integer"
if [[ -n "$API_FILTER" ]]; then
    [[ "$API_FILTER" =~ ^[A-Za-z_][A-Za-z0-9_.]*$ ]] || die "invalid API filter: $API_FILTER"
fi

case "$PY_VERSION" in
    python3.7) SPEC_NAME="CPY_3.7.15_apispec.xml" ;;
    python3.8) SPEC_NAME="CPY_3.8.15_apispec.xml" ;;
    python3.9) SPEC_NAME="CPY_3.9.15_apispec.xml" ;;
    *) die "supported Python versions: python3.7, python3.8, python3.9" ;;
esac

if [[ -x "/root/anaconda3/bin/$PY_VERSION" ]]; then
    PYTHON_BIN="/root/anaconda3/bin/$PY_VERSION"
elif command -v "$PY_VERSION" >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v "$PY_VERSION")"
else
    die "cannot find $PY_VERSION"
fi

SPEC_PATH="$ROOT_DIR/apispec/PySpec/$SPEC_NAME"
[[ -f "$SPEC_PATH" ]] || die "missing API spec: $SPEC_PATH"

if [[ -z "$OUTPUT_DIR" ]]; then
    safe_module="${MODULE//./_}"
    OUTPUT_DIR="$(mktemp -d "/tmp/${safe_module}-fuzz.XXXXXX")"
else
    mkdir -p -- "$OUTPUT_DIR"
    if [[ -n "$(find "$OUTPUT_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
        die "output directory is not empty: $OUTPUT_DIR"
    fi
fi

OUTPUT_DIR="$(cd -- "$OUTPUT_DIR" && pwd)"
GENERATOR_DIR="$ROOT_DIR/apispec/PyGen"
PYTHONPATH_VALUE="$ROOT_DIR/fuzzwrapper:$GENERATOR_DIR${PYTHONPATH:+:$PYTHONPATH}"

echo "[1/3] Generating apps for module $MODULE with $PY_VERSION"
ASAN_OPTIONS=detect_leaks=0 \
PYRTF_SNAKE_PROBE="$SNAKE_PROBE" \
PYRTF_SNAKE_TEST_ROOT="$SNAKE_TEST_ROOT" \
PYTHONPATH="$PYTHONPATH_VALUE" \
"$PYTHON_BIN" - "$SPEC_PATH" "$MODULE" "$OUTPUT_DIR" "$API_FILTER" "$SNAKE_DIVERSITY" <<'PY'
import os
import sys

from pygen import CodeGen
from pygen.snake_diversity import SnakeDiversityGenerator

spec_path, module, output_dir, api_filter, diversity_count = sys.argv[1:]
diversity_count = int(diversity_count)
os.chdir(output_dir)
generator = CodeGen(spec_path)
diversity = SnakeDiversityGenerator(generator.Core, module) if diversity_count else None
prefix = module + "."
if api_filter:
    api_paths = [api_path for api_path in generator.Core.ApiList
                 if api_path == api_filter and api_path.startswith(prefix)]
else:
    api_paths = [api_path for api_path in generator.Core.ApiList
                 if api_path.startswith(prefix)]

if not api_paths:
    raise SystemExit(f"no APIs found for module {module!r}")

for api_path in api_paths:
    api_info = generator.Core.ApiList[api_path]
    api_dir = os.path.join(output_dir, api_path)
    os.makedirs(api_dir, mode=0o755, exist_ok=True)
    api_file = os.path.join(
        api_dir, "1#" + api_path.replace(".", "#") + ".py"
    )
    generator.GenPy(api_path, 1, api_file, api_info.Class is not None)
    if diversity is not None:
        diversity.generate_variants(api_path, api_dir, diversity_count)

extra = len(api_paths) * diversity_count
print(f"Generated {len(api_paths)} base apps and {extra} SnakeCharmer diversity apps")
PY

ln -sfn -- "$SPEC_PATH" "$OUTPUT_DIR/apispec.xml"
# These flags stop FuzzEntry from generating the complete standard-library
# corpus and keep the run restricted to the apps created above.
touch "$OUTPUT_DIR/initial_done" "$OUTPUT_DIR/CalbrateDone"

if [[ "$MODE" == "per-api" ]]; then
    API_ROOT="$OUTPUT_DIR/per-api"
    mkdir -p -- "$API_ROOT"
    SUMMARY_FILE="$API_ROOT/coverage.tsv"
    printf 'api\tpcs_reached\tstatus\tcrash\tlog\n' > "$SUMMARY_FILE"
    # One isolated process represents one API directory.  When diversity is
    # enabled that directory contains the original app plus its generated
    # sequence variants; they are fuzzed together so the reported row remains
    # an API-level result rather than one row per variant file.
    mapfile -t API_DIRS < <(find "$OUTPUT_DIR" -mindepth 2 -maxdepth 2 -type f -name '*.py' -printf '%h\n' | sort -u)
    [[ "${#API_DIRS[@]}" -gt 0 ]] || die "no generated API apps found"

    echo "[2/3] Generated $(find "$OUTPUT_DIR" -mindepth 2 -type f -name '*.py' | wc -l) apps in $OUTPUT_DIR"
    echo "[3/3] Starting isolated per-API fuzzing: $BUDGET seconds/API; CPU $CPU"
    echo "      Per-API logs: $API_ROOT/<api>/fuzz.log"
    echo "      Press Ctrl-C to stop"

    PER_API_PID=""
    stop_per_api() {
        if [[ -n "${PER_API_PID:-}" ]] && kill -0 "$PER_API_PID" 2>/dev/null; then
            kill -TERM -- "-$PER_API_PID" 2>/dev/null || kill -TERM "$PER_API_PID" 2>/dev/null || true
            sleep 1
            kill -KILL -- "-$PER_API_PID" 2>/dev/null || true
        fi
    }
    trap 'stop_per_api; exit 130' INT TERM

    API_INDEX=0
    for API_DIR in "${API_DIRS[@]}"; do
        API_INDEX=$((API_INDEX + 1))
        API_NAME="${API_DIR#"$OUTPUT_DIR"/}"
        SAFE_API="${API_NAME//[^A-Za-z0-9_.-]/_}"
        RUN_DIR="$API_ROOT/$SAFE_API"
        mkdir -p -- "$RUN_DIR"
        # FuzzEntry calls GetInitialSeeds/Calibrate on the directory passed via
        # -pyscript.  The API directory already contains the generated app;
        # mark it initialized so the generator does not populate it with the
        # complete standard-library corpus again.
        touch "$API_DIR/initial_done" "$API_DIR/CalbrateDone"
        ln -sfn -- "$SPEC_PATH" "$RUN_DIR/apispec.xml"
        touch "$RUN_DIR/initial_done" "$RUN_DIR/CalbrateDone"
        API_LOG="$RUN_DIR/fuzz.log"
        : > "$API_LOG"

        echo "[per-api] [$API_INDEX/${#API_DIRS[@]}] $API_NAME"
        ORIGINAL_DIR="$PWD"
        cd -- "$RUN_DIR"
        setsid env \
            ASAN_OPTIONS=detect_leaks=0 \
            PYTHONPATH="$PYTHONPATH_VALUE" \
            "$PYTHON_BIN" -u - "$API_DIR" "$BUDGET" "$CPU" >"$API_LOG" 2>&1 <<'PY' &
import sys

from fuzzwrap.fuzzentry import FuzzEntry

api_dir, budget, cpu = sys.argv[1:]
sys.argv = [
    "pyrtfuzz-one-api",
    f"-pyscript={api_dir}",
    f"-max_total_time={budget}",
    # FuzzEntry's Level-1 loop is intentionally infinite in this PyRTFuzz
    # build.  The shell monitor stops the process after this API's first
    # Level-1 cycle; do not use -atheris_runs because it exits Level-2 before
    # RunOneScript can emit its per-API Cov change line.
]
FuzzEntry(int(cpu), False, None)
PY
        PER_API_PID=$!
        cd -- "$ORIGINAL_DIR"

        API_CRASH=""
        API_STOPPED=0
        API_COV_LINE=""
        API_DELTA=""
        API_AFTER=""
        START_COUNT=0
        LAST_PER_COV=""
        while kill -0 "$PER_API_PID" 2>/dev/null; do
            # One generated directory contains one API.  Wait until its
            # first Level-1 run has returned (the next "start fuzzing" line),
            # then stop this isolated process before it begins another cycle.
            START_COUNT="$(grep -ac '### \[Level-1\] start fuzzing' "$API_LOG" 2>/dev/null || true)"
            API_COV_LINE="$(grep -aE 'Level-1.*Cov change:' "$API_LOG" 2>/dev/null | tail -n 1 || true)"
            if [[ "$START_COUNT" -ge 2 && -n "$API_COV_LINE" ]]; then
                API_DELTA="$(sed -n 's/.*Cov change: \([0-9][0-9]*\), \[[0-9][0-9]* -> \([0-9][0-9]*\)\].*/\1/p' <<< "$API_COV_LINE" || true)"
                API_AFTER="$(sed -n 's/.*Cov change: [0-9][0-9]*, \[[0-9][0-9]* -> \([0-9][0-9]*\)\].*/\1/p' <<< "$API_COV_LINE" || true)"
                echo "[per-api] API cycle complete: ${API_NAME}; stopping isolated process"
                API_STOPPED=1
                sleep 1
                stop_per_api
                break
            fi

            CRASH_FILE="$(find "$RUN_DIR" -maxdepth 1 -type f -name 'crash-*' -print -quit)"
            if [[ -n "$CRASH_FILE" && -z "$API_CRASH" ]]; then
                API_CRASH="$CRASH_FILE"
                echo "[per-api] crash artifact: $API_CRASH"
                # Let libFuzzer flush its final diagnostics before stopping it.
                for WAIT_SEC in 1 2 3 4 5 6 7 8; do
                    kill -0 "$PER_API_PID" 2>/dev/null || break
                    sleep 1
                done
                if kill -0 "$PER_API_PID" 2>/dev/null; then
                    stop_per_api
                fi
                API_STOPPED=1
                break
            fi
            sleep 2
        done

        API_STATUS=0
        wait "$PER_API_PID" || API_STATUS=$?
        if [[ "$API_STOPPED" -eq 1 ]]; then
            API_STATUS=0
        fi
        PER_API_PID=""
        BASE_COV="$(grep -aoE 'INITED cov: [0-9]+' "$API_LOG" 2>/dev/null | tail -n 1 | awk '{print $3}' || true)"
        FINAL_COV="$(grep -aoE 'cov: [0-9]+' "$API_LOG" 2>/dev/null | tail -n 1 | awk '{print $2}' || true)"
        # Prefer the post-cycle value from RunOneScript.  The monitor may have
        # already seen the next cycle's INITED line when it terminates the
        # isolated process.
        if [[ -n "$API_AFTER" ]]; then
            FINAL_COV="$API_AFTER"
        fi
        if [[ -n "$FINAL_COV" ]]; then
            echo "[per-api] RESULT $API_NAME: ${FINAL_COV} PCs reached (status=${API_STATUS})"
            printf '%s\t%s\t%s\t%s\t%s\n' \
                "$API_NAME" "$FINAL_COV" "$API_STATUS" \
                "${API_CRASH:-}" "$API_LOG" >> "$SUMMARY_FILE"
        else
            echo "[per-api] RESULT $API_NAME: coverage unavailable (status=${API_STATUS})"
            printf '%s\t?\t%s\t%s\t%s\n' \
                "$API_NAME" "$API_STATUS" "${API_CRASH:-}" "$API_LOG" >> "$SUMMARY_FILE"
        fi
        if [[ -n "$API_CRASH" ]]; then
            echo "[per-api] evidence: $API_CRASH"
        fi
    done
    trap - INT TERM
    echo "Per-API summary: $SUMMARY_FILE"
    echo "Per-API coverage logs and artifacts are under: $API_ROOT"
    exit 0
fi

APP_COUNT="$(find "$OUTPUT_DIR" -mindepth 2 -type f -name '*.py' | wc -l)"
RUN_LOG="$OUTPUT_DIR/fuzz.log"
: > "$RUN_LOG"

echo "[2/3] Generated $APP_COUNT apps in $OUTPUT_DIR"
echo "[3/3] Starting fuzzing: $BUDGET seconds per API; CPU $CPU"
echo "      Log: $RUN_LOG"
echo "      Press Ctrl-C to stop"

ORIGINAL_DIR="$PWD"
cd -- "$OUTPUT_DIR"
setsid env \
    ASAN_OPTIONS=detect_leaks=0 \
    PYTHONPATH="$PYTHONPATH_VALUE" \
    "$PYTHON_BIN" -u -m fuzzloop \
    "-pyscript=$OUTPUT_DIR" \
    "-cpu=$CPU" \
    -nopy \
    -disorder=0 \
    "-lv2budget=$BUDGET" >"$RUN_LOG" 2>&1 &
FUZZ_PID=$!
cd -- "$ORIGINAL_DIR"

stop_fuzzer() {
    if kill -0 "$FUZZ_PID" 2>/dev/null; then
        kill -TERM -- "-$FUZZ_PID" 2>/dev/null || kill -TERM "$FUZZ_PID" 2>/dev/null || true
        sleep 1
        kill -KILL -- "-$FUZZ_PID" 2>/dev/null || true
    fi
}

trap 'stop_fuzzer; exit 130' INT TERM

FOUND=0
LAST_APP=""
LAST_COV=""
LAST_TOTAL_PC=""
LAST_API_COV_LINE=""
while kill -0 "$FUZZ_PID" 2>/dev/null; do
    CURRENT_APP="$(head -n 1 "$OUTPUT_DIR/CURRENT-level-fuzzing.log" 2>/dev/null || true)"
    if [[ -n "$CURRENT_APP" && "$CURRENT_APP" != "$LAST_APP" ]]; then
        echo "[monitor] current app: $CURRENT_APP"
        LAST_APP="$CURRENT_APP"
    fi

    # libFuzzer reports cov as observed PCs. The startup line reports the
    # total instrumented PCs, which gives us a useful runtime PC-coverage
    # percentage. This is not source-line coverage and is not ssl-only
    # coverage; it is the coverage universe loaded by the current process.
    TOTAL_PC="$(sed -n 's/.*Loaded .* PC tables (\([0-9][0-9]*\) PCs).*/\1/p' "$RUN_LOG" 2>/dev/null | tail -n 1 || true)"
    CURRENT_COV="$(grep -oE 'cov: [0-9]+' "$RUN_LOG" 2>/dev/null | tail -n 1 | awk '{print $2}' || true)"
    if [[ -n "$CURRENT_COV" && ( "$CURRENT_COV" != "$LAST_COV" || "$TOTAL_PC" != "$LAST_TOTAL_PC" ) ]]; then
        if [[ -n "$TOTAL_PC" && "$TOTAL_PC" -gt 0 ]]; then
            COVERAGE_PERCENT="$(awk -v covered="$CURRENT_COV" -v total="$TOTAL_PC" 'BEGIN { printf "%.2f", (covered / total) * 100 }')"
            echo "[monitor] coverage: ${CURRENT_COV}/${TOTAL_PC} PCs (${COVERAGE_PERCENT}%)"
        else
            echo "[monitor] coverage: ${CURRENT_COV} PCs (total instrumented PCs not ready)"
        fi
        LAST_COV="$CURRENT_COV"
        LAST_TOTAL_PC="$TOTAL_PC"
    fi

    # Level-1 prints the incremental PCs contributed by each generated app.
    # This is the useful per-API number; it is incremental because APIs share
    # runtime code and therefore cannot be added as independent totals.
    API_COV_LINE="$(grep -aE 'Level-1.*Cov change:' "$RUN_LOG" 2>/dev/null | tail -n 1 || true)"
    if [[ -n "$API_COV_LINE" && "$API_COV_LINE" != "$LAST_API_COV_LINE" ]]; then
        API_PATH="$(sed -n 's/.*on script(\(.*\)), Cov change:.*/\1/p' <<< "$API_COV_LINE" || true)"
        API_DELTA="$(sed -n 's/.*Cov change: \([0-9][0-9]*\), \[[0-9][0-9]* -> \([0-9][0-9]*\)\].*/\1/p' <<< "$API_COV_LINE" || true)"
        API_AFTER="$(sed -n 's/.*Cov change: [0-9][0-9]*, \[[0-9][0-9]* -> \([0-9][0-9]*\)\].*/\1/p' <<< "$API_COV_LINE" || true)"
        if [[ -n "$API_DELTA" && -n "$TOTAL_PC" && "$TOTAL_PC" -gt 0 ]]; then
            API_PERCENT="$(awk -v covered="$API_DELTA" -v total="$TOTAL_PC" 'BEGIN { printf "%.2f", (covered / total) * 100 }')"
            echo "[monitor] API coverage: +${API_DELTA} PCs (${API_PERCENT}% of runtime PCs), global=${API_AFTER}"
        else
            echo "[monitor] API coverage: +${API_DELTA:-?} PCs, global=${API_AFTER:-?}"
        fi
        echo "[monitor] API completed: ${API_PATH:-unknown}"
        LAST_API_COV_LINE="$API_COV_LINE"
    fi

    CRASH_FILE="$(find "$OUTPUT_DIR" -maxdepth 1 -type f -name 'crash-*' -print -quit)"
    if [[ -n "$CRASH_FILE" ]]; then
        echo "[monitor] crash artifact found: $CRASH_FILE"
        FOUND=1
        break
    fi

    if grep -Eq 'MemoryError|AddressSanitizer|UndefinedBehaviorSanitizer|Segmentation fault|ABORTING|Uncaught Python exception' "$RUN_LOG"; then
        echo "[monitor] uncaught error found in $RUN_LOG"
        FOUND=1
        break
    fi
    sleep 2
done

if [[ "$FOUND" -eq 1 ]]; then
    stop_fuzzer
    wait "$FUZZ_PID" 2>/dev/null || true
    echo
    echo "Bug evidence:"
    find "$OUTPUT_DIR" -maxdepth 1 -type f \( -name 'crash-*' -o -name 'slow-unit-*' \) -print
    tail -n 80 "$RUN_LOG"
    exit 0
fi

FUZZ_STATUS=0
wait "$FUZZ_PID" || FUZZ_STATUS=$?
echo "fuzzloop exited with status $FUZZ_STATUS"
tail -n 40 "$RUN_LOG"
exit "$FUZZ_STATUS"
