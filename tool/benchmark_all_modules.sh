#!/usr/bin/env bash

# Long-running paired experiment for the SnakeCharmer-style generator.
# One row is emitted only after both the baseline and diversity runs for a
# module finish, so the TSV is safe to tail while the benchmark is running.

set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage:
  tool/benchmark_all_modules.sh [python-version] [results-dir] [wall-seconds/module] [cpu] [snake-count]

The default is 30 seconds per mode/module, CPU 0, and one diversity app per
API.  The run is resumable: completed module rows are skipped and partial
module directories are preserved with a .partial timestamp suffix.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PY_VERSION="${1:-python3.7}"
RESULTS_DIR="${2:-/tmp/pyrtfuzz-all-modules}"
MODULE_WALL="${3:-30}"
CPU="${4:-0}"
SNAKE_COUNT="${5:-1}"

case "$PY_VERSION" in
    python3.7) SPEC_NAME="CPY_3.7.15_apispec.xml" ;;
    python3.8) SPEC_NAME="CPY_3.8.15_apispec.xml" ;;
    python3.9) SPEC_NAME="CPY_3.9.15_apispec.xml" ;;
    *) echo "unsupported Python version: $PY_VERSION" >&2; exit 2 ;;
esac
[[ "$MODULE_WALL" =~ ^[1-9][0-9]*$ ]] || { echo "wall must be positive" >&2; exit 2; }
[[ "$CPU" =~ ^[0-9]+$ ]] || { echo "cpu must be non-negative" >&2; exit 2; }
[[ "$SNAKE_COUNT" =~ ^[0-9]+$ ]] || { echo "snake-count must be non-negative" >&2; exit 2; }

SPEC_PATH="$ROOT_DIR/apispec/PySpec/$SPEC_NAME"
GENERATOR_DIR="$ROOT_DIR/apispec/PyGen"
PYTHONPATH_VALUE="$ROOT_DIR/fuzzwrapper:$GENERATOR_DIR${PYTHONPATH:+:$PYTHONPATH}"
if [[ -x "/root/anaconda3/bin/$PY_VERSION" ]]; then
    PYTHON_BIN="/root/anaconda3/bin/$PY_VERSION"
elif command -v "$PY_VERSION" >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v "$PY_VERSION")"
else
    echo "cannot find $PY_VERSION" >&2
    exit 2
fi

mkdir -p -- "$RESULTS_DIR"
RESULTS_DIR="$(cd -- "$RESULTS_DIR" && pwd)"
SUMMARY="$RESULTS_DIR/module-summary.tsv"
SNAKE_CANDIDATES="$RESULTS_DIR/snake-candidates.tsv"
if [[ ! -f "$SUMMARY" ]]; then
    printf 'module\tbase_pcs\tsnake_pcs\tdelta\tbase_apps\tsnake_apps\tbase_status\tsnake_status\tbase_total_pcs\tsnake_total_pcs\tbase_crashes\tsnake_crashes\n' > "$SUMMARY"
fi
if [[ ! -f "$SNAKE_CANDIDATES" ]]; then
    printf 'module\tmode\tmanifest\tvariant\tstatus\tsequence\tflow_kinds\tcoverage_lines\tcoverage_variation\tflow_used\texceptions\tselected\n' > "$SNAKE_CANDIDATES"
elif ! head -n 1 "$SNAKE_CANDIDATES" | grep -q $'\tflow_kinds\t'; then
    mv -- "$SNAKE_CANDIDATES" "$SNAKE_CANDIDATES.legacy.$(date +%Y%m%d-%H%M%S)"
    printf 'module\tmode\tmanifest\tvariant\tstatus\tsequence\tflow_kinds\tcoverage_lines\tcoverage_variation\tflow_used\texceptions\tselected\n' > "$SNAKE_CANDIDATES"
fi

mapfile -t MODULES < <(
    ASAN_OPTIONS=detect_leaks=0 PYTHONPATH="$PYTHONPATH_VALUE" \
    "$PYTHON_BIN" - "$SPEC_PATH" <<'PY'
import sys
from pygen import CodeGen

generator = CodeGen(sys.argv[1])
# The module runner accepts a package root and includes its submodules.  Use
# roots here to avoid running email, email.charset, email.header, ... multiple
# times while still covering every API in the spec.
for module in sorted({name.split('.', 1)[0] for name in generator.Core.ModuleList}):
    print(module)
PY
)

is_complete() {
    local module="$1"
    awk -F '\t' -v wanted="$module" 'NR > 1 && $1 == wanted && $7 != "" && $8 != "" { found=1 } END { exit(found ? 0 : 1) }' "$SUMMARY"
}

number_or_zero() {
    [[ "${1:-}" =~ ^[0-9]+$ ]] && echo "$1" || echo 0
}

run_mode() {
    local module="$1" mode="$2" count="$3"
    local module_slug="${module//[^A-Za-z0-9_.-]/_}"
    local mode_dir="$RESULTS_DIR/$module_slug/$mode"
    local log="$RESULTS_DIR/$module_slug/$mode.stdout"
    local done="$mode_dir/.done"
    local status=0

    if [[ -f "$done" ]]; then
        return 0
    fi
    # Keep an interrupted run in place.  The generated apps and libFuzzer
    # corpus are the checkpoint; rerunning the same mode continues from them.
    # A separate .partial copy would discard the only resumable corpus.
    mkdir -p -- "$mode_dir"
    # Generation can be much more expensive than fuzzing for large modules.
    # Do not let the module wall budget kill diversity generation before the
    # fuzzer starts.  The budget begins at the helper's explicit fuzz marker;
    # a separate five-minute guard prevents a broken generator from stalling
    # the whole campaign.
    local fuzz_pid fuzz_started=0 generation_deadline fuzz_deadline
    generation_deadline=$((SECONDS + 300))
    if [[ "$count" -gt 0 ]]; then
        setsid "$ROOT_DIR/tool/fuzz_module.sh" "$module" "$PY_VERSION" "$mode_dir" "$MODULE_WALL" "$CPU" \
            --global --snake-diversity "$count" --snake-probe >"$log" 2>&1 &
    else
        setsid "$ROOT_DIR/tool/fuzz_module.sh" "$module" "$PY_VERSION" "$mode_dir" "$MODULE_WALL" "$CPU" \
            --global >"$log" 2>&1 &
    fi
    fuzz_pid=$!
    while kill -0 "$fuzz_pid" 2>/dev/null; do
        if [[ "$fuzz_started" -eq 0 ]] && grep -aq '\[3/3\] Starting fuzzing:' "$log"; then
            fuzz_started=1
            fuzz_deadline=$((SECONDS + MODULE_WALL))
        fi
        if [[ "$fuzz_started" -eq 1 ]]; then
            if (( SECONDS >= fuzz_deadline )); then
                kill -TERM -- "-$fuzz_pid" 2>/dev/null || kill -TERM "$fuzz_pid" 2>/dev/null || true
                sleep 1
                kill -KILL -- "-$fuzz_pid" 2>/dev/null || true
                status=124
                break
            fi
        elif (( SECONDS >= generation_deadline )); then
            echo "[benchmark] $module/$mode generation exceeded 300s" >>"$log"
            kill -TERM -- "-$fuzz_pid" 2>/dev/null || kill -TERM "$fuzz_pid" 2>/dev/null || true
            sleep 1
            kill -KILL -- "-$fuzz_pid" 2>/dev/null || true
            status=124
            break
        fi
        sleep 1
    done
    wait "$fuzz_pid" 2>/dev/null || {
        local child_status=$?
        [[ "$status" -ne 0 ]] || status="$child_status"
    }
    printf '%s\n' "$status" > "$mode_dir/.status"
    # 124 is the intentional wall-time stop.  Any other non-zero status is
    # treated as interrupted/failed and remains resumable on the next run.
    if [[ "$status" -eq 0 || "$status" -eq 124 ]]; then
        touch "$done"
    else
        rm -f -- "$done"
    fi
}

capture_manifests() {
    local module="$1" mode="$2"
    local module_slug="${module//[^A-Za-z0-9_.-]/_}"
    local mode_dir="$RESULTS_DIR/$module_slug/$mode"
    [[ "$mode" == "snake" ]] || return 0
    while IFS= read -r manifest; do
        ASAN_OPTIONS=detect_leaks=0 "$PYTHON_BIN" - "$module" "$mode" "$manifest" "$SNAKE_CANDIDATES" <<'PY'
import json, os, sys
module, mode, manifest, output = sys.argv[1:]
try:
    data = json.load(open(manifest))
except (OSError, ValueError):
    raise SystemExit(0)
selected = set(data.get("selected_variants", []))
with open(output, "a") as out:
    for item in data.get("candidates", []):
        def compact(value):
            return json.dumps(value, sort_keys=True, separators=(",", ":"))
        out.write("\t".join([
            module, mode, manifest, str(item.get("variant", "")),
            str(item.get("status", "")), compact(item.get("sequence", [])),
            compact(item.get("flow_kinds", [])),
            str(item.get("coverage_lines", "")),
            str(item.get("coverage_variation", "")),
            compact(item.get("flow_used", [])),
            compact(item.get("observed_exceptions", [])),
            str(item.get("variant") in selected),
        ]) + "\n")
PY
    done < <(find "$mode_dir" -type f -name snake-manifest.json -print)
}

metric() {
    local module="$1" mode="$2" field="$3"
    local module_slug="${module//[^A-Za-z0-9_.-]/_}"
    local mode_dir="$RESULTS_DIR/$module_slug/$mode"
    local log="$RESULTS_DIR/$module_slug/$mode.stdout"
    local fuzz_log="$mode_dir/fuzz.log"
    case "$field" in
        pcs) grep -aoE 'coverage: [0-9]+/[0-9]+ PCs' "$log" 2>/dev/null | tail -n 1 | sed -n 's/.*coverage: \([0-9][0-9]*\)\/.*/\1/p' || true ;;
        total) grep -aoE 'Loaded [0-9]+ PC tables \(([0-9]+) PCs\)' "$fuzz_log" 2>/dev/null | tail -n 1 | sed -n 's/.*(\([0-9][0-9]*\) PCs).*/\1/p' || true ;;
        apps) find "$mode_dir" -mindepth 2 -type f -name '*.py' 2>/dev/null | wc -l | tr -d ' ' ;;
        crashes) find "$mode_dir" -type f -name 'crash-*' 2>/dev/null | wc -l | tr -d ' ' ;;
        status) cat "$mode_dir/.status" 2>/dev/null || true ;;
    esac
}

echo "[benchmark] modules=${#MODULES[@]} wall=${MODULE_WALL}s/module/mode snake_count=$SNAKE_COUNT snake_probe=1 results=$RESULTS_DIR"
for module in "${MODULES[@]}"; do
    if is_complete "$module"; then
        echo "[benchmark] skip completed $module"
        continue
    fi
    echo "[benchmark] $module: baseline"
    run_mode "$module" base 0
    echo "[benchmark] $module: SnakeCharmer diversity"
    run_mode "$module" snake "$SNAKE_COUNT"
    capture_manifests "$module" snake

    base_pcs="$(metric "$module" base pcs)"; snake_pcs="$(metric "$module" snake pcs)"
    base_pcs="$(number_or_zero "$base_pcs")"; snake_pcs="$(number_or_zero "$snake_pcs")"
    delta=$((snake_pcs - base_pcs))
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$module" "$base_pcs" "$snake_pcs" "$delta" \
        "$(metric "$module" base apps)" "$(metric "$module" snake apps)" \
        "$(metric "$module" base status)" "$(metric "$module" snake status)" \
        "$(metric "$module" base total)" "$(metric "$module" snake total)" \
        "$(metric "$module" base crashes)" "$(metric "$module" snake crashes)" >> "$SUMMARY"
    echo "[benchmark] $module done delta=$delta"
done
echo "[benchmark] complete; summary=$SUMMARY"
