#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# ncmdump has no upstream test suite; its repo ships one real sample, test/test.ncm. This runs the
# CLI that build.sh built with the project's normal flags (cmake-build-test/ncmdump) on it and checks
# known answers: the exact decrypted+retagged FLAC bytes (golden sha256), the FLAC magic, the
# Vorbis comments FixMetadata writes, the CLI's status line, and the rejection of a non-.ncm file.
BIN="$SRC/cmake-build-test/ncmdump"
if [ ! -x "$BIN" ]; then
  echo "missing $BIN — run mayhem/build.sh first" >&2
  emit_ctrf "ncmdump-golden" 0 1 0
  exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ncmtest-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/out"
cp "$SRC/test/test.ncm" "$WORK/test.ncm"
printf 'hello, not an ncm file\n' > "$WORK/bad.ncm"

pass=0 fail=0
check() {  # check <name> <command...>
  local name="$1"; shift
  if "$@"; then echo "PASS $name"; pass=$((pass+1)); else echo "FAIL $name"; fail=$((fail+1)); fi
}

LOG="$WORK/run.log"
"$BIN" -o "$WORK/out" "$WORK/test.ncm" > "$LOG" 2>&1
OUT="$WORK/out/test.flac"
GOLDEN=52a8bc3630f0966d96db2c6b98ada2c636d641e966fcd354b9af119d499461ff

check "status line reports test.flac" grep -q "\[Done\].*-> '$OUT'" "$LOG"
check "output file created" test -s "$OUT"
check "output is FLAC" bash -c '[ "$(head -c 4 "$1" 2>/dev/null)" = fLaC ]' _ "$OUT"
check "output size 478070" bash -c '[ "$(stat -c %s "$1" 2>/dev/null)" = 478070 ]' _ "$OUT"
check "golden sha256" bash -c '[ "$(sha256sum < "$1" | cut -d" " -f1)" = "$2" ]' _ "$OUT" "$GOLDEN"
check "vorbis tags written" bash -c 'grep -aq "TITLE=" "$1" && grep -aq "ARTIST=" "$1" && grep -aq "ALBUM=" "$1"' _ "$OUT"
check "cover kept as image/jpeg" grep -aq "image/jpeg" "$OUT"

"$BIN" -o "$WORK/out" "$WORK/bad.ncm" > "$LOG" 2>&1
check "non-ncm file rejected" grep -q "Not netease protected file" "$LOG"
check "no output for rejected file" bash -c '! ls "$1"/bad.* >/dev/null 2>&1' _ "$WORK/out"

emit_ctrf "ncmdump-golden" "$pass" "$fail" 0
