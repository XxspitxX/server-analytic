#!/bin/sh
# Tests for scripts/package.sh with simulated stages (spec 002, T008).
# Runs in a temporary folder (SA_PKG_ROOT) so it never touches the real dist/ or keys/,
# even when executed inside a real `make package` (validation stage).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
PKG="$REPO/scripts/package.sh"
FAILS=0

fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ok() { echo "ok: $*"; }

new_root() {
  T=$(mktemp -d "${TMPDIR:-/tmp}/sa-pkg-test.XXXXXX")
  mkdir -p "$T/dist"
}

# run_pkg <expected-rc-var> : runs package.sh with all stages simulated (OK unless overridden).
run_pkg() {
  ( cd "$T" && env SA_PKG_ROOT="$T" VERSION=test GO="${FAKE_GO:-${GO:-go}}" \
      SA_STAGE_CMD_keys="${K:-true}" SA_STAGE_CMD_database="${D:-true}" \
      SA_STAGE_CMD_validate="${V:-true}" SA_STAGE_CMD_build="${B:-true}" \
      SA_STAGE_CMD_sign="${S:-true}" SA_STAGE_CMD_zip="${Z:-mkdir -p dist && echo new > dist/server-analytic-test.zip}" \
      sh "$PKG" ) >"$T/out.txt" 2>&1
  RC=$?
}

# Snapshot of the real repository dist/ (5b: must not change during the tests).
# dist/logs/validate.log is excluded: when this test runs inside a real `make package`, the
# outer validation stage is writing that file. Any other change means isolation failed.
snap() { [ -d "$REPO/dist" ] && find "$REPO/dist" -maxdepth 2 -newer "$STAMP" 2>/dev/null \
  | grep -v -e '/dist$' -e '/dist/logs$' -e '/dist/logs/validate.log$' || true; }
STAMP=$(mktemp "${TMPDIR:-/tmp}/sa-pkg-stamp.XXXXXX")

# 1 + 5: all OK → stage order, package ready, next step line.
new_root
K= D= V= B= S= Z= run_pkg
order=$(grep -o '^\[[1-6]/6\] [A-Za-z]*' "$T/out.txt" | tr '\n' ' ')
[ "$order" = "[1/6] Keys [2/6] Database [3/6] Validate [4/6] Build [5/6] Sign [6/6] Zip " ] \
  && ok "stage order" || fail "stage order: '$order'"
[ "$RC" = 0 ] && ok "exit 0 when everything passes" || fail "exit $RC (expected 0)"
grep -q '^Package ready: dist/server-analytic-test.zip' "$T/out.txt" && ok "package ready line" || fail "no 'Package ready' line"
grep -q '^On each server: unzip, then run' "$T/out.txt" && ok "next step line" || fail "no 'On each server' line"
for w in 'Error de' 'Listo' 'Paquete' 'servidor' 'AVISO'; do
  grep -q "$w" "$T/out.txt" && fail "Spanish text in output: $w"
done
rm -rf "$T"

# Go that writes nothing to files (snap launcher blocked by AppArmor): stop before any stage.
new_root
printf '#!/bin/sh\nexit 0\n' > "$T/fake-go" && chmod +x "$T/fake-go"
echo old > "$T/dist/server-analytic-test.zip"
FAKE_GO="$T/fake-go" K='touch keys-ran' D= V= B= S= Z='touch zipped' run_pkg
[ "$RC" = 1 ] && ok "exit 1 when Go writes nothing" || fail "exit $RC with a silent Go (expected 1)"
grep -q '^Go check \.* FAILED' "$T/out.txt" && ok "Go check marked FAILED" || fail "no 'Go check FAILED' line"
grep -q 'Action:' "$T/out.txt" && ok "Go check shows an Action" || fail "Go check without Action"
[ ! -e "$T/keys-ran" ] && [ ! -e "$T/zipped" ] && [ "$(cat "$T/dist/server-analytic-test.zip")" = old ] \
  && ok "no stage ran, zip unchanged" || fail "stages ran with a silent Go"
rm -rf "$T"

# 2 + 3: validate fails → later stages do not run, zip unchanged, Action shown, exit 1.
new_root
echo old > "$T/dist/server-analytic-test.zip"
cp "$T/dist/server-analytic-test.zip" "$T/prev.zip"
V='echo "simulated validation error"; exit 1' B='touch built' S='touch signed' Z='touch zipped' run_pkg
[ "$RC" = 1 ] && ok "exit 1 on failed validation" || fail "exit $RC (expected 1)"
grep -q '^\[3/6\] Validate .*FAILED' "$T/out.txt" && ok "validate marked FAILED" || fail "validate not FAILED"
grep -q 'Action:' "$T/out.txt" && ok "Action shown" || fail "no Action line"
grep -q 'simulated validation error' "$T/out.txt" && ok "log tail shown" || fail "log tail missing"
grep -q '^No package was created' "$T/out.txt" && ok "no package message" || fail "no 'No package was created'"
[ ! -e "$T/built" ] && [ ! -e "$T/signed" ] && [ ! -e "$T/zipped" ] && ok "build/sign/zip skipped" || fail "later stages ran"
grep -q '^\[4/6\]' "$T/out.txt" && fail "stage 4 printed after failure"
cmp -s "$T/dist/server-analytic-test.zip" "$T/prev.zip" && ok "previous zip unchanged" || fail "previous zip changed"
[ -z "$(find "$T/dist" -name '*.tmp')" ] && ok "no .tmp left" || fail ".tmp files left"
rm -rf "$T"

# 4: interruption (TERM; a non-interactive background shell ignores INT) → INTERRUPTED, 130, tmp cleaned.
new_root
# env execs sh, so $! is the package.sh shell itself.
env SA_PKG_ROOT="$T" VERSION=test SA_STAGE_CMD_keys=true SA_STAGE_CMD_database=true \
    SA_STAGE_CMD_validate=true SA_STAGE_CMD_sign=true SA_STAGE_CMD_zip=true \
    SA_STAGE_CMD_build='mkdir -p dist/server-analytic.tmp && : > dist/x.zip.tmp && sleep 2' \
    sh "$PKG" >"$T/out.txt" 2>&1 &
PID=$!
sleep 1
kill -TERM "$PID" 2>/dev/null
wait "$PID"; RC=$?
grep -q 'INTERRUPTED' "$T/out.txt" && ok "INTERRUPTED shown" || fail "no INTERRUPTED: $(cat "$T/out.txt")"
[ "$RC" = 130 ] && ok "exit 130 on interruption" || fail "exit $RC (expected 130)"
[ ! -e "$T/dist/server-analytic.tmp" ] && [ ! -e "$T/dist/x.zip.tmp" ] && ok "tmp cleaned" || fail "tmp not cleaned"
rm -rf "$T"

# 5b: the real repository dist/ was not touched.
changed=$(snap)
[ -z "$changed" ] && ok "real dist/ untouched" || fail "real dist/ changed: $changed"
rm -f "$STAMP"

[ "$FAILS" = 0 ] && { echo "PASS"; exit 0; }
echo "$FAILS failure(s)"; exit 1
