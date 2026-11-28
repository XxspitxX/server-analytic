#!/bin/sh
# make analyze — scans THIS machine in one step (spec 002, US2):
# build if needed → import the signed database (if any) → scan with live findings →
# English summary. Live findings and reports stay in Spanish (FR-014).
SA_SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SA_SCRIPT_DIR/lib/common.sh"
repo_root

MAKE=${MAKE:-make}
OUT_DIR=${OUT_DIR:-server-analytic-out}
mkdir -p dist/logs

SA_DB_PUBKEY=$(tail -1 keys/sa-db.pub 2>/dev/null)
echo "Preparing the scanner…"
"$MAKE" --no-print-directory build SA_DB_PUBKEY="$SA_DB_PUBKEY" > dist/logs/analyze-build.log 2>&1 ||
  die "the scanner could not be built" "Check dist/logs/analyze-build.log"

if [ -f dist/db/latest.sadb ] && [ -n "$SA_DB_PUBKEY" ]; then
  bin/server-analytic db import dist/db/latest.sadb > dist/logs/analyze-db.log 2>&1 ||
    echo "Warning: the vulnerability database could not be loaded (see dist/logs/analyze-db.log). Run option 1 to rebuild it."
else
  echo "No vulnerability database yet: run option 1 first. Scanning without CVE matching."
fi

if ! is_root; then
  echo "Not running as root: some checks will be skipped. For a full scan run: sudo ./bin/server-analytic scan"
fi
echo

# ARGS: optional extra flags (make analyze ARGS="--skip malware").
# spec 013 FR-016: incremental por defecto (reconcilia; lo resuelto no reaparece). Para un análisis
# desde cero: make analyze ARGS="--fresh".
bin/server-analytic scan --update --output-dir "$OUT_DIR" $ARGS
rc=$?

echo
"$GO" run ./internal/tools/scansummary "$OUT_DIR" 2>/dev/null ||
  echo "Scan finished without a report (exit code $rc). See the messages above."
# From the menu, findings (exit 1-4) are a normal result, not an error for make.
if [ "$SA_FROM_MENU" = 1 ] && [ "$rc" -le 4 ]; then exit 0; fi
exit $rc
