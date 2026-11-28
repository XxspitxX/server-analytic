#!/bin/sh
# make fix — opens the fix plan for this machine (spec 003, US2/US3): one fix per root cause,
# with the exact steps; Apply (one fix at a time, with preview and typed confirmation).
# Optional argument: a FIX-ID to open its details directly.
SA_SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SA_SCRIPT_DIR/lib/common.sh"
repo_root

MAKE=${MAKE:-make}
OUT_DIR=${OUT_DIR:-server-analytic-out}
mkdir -p dist/logs

if ! ls "$OUT_DIR"/*/report.json >/dev/null 2>&1; then
  echo "No scan found yet: choose option 2 (Scan this machine) first."
  exit 0
fi
SA_DB_PUBKEY=$(tail -1 keys/sa-db.pub 2>/dev/null)
"$MAKE" --no-print-directory build SA_DB_PUBKEY="$SA_DB_PUBKEY" > dist/logs/fix-build.log 2>&1 ||
  die "the scanner could not be built" "Check dist/logs/fix-build.log"

# shellcheck disable=SC2086
bin/server-analytic fix $FIX_ID --output-dir "$OUT_DIR"
rc=$?
if [ "$SA_FROM_MENU" = 1 ] && [ "$rc" -le 3 ]; then exit 0; fi
exit $rc
