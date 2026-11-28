#!/bin/sh
# server-analytic: scans THIS machine (Linux / macOS).
#   sudo ./run.sh                 scan (read-only, no network); reports in ./reports/<host>-<date>/
#   sudo ./run.sh fix [FIX-ID]    open the fix plan; apply one fix at a time, with confirmation
#   sudo ./run.sh fix FIX-ID --steps   resolve one fix step by step
#   ./run.sh console              analysis console in your browser (WITHOUT sudo; asks sudo only to read reports)
DIR=$(cd "$(dirname "$0")" && pwd)
MODE=scan
if [ "$1" = fix ]; then MODE=fix; shift; fi
if [ "$1" = console ]; then MODE=console; shift; fi
export SA_LAUNCHER=run.sh
# ./run.sh fix --register-link | --unregister-link: enlace "Resolver" del reporte HTML para el
# usuario del escritorio. Se ejecuta SIN sudo.
LINKOP=""
case "$1" in --register-link|--unregister-link) LINKOP=$1 ;; esac

case "$(uname -s)" in
  Linux)  OS=linux ;;
  Darwin) OS=darwin ;;
  *) echo "Unsupported system: $(uname -s)"; exit 10 ;;
esac
case "$(uname -m)" in
  x86_64|amd64)         ARCH=amd64 ;;
  aarch64|arm64)        ARCH=arm64 ;;
  i386|i486|i586|i686)  ARCH=386 ;;
  armv7*|armv8l)        ARCH=arm ;;
  armv6*)               ARCH=armv6 ;;
  *) echo "Unsupported architecture: $(uname -m)"; exit 10 ;;
esac

[ "$MODE" = scan ] && echo "server-analytic: scanning this machine (read-only, no network)."

BIN="$DIR/bin/server-analytic_${OS}_${ARCH}"
if [ ! -f "$BIN" ]; then
  echo "No binary for ${OS}/${ARCH} in this package."; exit 11
fi
chmod +x "$BIN" 2>/dev/null

# ./run.sh console: local analysis console (loopback only). Runs as the desktop user.
if [ "$MODE" = console ]; then
  if [ "$(id -u)" = 0 ]; then
    echo "Run without sudo: the console runs as your desktop user and asks for sudo only to read the reports (./run.sh console)."; exit 10
  fi
  OUT="$DIR/reports"; DATA="$DIR/data"
  if [ ! -d "$OUT" ] && [ -d /tmp/server-analytic/reports ]; then OUT="/tmp/server-analytic/reports"; DATA="/tmp/server-analytic/data"; fi
  chmod +x "$DIR"/bin/server-analytic-console_* 2>/dev/null
  exec "$BIN" console --output-dir "$OUT" --data-dir "$DATA" "$@"
fi

if [ -n "$LINKOP" ]; then
  if [ "$(id -u)" = 0 ]; then
    echo "Run without sudo: the link is registered for your desktop user (./run.sh fix $LINKOP)."; exit 10
  fi
  exec "$BIN" fix "$LINKOP" --output-dir "$DIR/reports" --data-dir "$DIR/data"
fi

if [ "$(id -u)" != 0 ] && [ "$MODE" = scan ]; then
  echo "Not running as root/Administrator: some checks will be skipped. For a full scan: sudo ./run.sh"
  echo
fi

# If the package folder is not writable, reports go to /tmp.
OUT="$DIR/reports"; DATA="$DIR/data"
if ! mkdir -p "$OUT" "$DATA" 2>/dev/null || [ ! -w "$OUT" ]; then
  OUT="/tmp/server-analytic/reports"; DATA="/tmp/server-analytic/data"
  mkdir -p "$OUT" "$DATA"
  echo "This folder is not writable: reports will be saved to $OUT."
fi

if [ "$MODE" = fix ]; then
  exec "$BIN" fix "$@" --output-dir "$OUT" --data-dir "$DATA"
fi

"$BIN" scan --output-dir "$OUT" --data-dir "$DATA" "$@"
RC=$?
LAST=$(ls -dt "$OUT"/*/ 2>/dev/null | head -1)
echo
if [ -n "$LAST" ]; then
  echo "Done. Report: ${LAST}report.html"
  echo "For a fleet view, collect the 'reports' folder from every server."
  if [ -t 0 ] && [ -t 1 ]; then
    printf 'Open the fix plan now? [y/N] '
    read -r ans
    case "$ans" in
      y|Y|yes|YES) "$BIN" fix --output-dir "$OUT" --data-dir "$DATA" ;;
    esac
  fi
fi
exit $RC
