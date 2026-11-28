#!/bin/sh
# make package — builds the signed, validated server package in one step (spec 002).
#
# Stages (fixed order, research R2): keys → database → validate → build → sign → zip.
# Each stage writes the full tool output to dist/logs/<stage>.log; the screen only shows one
# line per stage, in English (FR-013). A FAILED stage stops everything and the previous zip
# stays untouched (FR-003). Tests replace a stage with SA_STAGE_CMD_<stage> and run in a
# temporary folder with SA_PKG_ROOT (tests/package/package_test.sh).
SA_SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SA_SCRIPT_DIR/lib/common.sh"
repo_root
gobin_path

MAKE=${MAKE:-make}
DB_SOURCES=${DB_SOURCES:-all}
DB_MAX_AGE_DAYS=${DB_MAX_AGE_DAYS:-7}
if [ -z "$VERSION" ]; then VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev); fi
export GO VERSION

ZIP_FINAL="dist/server-analytic-$VERSION.zip"
STAGING="dist/server-analytic.tmp"
KEYS_CREATED=0     # any key created (summary notice)
DB_KEY_CREATED=0   # keys/sa-db created: the old database cannot be verified any more
CUR_STAGE=""
CUR_START=0
mkdir -p dist/logs dist/.state dist/.work

# ---------------------------------------------------------------- output helpers

# Duraciones por etapa de la corrida anterior: permiten mostrar "cuánto falta" (ETA) en la línea en
# vivo. La primera corrida no tiene estimado (solo transcurrido); las siguientes sí.
DUR_FILE="dist/.state/durations"
prev_dur() { [ -f "$DUR_FILE" ] && sed -n "s/^$1=//p" "$DUR_FILE" | head -1; }
save_dur() {
  tmp="$DUR_FILE.tmp.$$"
  { [ -f "$DUR_FILE" ] && grep -v "^$1=" "$DUR_FILE"; echo "$1=$2"; } >"$tmp" 2>/dev/null &&
    mv "$tmp" "$DUR_FILE" 2>/dev/null || rm -f "$tmp" 2>/dev/null
}

stage_label() { # stage_label <n> <Name> → "[n/6] Name ........"
  _l="[$1/6] $2 "
  while [ ${#_l} -lt 20 ]; do _l="$_l."; done
  LABEL=$_l
  printf '%s ' "$_l"
}

# Live indicator (spec 003, FR-005): only on a terminal, rewrites the current stage line every
# second with its elapsed time. Without a terminal (logs, tests) nothing changes.
TICK_PID=""
tick_start() {
  [ -t 1 ] || return 0
  ( while :; do
      sleep 1
      el=$(( $(date +%s) - CUR_START ))
      if [ -n "$CUR_ETA" ] && [ "$CUR_ETA" -gt 0 ] 2>/dev/null; then
        rem=$(( CUR_ETA - el ))
        if [ "$rem" -gt 0 ]; then
          printf '\r\033[K%s running %s · ~%s restante ' "$LABEL" "$(fmt_duration $el)" "$(fmt_duration $rem)"
        else
          printf '\r\033[K%s running %s · casi listo ' "$LABEL" "$(fmt_duration $el)"
        fi
      else
        printf '\r\033[K%s running %s ' "$LABEL" "$(fmt_duration $el)"
      fi
    done ) &
  TICK_PID=$!
}
tick_stop() {
  [ -n "$TICK_PID" ] || return 0
  kill "$TICK_PID" 2>/dev/null
  wait "$TICK_PID" 2>/dev/null
  TICK_PID=""
  printf '\r\033[K%s ' "$LABEL"
}

finish_line() { # finish_line <STATUS> <seconds> <note>
  printf '%-8s (%s) %s\n' "$1" "$(fmt_duration "$2")" "$3"
}

cleanup_tmp() {
  rm -rf "$STAGING"
  rm -f dist/*.zip.tmp dist/db/latest.new.sadb
}

on_interrupt() {
  trap - INT TERM
  tick_stop
  cleanup_tmp
  if [ -n "$CUR_STAGE" ]; then finish_line INTERRUPTED $(( $(date +%s) - CUR_START )) ""; fi
  echo
  echo "Interrupted. No package was created. The previous package (if any) is unchanged."
  exit 130
}
trap on_interrupt INT TERM

# run_stage <n> <id> <Name>: runs stage_<id> (or $SA_STAGE_CMD_<id>) with its output in the log.
# The stage function sets STATUS (OK|WARN|SKIPPED), NOTE and, on failure, ACTION.
run_stage() {
  n=$1; id=$2; name=$3
  LOG="dist/logs/$id.log"
  STATUS=OK; NOTE=""; ACTION=""
  CUR_STAGE=$id; CUR_START=$(date +%s)
  CUR_ETA=$(prev_dur "$id") # estimado de la corrida anterior (vacío la primera vez)
  stage_label "$n" "$name"
  tick_start
  eval "sim=\${SA_STAGE_CMD_$id:-}"
  if [ -n "$sim" ]; then
    sh -c "$sim" >"$LOG" 2>&1
    rc=$?
    [ $rc -ne 0 ] && { NOTE="simulated failure"; ACTION="(test) simulated stage failed."; }
  else
    "stage_$id" >"$LOG" 2>&1
    rc=$?
  fi
  tick_stop
  dur=$(( $(date +%s) - CUR_START ))
  CUR_STAGE=""; CUR_ETA=""
  [ $rc -eq 0 ] && save_dur "$id" "$dur" # recuerda la duración para el ETA de la próxima corrida
  if [ $rc -ne 0 ]; then
    finish_line FAILED "$dur" ""
    [ -n "$NOTE" ] && echo "      $NOTE"
    echo "      Action: ${ACTION:-Check $LOG, fix the error, then choose option 1 again.}"
    echo "      --- last 20 lines of $LOG ---"
    tail -n 20 "$LOG" | sed 's/^/      /'
    cleanup_tmp
    echo
    echo "No package was created. The previous package (if any) is unchanged."
    exit 1
  fi
  finish_line "$STATUS" "$dur" "$NOTE"
}

fail() { NOTE=$1; ACTION=$2; return 1; }

# ---------------------------------------------------------------- stage: keys (R10)

stage_keys() {
  mkdir -p bin keys
  CGO_ENABLED=0 "$GO" build -trimpath -o bin/server-analytic-db ./cmd/server-analytic-db ||
    { fail "cannot build server-analytic-db" "Check $LOG (Go toolchain problem)."; return 1; }
  created=""
  for k in sa-db sa-release; do
    if [ ! -f "keys/$k.key" ]; then
      bin/server-analytic-db keygen --out "keys/$k" ||
        { fail "cannot create keys/$k" "Check $LOG."; return 1; }
      created="$created $k"
      [ "$k" = sa-db ] && DB_KEY_CREATED=1
    elif [ ! -f "keys/$k.pub" ]; then
      fail "keys/$k.pub is missing" "Restore keys/$k.pub from your backup. Do not delete $k.key."
      return 1
    fi
  done
  if [ -n "$created" ]; then KEYS_CREATED=1; NOTE="created:$created"; else NOTE="reused"; fi
  return 0
}

# ---------------------------------------------------------------- stage: database (R2, R3)

stage_database() {
  db=dist/db/latest.sadb
  mkdir -p dist/db
  age=""
  need=1
  if [ -f "$db" ]; then
    age=$(( ( $(date +%s) - $(file_mtime "$db") ) / 86400 ))
    [ "$age" -lt "$DB_MAX_AGE_DAYS" ] && need=0
    # New keys cannot verify a database signed with the old key: rebuild it.
    [ "$DB_KEY_CREATED" = 1 ] && need=1
  fi
  rebuilt=0
  if [ $need = 1 ]; then
    rm -f dist/db/latest.new.sadb
    if bin/server-analytic-db build --sources "$DB_SOURCES" --out dist/db/latest.new.sadb --key keys/sa-db.key --abusech-key "${ABUSECH_KEY:-${ABUSECH_AUTH_KEY:-}}"; then
      mv dist/db/latest.new.sadb "$db"
      rebuilt=1
    else
      rm -f dist/db/latest.new.sadb
      if [ -f "$db" ] && [ "$DB_KEY_CREATED" != 1 ]; then
        STATUS=WARN; NOTE="rebuild failed, using previous database ($age days old)"
      else
        fail "no vulnerability database could be built" "Connect this machine to the internet and choose option 1 again."
        return 1
      fi
    fi
  fi
  if [ $rebuilt = 1 ]; then
    missing=$(sed -n 's/^.*SIN estas fuentes: //p' "$LOG" | tail -1)
    if [ -n "$missing" ]; then
      k=$(echo "$missing" | tr ',' '\n' | grep -c .)
      if [ "$k" = 1 ]; then w=source; else w=sources; fi
      STATUS=WARN; NOTE="$k $w unavailable: $missing"
    else
      NOTE="rebuilt"
    fi
  elif [ "$STATUS" = OK ]; then
    NOTE="reused ($age days old)"
  fi

  # Scanner binary with the public key, then import into a private data folder so the rest of
  # the package stages can read the database (it carries the CISA KEV list, constitution VII).
  "$MAKE" --no-print-directory build SA_DB_PUBKEY="$SA_DB_PUBKEY" ||
    { fail "cannot build the scanner" "Check $LOG."; return 1; }
  bin/server-analytic --data-dir dist/.work/data db import "$db" ||
    { fail "the database signature does not match keys/sa-db.pub" \
        "Delete dist/db/latest.sadb and choose option 1 again (it will be rebuilt)."; return 1; }
  return 0
}

# ---------------------------------------------------------------- stage: validate (R4, R6)

source_hash() {
  {
    find . \( -path ./dist -o -path ./bin -o -path ./.git -o -path ./server-analytic-out \
              -o -path ./server-analytic-data \) -prune -o \
         -type f \( -name '*.go' -o -name go.mod -o -name go.sum \) -print
    find schemas internal/rules testdata tests package scripts -type f ! -name 'govulncheck.*'
    echo ./Makefile
  } | LC_ALL=C sort -u | while IFS= read -r f; do
    printf '%s ' "$f"; sha256_stdin < "$f"
  done
  "$GO" version
  have staticcheck && staticcheck -version
  have golangci-lint && golangci-lint version
}

# stage_validate — validación LIGERA por defecto (decisión 2026-11-26): tests unitarios + cero red
# (constitución I) + checks estáticos baratos (go vet, outfscheck) + govulncheck. La validación
# COMPLETA (golangci estricto + integración en contenedores) solo con SA_PKG_FULL_VALIDATION=1,
# para un release real. El .zip es idéntico en ambos casos; cambia solo cuánto se verifica antes.
stage_validate() {
  full=0; [ "${SA_PKG_FULL_VALIDATION:-0}" = 1 ] && full=1
  need="govulncheck cyclonedx-gomod"
  [ $full = 1 ] && need="$need staticcheck golangci-lint"
  missing=""
  for t in $need; do have "$t" || missing="$missing $t"; done
  if [ -n "$missing" ]; then
    echo "== installing missing tools:$missing"
    "$MAKE" --no-print-directory tools
    still=""
    for t in $missing; do have "$t" || still="$still $t"; done
    [ -n "$still" ] && { fail "cannot install:$still" "Install it manually: make tools  (needs internet)"; return 1; }
  fi

  hash=$(source_hash 2>&1 | sha256_stdin)
  old_hash=""
  [ -f dist/.state/validated ] && read -r old_hash _ < dist/.state/validated
  reuse=0
  [ "$FORCE_VALIDATE" != 1 ] && [ $full = 0 ] && [ "$hash" = "$old_hash" ] && reuse=1
  notes="ligera"; [ $full = 1 ] && notes="completa"

  if [ $reuse = 0 ]; then
    echo "== make test";          "$MAKE" --no-print-directory test ||
      { fail "unit tests failed" "Fix the error shown above (details in $LOG), then choose option 1 again."; return 1; }
    echo "== go vet + outfscheck"; "$GO" vet ./... && "$GO" run ./internal/tools/outfscheck/cmd/outfscheck ./... ||
      { fail "static checks failed (vet/outfscheck)" "Fix the error shown above (details in $LOG), then choose option 1 again."; return 1; }
    echo "== make verify-nonet";  "$MAKE" --no-print-directory verify-nonet ||
      { fail "network code found in the scanner (Principle I)" "Fix the error shown above (details in $LOG), then choose option 1 again."; return 1; }
    if [ $full = 1 ]; then
      echo "== make lint (estricto)"; "$MAKE" --no-print-directory lint LINT_STRICT=1 ||
        { fail "static analysis failed" "Fix the error shown above (details in $LOG), then choose option 1 again."; return 1; }
    fi
  else
    notes="ligera (fuentes sin cambios)"
  fi

  # Siempre: aparecen vulnerabilidades sin cambios de código.
  echo "== make vuln-check";     "$MAKE" --no-print-directory vuln-check ||
    { fail "known vulnerabilities in the code or its dependencies" "Update the affected dependency shown above (go get <module>@latest), then choose option 1 again."; return 1; }

  # Integración en contenedores: solo en validación completa (es lo caro).
  if [ $full = 1 ]; then
    rt=""
    if docker info >/dev/null 2>&1; then rt=docker; elif podman info >/dev/null 2>&1; then rt=podman; fi
    if [ -z "$rt" ]; then
      notes="${notes}; integración omitida: sin runtime de contenedores"
    else
      idistros="${SA_DISTROS:-debian,rocky,alpine,arch}"
      echo "== make test-integration RUNTIME=$rt (distros: $idistros)"
      SA_DISTROS="$idistros" "$MAKE" --no-print-directory test-integration RUNTIME="$rt" ||
        { fail "integration tests failed" "Fix the error shown above (details in $LOG), then choose option 1 again."; return 1; }
    fi
  fi

  echo "$hash $(date -u +%Y-%m-%dT%H:%M:%SZ)" > dist/.state/validated
  NOTE=$notes
  return 0
}

# ---------------------------------------------------------------- stage: build

stage_build() {
  mkdir -p dist/bin
  "$MAKE" --no-print-directory build-all SA_DB_PUBKEY="$SA_DB_PUBKEY" ||
    { fail "cross-compilation failed" "Check $LOG; usually a missing Go toolchain."; return 1; }
  n_main=$(ls dist/bin/server-analytic_* 2>/dev/null | wc -l | tr -d ' ')
  n_con=$(ls dist/bin/server-analytic-console_* 2>/dev/null | wc -l | tr -d ' ')
  if [ "$n_main" -lt 10 ] || [ "$n_con" -lt 10 ]; then
    fail "expected 10 main + 10 console binaries, found $n_main + $n_con" "Check $LOG; usually a missing Go toolchain."
    return 1
  fi
  NOTE="$n_main main + $n_con console binaries"
  return 0
}

# ---------------------------------------------------------------- stage: sign (staging + SBOM)

stage_sign() {
  rm -rf "$STAGING"
  mkdir -p "$STAGING/bin" "$STAGING/base" "$STAGING/sbom"
  cp dist/bin/server-analytic_* dist/bin/server-analytic-console_* "$STAGING/bin/" &&
  cp dist/db/latest.sadb "$STAGING/base/" &&
  cp package/run.sh package/run.bat package/README.txt "$STAGING/" &&
  cp keys/sa-release.pub "$STAGING/release.pub" ||
    { fail "cannot assemble the package folder" "Check $LOG."; return 1; }
  chmod +x "$STAGING/run.sh" "$STAGING"/bin/*
  n=0
  for b in "$STAGING"/bin/*; do
    cyclonedx-gomod bin -json -output "$STAGING/sbom/$(basename "$b").cdx.json" "$b" ||
      { fail "cannot generate the SBOM of $(basename "$b")" "Check $LOG."; return 1; }
    n=$((n + 1))
  done
  ( cd "$STAGING" && if have sha256sum; then sha256sum bin/* base/* sbom/*; else shasum -a 256 bin/* base/* sbom/*; fi ) \
    > "$STAGING/SHA256SUMS" || { fail "cannot compute checksums" "Check $LOG."; return 1; }
  bin/server-analytic-db sign --key keys/sa-release.key "$STAGING/SHA256SUMS" ||
    { fail "cannot sign SHA256SUMS" "Check $LOG."; return 1; }
  NOTE="SHA256SUMS signed, $n SBOMs"
  return 0
}

# ---------------------------------------------------------------- stage: zip (R9)

stage_zip() {
  if [ -n "$(find "$STAGING" -name '*.key')" ]; then
    fail "private key found in package" "Remove any *.key file from package/ and choose option 1 again."
    return 1
  fi
  rm -rf dist/server-analytic
  mv "$STAGING" dist/server-analytic
  rm -f "$ZIP_FINAL" # un .zip viejo no debe quedar si ahora se pidió sin comprimir
  if [ "${SA_NO_ZIP:-0}" = 1 ]; then
    NOTE="sin comprimir: dist/server-analytic/"
    return 0
  fi
  have zip || { fail "the zip command is not installed" "Install zip (apt install zip / dnf install zip / brew install zip)."; return 1; }
  rm -f "$ZIP_FINAL.tmp"
  ( cd dist && zip -qr "server-analytic-$VERSION.zip.tmp" server-analytic ) ||
    { fail "cannot create the zip" "Check $LOG (disk space?)."; return 1; }
  mv "$ZIP_FINAL.tmp" "$ZIP_FINAL"
  return 0
}

# go_check: every stage writes the tool output to a log file, so Go must be able to write its
# output to a file. A broken Go install (for example the snap launcher blocked by AppArmor)
# writes nothing and exits 0, which would make the tests look passed without showing them.
go_check() {
  _log=dist/logs/go-check.log
  "${GO:-go}" version >"$_log" 2>&1
  if ! grep -q '^go version ' "$_log"; then
    echo "Go check ......... FAILED"
    echo "      Go wrote nothing to $_log, so test and check results cannot be trusted."
    echo "      Action: run Go directly instead of through its launcher (if Go comes from snap:"
    echo "      export PATH=/snap/go/current/bin:\$PATH) or restart the machine, then choose option 1 again."
    echo
    echo "No package was created. The previous package (if any) is unchanged."
    exit 1
  fi
}

# ---------------------------------------------------------------- main

echo "Building the server package"
echo
go_check
run_stage 1 keys Keys
SA_DB_PUBKEY=$(tail -1 keys/sa-db.pub 2>/dev/null)
export SA_DB_PUBKEY
# Auth-Key opcional de abuse.ch (MalwareBazaar): si no vino por variable/entorno y hay terminal,
# se pregunta aquí, solo cuando la base se va a (re)construir. Enter la omite (esa fuente queda fuera).
ABUSECH_KEY="${ABUSECH_KEY:-${ABUSECH_AUTH_KEY:-}}"
if [ -z "$ABUSECH_KEY" ] && [ -t 0 ] && [ -t 1 ]; then
  _db_stale=1
  if [ -f dist/db/latest.sadb ] && [ "$DB_KEY_CREATED" != 1 ]; then
    _age=$(( ( $(date +%s) - $(file_mtime dist/db/latest.sadb) ) / 86400 ))
    [ "$_age" -lt "$DB_MAX_AGE_DAYS" ] && _db_stale=0
  fi
  if [ "$_db_stale" = 1 ]; then
    printf 'MalwareBazaar (abuse.ch) usa una Auth-Key gratis. Regístrate y cópiala de: https://auth.abuse.ch/\n' >&2
    printf 'Auth-Key de abuse.ch (opcional, Enter para omitir y seguir sin esa fuente): ' >&2
    read -r ABUSECH_KEY || ABUSECH_KEY=""
  fi
fi
export ABUSECH_KEY
run_stage 2 database Database
run_stage 3 validate Validate
run_stage 4 build Build
run_stage 5 sign Sign
# Zip opcional: en una terminal se pregunta; sin terminal (CI/tests) se genera por defecto. También
# se puede forzar con SA_NO_ZIP=1 (no comprimir) o SA_NO_ZIP=0 (comprimir) sin que pregunte.
if [ -z "${SA_NO_ZIP:-}" ] && [ -t 0 ] && [ -t 1 ]; then
  printf '¿Generar el .zip ahora? [S/n]: '
  read -r _ans || _ans=s
  case "$_ans" in n|N|no|NO) SA_NO_ZIP=1 ;; *) SA_NO_ZIP=0 ;; esac
fi
export SA_NO_ZIP="${SA_NO_ZIP:-0}"
run_stage 6 zip Zip
trap - INT TERM

echo
if [ -f "$ZIP_FINAL" ]; then
  echo "Package ready: $ZIP_FINAL ($(du -h "$ZIP_FINAL" | cut -f1))"
elif [ -d dist/server-analytic ]; then
  echo "Package ready (sin comprimir): dist/server-analytic/   (para el .zip: make package y responde S, o SA_NO_ZIP=0 make package)"
fi
echo "On each server: unzip, then run  sudo ./run.sh   (Windows: run.bat as Administrator)"
echo "Full logs: dist/logs/"
if [ "$DB_KEY_CREATED" = 1 ]; then
  echo
  echo "New signing keys were created. Packages built before today keep working with their own"
  echo "database; new databases only work with this new package. Back up keys/*.key."
elif [ "$KEYS_CREATED" = 1 ]; then
  echo
  echo "A new release signing key was created (keys/sa-release.key). Back it up."
fi
exit 0
