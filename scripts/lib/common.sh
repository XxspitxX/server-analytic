# Shared helpers for scripts/package.sh, scripts/analyze.sh (POSIX sh; sourced, not executed).
# Every message printed to the screen is in English (spec 002, FR-013).

GO="${GO:-go}"

# fmt_duration <seconds> → 0s, 45s, 2m14s, 1h03m
fmt_duration() {
  s=${1:-0}
  if [ "$s" -lt 60 ]; then printf '%ss' "$s"
  elif [ "$s" -lt 3600 ]; then printf '%sm%02ds' $((s / 60)) $((s % 60))
  else printf '%sh%02dm' $((s / 3600)) $((s % 3600 / 60)); fi
}

is_root() { [ "$(id -u)" = 0 ]; }

# gobin_path: put $(go env GOPATH)/bin in front of PATH (tools installed with go install).
gobin_path() {
  _gp=$("$GO" env GOPATH 2>/dev/null)
  if [ -n "$_gp" ]; then
    case ":$PATH:" in *":$_gp/bin:"*) ;; *) PATH="$_gp/bin:$PATH"; export PATH ;; esac
  fi
}

# have <cmd>: true if the command is in PATH (including $(go env GOPATH)/bin).
have() { command -v "$1" >/dev/null 2>&1; }

# die <message> <action>
die() {
  printf 'Error: %s\n' "$1" >&2
  [ -n "$2" ] && printf 'Action: %s\n' "$2" >&2
  exit 1
}

# repo_root: cd to $SA_PKG_ROOT if set (tests use a temporary folder); otherwise to the
# repository root, derived from the location of the calling script (scripts/<name>.sh).
repo_root() {
  if [ -n "$SA_PKG_ROOT" ]; then
    cd "$SA_PKG_ROOT" || die "cannot enter $SA_PKG_ROOT" "Check the SA_PKG_ROOT variable."
  else
    cd "$SA_SCRIPT_DIR/.." || die "cannot find the repository root" "Run this from the repository (make)."
  fi
}

# file_mtime <file>: modification time in epoch seconds (GNU or BSD stat).
file_mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }

# sha256 of stdin, portable (Linux sha256sum / macOS shasum).
sha256_stdin() {
  if have sha256sum; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi
}
