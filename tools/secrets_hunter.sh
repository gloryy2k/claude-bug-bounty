#!/bin/bash
# =============================================================================
# Secrets Hunter — find leaked credentials across git history, JS bundles, repos
#
# Wraps trufflehog / noseyparker / gitleaks — whichever is installed wins. Each
# scanner has different strengths:
#   - trufflehog   : verifies live keys (AWS/Slack/etc) against the issuer API
#   - noseyparker  : fastest at scanning massive git histories with low FP
#   - gitleaks     : opinionated rule pack, decent default for repos
#
# Usage:
#   ./tools/secrets_hunter.sh --filesystem <dir>
#   ./tools/secrets_hunter.sh --git <repo-path-or-url>
#   ./tools/secrets_hunter.sh --js-bundle <recon-dir>     # scans recon/<t>/js/
#   ./tools/secrets_hunter.sh --github-org <org>          # needs trufflehog+token
#   --include-paths <file>   git/github-org only: trufflehog reads git history for just the paths in <file>
#                             (one regex per line, matched against each file's path), not the whole repo.
# =============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/external_arsenal.sh"

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; MAG='\033[0;35m'; NC='\033[0m'
log()  { echo -e "${CYAN}[*]${NC} $1"; }
ok()   { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
hit()  { echo -e "${MAG}[SECRET]${NC} $1"; }
err()  { echo -e "${RED}[-]${NC} $1" >&2; }

MODE=""; TARGET=""; OUT_DIR="${SECRETS_OUT_DIR:-$(pwd)/findings/secrets/$(date +%Y%m%d_%H%M%S)}"; INCLUDE_PATHS=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --filesystem)  MODE="fs";   shift; TARGET="${1:-}" ;;
    --git)         MODE="git";  shift; TARGET="${1:-}" ;;
    --js-bundle)   MODE="js";   shift; TARGET="${1:-}" ;;
    --github-org)  MODE="ghorg";shift; TARGET="${1:-}" ;;
    --out)         shift; OUT_DIR="${1:-}" ;;
    --include-paths) shift; INCLUDE_PATHS="${1:-}" ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) err "unknown arg: $1"; exit 2 ;;
  esac
  shift
done

[ -z "$MODE" ] || [ -z "$TARGET" ] && { err "mode + target required"; sed -n '12,16p' "$0"; exit 2; }

mkdir -p "$OUT_DIR"

# shellcheck source=banner.sh
. "$SCRIPT_DIR/banner.sh"
print_banner "Secrets Hunter · Leaked Credentials" "$TARGET" \
    "Scan|trufflehog · noseyparker · gitleaks (whichever is installed)" \
    "Verify|disabled by default (BBASM_NO_VERIFY=0 enables)" \
    "Report|findings written to scan-output dir"

log "Findings → $OUT_DIR"

# Pick the strongest scanner for the mode
_run_trufflehog() {
  local target="$1" subcmd="$2"
  log "trufflehog $subcmd $target"
  local verify_args=(--only-verified)
  [ "${BBASM_NO_VERIFY:-1}" = "1" ] && verify_args=(--no-verification)
  local scope_args=()
  # --include-paths only means something for a git history scan (git/github); a plain filesystem/js-bundle scan
  # has no git history to limit, so an include-paths file for those would be silently ignored at best.
  if [ -n "${INCLUDE_PATHS:-}" ] && { [ "$subcmd" = git ] || [ "$subcmd" = github ]; }; then
    scope_args=(--include-paths "$INCLUDE_PATHS")
    cp "$INCLUDE_PATHS" "$OUT_DIR/include_paths.txt" 2>/dev/null || true
    log "Limited to paths in $INCLUDE_PATHS"
  fi
  trufflehog "$subcmd" "$target" --json --no-update "${verify_args[@]}" "${scope_args[@]}" 2>/dev/null \
    > "$OUT_DIR/trufflehog.jsonl" || true
  local n; n=$(wc -l < "$OUT_DIR/trufflehog.jsonl" | tr -d ' ')
  [ "$n" -gt 0 ] && hit "trufflehog: $n secret candidate(s)" || ok "trufflehog: clean"
}

_run_noseyparker() {
  local target="$1"
  # QA-10 (test/qa10-tool-capability-registry@0c23987): unlike trufflehog, noseyparker has no verified
  # --include-paths-equivalent for a git-history scan in this script -- running it anyway on a repo the
  # user restricted to specific paths would exceed the scope they declared, the exact failure
  # the path restriction was meant to close. Fail closed: skip it rather than guess at a flag translation
  # that isn't confirmed to actually constrain history the same way.
  if [ -n "${INCLUDE_PATHS:-}" ]; then
    log "noseyparker skipped: scope is path-restricted (--include-paths) and noseyparker cannot be scoped to it here"
    return 0
  fi
  log "noseyparker scan $target"
  local datastore="$OUT_DIR/.np-datastore"
  noseyparker scan --datastore "$datastore" "$target" >/dev/null 2>&1 || true
  noseyparker report --datastore "$datastore" --format jsonl > "$OUT_DIR/noseyparker.jsonl" 2>/dev/null || true
  local n; n=$(wc -l < "$OUT_DIR/noseyparker.jsonl" | tr -d ' ')
  [ "$n" -gt 0 ] && hit "noseyparker: $n match group(s)" || ok "noseyparker: clean"
}

_run_gitleaks() {
  local target="$1" subcmd="$2"
  # Same reasoning as noseyparker above: gitleaks's own --include-paths is a different regex dialect over a
  # different scan model (working tree pattern match, not confirmed equivalent to trufflehog's git-history
  # path filter) -- not translated here without being able to verify it actually constrains history the
  # same way. Fail closed rather than silently exceed a path-restricted repo scope.
  if [ -n "${INCLUDE_PATHS:-}" ]; then
    log "gitleaks skipped: scope is path-restricted (--include-paths) and gitleaks cannot be scoped to it here"
    return 0
  fi
  log "gitleaks $subcmd $target"
  gitleaks "$subcmd" --source "$target" --report-format json --report-path "$OUT_DIR/gitleaks.json" --redact \
    >/dev/null 2>&1 || true
  if [ -s "$OUT_DIR/gitleaks.json" ]; then
    local n; n=$(python3 -c "import json; print(len(json.load(open('$OUT_DIR/gitleaks.json'))))" 2>/dev/null || echo 0)
    [ "$n" -gt 0 ] && hit "gitleaks: $n leak(s)" || ok "gitleaks: clean"
  fi
}

case "$MODE" in
  fs)
    _have trufflehog  && _run_trufflehog  "$TARGET" filesystem
    _have noseyparker && _run_noseyparker "$TARGET"
    _have gitleaks    && _run_gitleaks    "$TARGET" detect
    ;;
  git)
    _have trufflehog  && _run_trufflehog  "$TARGET" git
    _have noseyparker && _run_noseyparker "$TARGET"
    _have gitleaks    && _run_gitleaks    "$TARGET" detect
    ;;
  js)
    # Pull every .js fetched during recon and grep with regex + (if available)
    # trufflehog filesystem mode. Recon stores raw contents inline only for the
    # secrets-grep step, so we re-fetch top JS bundles here for verification.
    if [ -d "$TARGET/js_bundles" ]; then
      # Already downloaded by the caller (BBASM: once, through its scope gate): scan those exact bytes.
      JS_DIR="$TARGET/js_bundles"
      cp "$TARGET/url_map.tsv" "$OUT_DIR/url_map.tsv" 2>/dev/null || : > "$OUT_DIR/url_map.tsv"
      log "Scanning $(find "$JS_DIR" -type f | wc -l | tr -d ' ') JS bundle(s) already downloaded"
    else
    JS_LIST="$TARGET/urls/js_files.txt"
    [ -s "$JS_LIST" ] || { err "no js_files.txt under $TARGET"; exit 1; }
    JS_DIR="$OUT_DIR/js_bundles"
    mkdir -p "$JS_DIR"
    log "Downloading top 100 JS bundles for offline scanning..."
    : > "$OUT_DIR/url_map.tsv"   # fname<TAB>original url, so a secret's bundle can be traced back exactly
    head -100 "$JS_LIST" | while IFS= read -r url; do
      [ -z "$url" ] && continue
      fname=$(echo "$url" | tr '/?:&=#' '_' | head -c 200)
      printf '%s\t%s\n' "$fname.js" "$url" >> "$OUT_DIR/url_map.tsv"
      curl -sk --max-time 10 "$url" -o "$JS_DIR/$fname.js" 2>/dev/null || true
    done
    fi
    _have trufflehog  && _run_trufflehog  "$JS_DIR" filesystem
    _have noseyparker && _run_noseyparker "$JS_DIR"
    # Fallback regex pass — runs even without trufflehog/noseyparker installed. "-h" used to suppress the
    # filename, so a hit had no way back to which bundle (and therefore which URL, via url_map.tsv above) it
    # came from -- BBASM's own finding record then had no location at all for this path, only the redacted
    # match text. Keeping the filename costs nothing here; the caller resolves it to a URL, never prints the
    # raw secret value anywhere it wouldn't already.
    log "Regex fallback grep over downloaded JS..."
    grep -rEo '(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|bearer)["\s:=]+[a-zA-Z0-9_\-]{20,}' \
      "$JS_DIR" | sort -u > "$OUT_DIR/regex_hits.txt" 2>/dev/null || true
    n=$(wc -l < "$OUT_DIR/regex_hits.txt" | tr -d ' ')
    [ "$n" -gt 0 ] && hit "regex: $n potential secret(s) — manual triage required" || ok "regex: clean"
    ;;
  ghorg)
    _have trufflehog || { err "trufflehog required for --github-org"; exit 1; }
    [ -z "${GITHUB_TOKEN:-}" ] && warn "GITHUB_TOKEN unset — trufflehog will rate-limit fast"
    _run_trufflehog "$TARGET" github
    ;;
esac

ok "Done. Open $OUT_DIR/ for raw output."
