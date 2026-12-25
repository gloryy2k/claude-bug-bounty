#!/bin/bash
# =============================================================================
# Enhanced Recon Engine
# Full reconnaissance pipeline for bug bounty targets
# Usage: ./recon_engine.sh <target-domain> [--quick]
# =============================================================================

set -uo pipefail

# Safe defaults; setting an individual toggle to 0 restores tool behavior.
_bbasm_tool_args() {
    BBASM_HTTPX_ARGS=(-ip)   # httpx omits an empty title; the address block tells [title] from [tech]
    BBASM_KATANA_ARGS=()
    BBASM_NUCLEI_ARGS=()
    if [ "${BBASM_NO_REDIRECT:-1}" = "1" ]; then
        BBASM_KATANA_ARGS+=(-disable-redirects)
        BBASM_NUCLEI_ARGS+=(-disable-redirects)
    else
        BBASM_HTTPX_ARGS+=(-follow-redirects)
    fi
    if [ "${BBASM_SCOPE_CRAWL:-1}" = "1" ]; then
        BBASM_KATANA_ARGS+=(-field-scope fqdn)
    fi
    if [ "${BBASM_NO_INTERACTSH:-1}" = "1" ]; then
        BBASM_NUCLEI_ARGS+=(-no-interactsh)
    fi
}
_bbasm_tool_args

# List basename is an output label, never a historical-query target.
_bbasm_history_targets() {
    if [ "${TARGET_TYPE:-}" = "list" ]; then
        sed 's/#.*//;s/^[[:space:]]*//;s/[[:space:]]*$//;/^$/d' "$LIST_FILE"
    else
        printf '%s\n' "$TARGET"
    fi | awk '$0 !~ /:/ && $0 !~ /\// && $0 !~ /^[0-9.]+$/'
}

# Keep only URLs (stdin, one per line) whose host is part of this recon's own declared/enumerated scope
# (subdomains/all.txt). Historical sources (gau/wayback/CDX) occasionally return a URL for an unrelated host --
# QA reproduced it directly (fake gau returning a 127.0.0.2 URL while the only IN target was a.localhost).
# Fetching it anyway sends a real request -- carrying the policy-required research-identity header -- to a host
# nobody authorized testing on. The backend's scope gate only runs at ingest time, after such a fetch already
# happened; this is the fetch-time gate for every phase here that pulls a URL from a historical/merged list and
# curls it directly (JS analysis; extend to any future one that does the same).
_bbasm_filter_in_scope() {
    local hosts_file="$RECON_DIR/subdomains/all.txt"
    [ -s "$hosts_file" ] || { cat >/dev/null; return; }  # nothing enumerated (e.g. passive-only) -- fetch nothing rather than guess
    awk -v hosts="$hosts_file" '
        BEGIN { while ((getline h < hosts) > 0) { gsub(/\r/, "", h); allowed[tolower(h)] = 1 } }
        {
            url = $0; host = url
            sub(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "", host)   # strip scheme
            sub(/^[^@\/]*@/, "", host)                        # strip userinfo
            sub(/[\/?#].*$/, "", host)                        # strip path/query/fragment
            sub(/:[0-9]+$/, "", host)                         # strip port
            if (tolower(host) in allowed) print url
        }
    '
}

_bbasm_collect_history() {
    if [ "${BBASM_SKIP_HISTORICAL:-0}" = "1" ]; then
        log_warn "Historical collection skipped (BBASM)"
        return 0
    fi
    local targets="$RECON_DIR/.historical-hosts.txt"
    _bbasm_history_targets > "$targets"
    if [ ! -s "$targets" ]; then
        log_warn "Historical collection skipped (no domain targets)"
        return 0
    fi
    local budget="${BBASM_HISTORICAL_TIMEOUT:-60}"
    [[ "$budget" =~ ^[1-9][0-9]{0,2}$ ]] || budget=60
    [ "$budget" -le 300 ] || budget=300
    if command -v gau &>/dev/null; then
        # Require a real timeout binary, not the macOS passthrough function.
        local limiter
        limiter="$(type -P timeout || type -P gtimeout || true)"
        if [ -z "$limiter" ]; then
            log_warn "Historical collection skipped (GNU timeout unavailable)"
            return 0
        fi
        # Per-host cache (BBASM_CACHE_DIR/history/<host>.txt, cumulative): archives change slowly, and gau is cut at
        # ${budget}s every run, so asking again each scan mostly re-downloads the same list, a different part each time.
        local cache="${BBASM_CACHE_DIR:+$BBASM_CACHE_DIR/history}" ttl="${BBASM_HISTORY_CACHE_TTL:-0}" ask="$targets" host
        : > "$RECON_DIR/urls/gau.txt"
        if [ -n "$cache" ] && [ "$ttl" -gt 0 ] 2>/dev/null; then
            mkdir -p "$cache"
            ask="$RECON_DIR/.historical-ask.txt"; : > "$ask"
            while IFS= read -r host; do
                # BBASM_CACHE_REFRESH=1: ask gau for every host this run; the answers still go into the cache.
                if [ "${BBASM_CACHE_REFRESH:-0}" != 1 ] && [ -f "$cache/$host.txt" ] \
                        && [ $(( $(date +%s) - $(stat -c %Y "$cache/$host.txt") )) -lt "$ttl" ]; then
                    cat "$cache/$host.txt" >> "$RECON_DIR/urls/gau.txt"
                else
                    echo "$host" >> "$ask"
                fi
            done < "$targets"
            [ -s "$ask" ] || log_done "gau: every host answered from the cache (TTL ${ttl}s)"
        fi
        if [ -s "$ask" ]; then
            log_step "Running gau (historical URLs, ${budget}s cap)..."
            local fresh="$RECON_DIR/.gau-fresh.txt" ok=1
            "$limiter" -k 5 "$budget" gau --threads 20 < "$ask" > "$fresh" 2>/dev/null \
                || { ok=0; log_warn "gau failed or timed out; keeping partial output"; }
            cat "$fresh" >> "$RECON_DIR/urls/gau.txt"
            if [ -n "$cache" ] && [ "$ask" != "$targets" ]; then
                # New URLs are always added; the cache time is renewed only by a run gau finished.
                while IFS= read -r host; do
                    awk -v h="$host" '{u=$0; sub(/^[a-zA-Z]+:\/\//,"",u); sub(/[\/:?#].*/,"",u); u=tolower(u)}
                        u==h || substr(u, length(u)-length(h)) == "."h' "$fresh" > "$cache/.$host.new"
                    if [ -f "$cache/$host.txt" ]; then
                        local stamp; stamp=$(stat -c %Y "$cache/$host.txt")
                        sort -u "$cache/$host.txt" "$cache/.$host.new" -o "$cache/$host.txt"
                        [ "$ok" = 1 ] || touch -d "@$stamp" "$cache/$host.txt"
                    elif [ "$ok" = 1 ]; then
                        sort -u "$cache/.$host.new" -o "$cache/$host.txt"
                    fi
                    rm -f "$cache/.$host.new"
                done < "$ask"
            fi
            rm -f "$fresh"
        fi
    else
        log_warn "gau not installed — using bounded wayback fallback"
        local deadline=$((SECONDS + budget)) remaining history_host history_pattern
        while IFS= read -r history_host; do
            remaining=$((deadline - SECONDS))
            [ "$remaining" -gt 0 ] || break
            history_pattern="*.$history_host/*"
            [ "$TARGET_TYPE" = "list" ] && history_pattern="$history_host/*"
            curl --max-time "$remaining" -sG 'https://web.archive.org/cdx/search/cdx' \
                --data-urlencode "url=$history_pattern" \
                --data 'output=text&fl=original&collapse=urlkey&limit=5000' 2>/dev/null || true
        done < "$targets" > "$RECON_DIR/urls/wayback.txt"
    fi
    # Input hosts are not URL output; do not include them in urls/all.txt.
    rm -f "$targets"
}

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_ok()    { echo -e "${GREEN}[+]${NC} $1"; }
log_err()   { echo -e "${RED}[-]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
log_info()  { echo -e "${CYAN}[*]${NC} $1"; }
log_step()  { echo -e "    ${CYAN}[>]${NC} $1"; }
log_done()  { echo -e "    ${GREEN}[✓]${NC} $1"; }

TARGET="${1:?Usage: $0 <target> [--quick]  (target = FQDN, IP, CIDR, or path to a file of domains/hosts)}"
QUICK_MODE="${2:-}"
BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"

# Auth-aware hunting: load BBHUNT_AUTH_HEADERS / BBHUNT_SESSION_ID into
# BB_AUTH_ARGS=(-H 'Name: val' ...). Empty session = no-op.
# shellcheck source=tools/_auth_helper.sh
. "$(dirname "$0")/_auth_helper.sh"

# Domain-list mode: if the target is a readable regular file, treat its
# contents as a pre-resolved scope list (one host per line, # comments OK).
# Useful for programs without wildcards where subdomain enum is wasted work.
# Output dir is derived from the file basename so multiple lists don't collide.
if [ -f "$TARGET" ] && [ -r "$TARGET" ]; then
    TARGET_TYPE="list"
    LIST_FILE="$TARGET"
    TARGET="$(basename "$LIST_FILE")"
    TARGET="${TARGET%.*}"
fi

RECON_DIR="${RECON_OUT_DIR:-$BASE_DIR/recon/$TARGET}"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
THREADS="${BB_THREADS:-50}"
RATE_LIMIT="${BB_RATE_LIMIT:-150}"  # requests per second

# shellcheck source=tools/banner.sh
. "$(dirname "$0")/banner.sh"
print_banner "Recon Engine · Bug Bounty" "$TARGET" \
    "Subdomain enum|subfinder · amass · crt.sh · wayback" \
    "Live probe|httpx + dnsx with tech fingerprinting" \
    "URL crawl|katana · gau · waybackurls" \
    "Templates|nuclei sweep (optional)"

# Prefer Go tools in ~/go/bin
export PATH="$HOME/go/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

# macOS compatibility: GNU timeout may not exist; use gtimeout or passthrough
if ! command -v timeout &>/dev/null; then
    if command -v gtimeout &>/dev/null; then
        timeout() { gtimeout "$@"; }
        export -f timeout
    else
        timeout() { shift; "$@"; }
        export -f timeout
    fi
fi

# ── Detect target type (passed from hunt.py or auto-detected here) ────────────
_detect_target_type() {
    local t="$1"
    if [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then echo "cidr"
    elif [[ "$t" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]];        then echo "ip"
    else echo "domain"; fi
}

_expand_cidr_hosts() {
    local target="$1"
    python3 - "$target" <<'PY'
import ipaddress
import itertools
import sys

network = ipaddress.ip_network(sys.argv[1], strict=False)
hosts = [str(host) for host in itertools.islice(network.hosts(), 254)]
if not hosts:
    hosts = [str(network.network_address)]
print("\n".join(hosts))
PY
}
TARGET_TYPE="${TARGET_TYPE:-$(_detect_target_type "$TARGET")}"

# For IP/CIDR: always scope-lock — no subdomain enum needed
if [ "$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "cidr" ]; then
    SCOPE_LOCK=1
fi

# Resolve an absolute path to the *ProjectDiscovery* httpx, NOT the unrelated
# Python httpx CLI which Brew installs at /opt/homebrew/bin/httpx and which
# silently rejects PD flags like -silent / -tech-detect with "No such option"
# — producing 0 live hosts on macs where Brew's bin precedes ~/go/bin on PATH
# despite the export above.
#
# The PD binary's `-version` output contains the literal substring
# "projectdiscovery"; the Python httpx CLI doesn't. Fall back to the bare
# `httpx` token when no PD binary is found anywhere so the existing
# command-not-found error path still fires with a clear message.
_resolve_pd_httpx() {
    local cand
    for cand in \
        "$HOME/go/bin/httpx" \
        "/opt/homebrew/bin/httpx" \
        "/usr/local/bin/httpx" \
        "$(command -v httpx 2>/dev/null)"; do
        [ -z "$cand" ] && continue
        [ -x "$cand" ] || continue
        if "$cand" -version 2>&1 | grep -qi "projectdiscovery"; then
            echo "$cand"; return 0
        fi
    done
    echo "httpx"
    return 1
}
HTTPX_BIN="$(_resolve_pd_httpx || true)"
if ! "$HTTPX_BIN" -version 2>&1 | grep -qi "projectdiscovery"; then
    echo "[!] WARNING: ProjectDiscovery httpx not found on PATH. Live-host probing will fail." >&2
    echo "    Install with:  GOBIN=\"\$HOME/go/bin\" go install github.com/projectdiscovery/httpx/cmd/httpx@latest" >&2
fi
export HTTPX_BIN

mkdir -p "$RECON_DIR"/{subdomains,live,ports,urls,js,dirs,params}

# Safety net: merge partial subdomain results on early exit (watchdog kill, etc.)
_emergency_merge_subs() {
    if [ ! -s "$RECON_DIR/subdomains/all.txt" ] && \
       ls "$RECON_DIR/subdomains/"*.txt &>/dev/null; then
        cat "$RECON_DIR/subdomains/"*.txt 2>/dev/null \
            | tr '[:upper:]' '[:lower:]' \
            | sed 's/^\*\.//' \
            | grep -E "^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$" \
            | sort -u > "$RECON_DIR/subdomains/all.txt" 2>/dev/null || true
    fi
}
trap _emergency_merge_subs EXIT

echo "============================================="
echo "  Recon Engine — $TARGET"
echo "  Output: $RECON_DIR/"
echo "  Mode: $([ "$QUICK_MODE" = "--quick" ] && echo "Quick" || echo "Full")"
echo "  Time: $(date)"
bb_auth_active && bb_auth_banner
echo "============================================="
echo ""

# ============================================================
# DNS wildcard pre-check — surfaces wildcard zones BEFORE Phase 1
# brute-forces 5,000+ candidates that all collapse to a single IP.
# Three random labels are queried under the apex; if 2+ resolve, the
# zone has a wildcard A record. Persists `subdomains/wildcard_dns.json`
# so a downstream pass can filter brute-forced subs whose A record
# matches `WILDCARD_DNS_IP`, saving 10+ min of dead-host probing on
# CDN-fronted brands and parked-domain marketing zones.
# Skipped for IP/CIDR/list targets (no apex to dork) and when `dig`
# isn't on PATH.
# ============================================================
_detect_dns_wildcard() {
    local apex="$1" hits=0 r1 r2 r3
    [ -z "$apex" ] && return
    [[ "$apex" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ ]] && return
    if ! command -v dig &>/dev/null; then return; fi
    r1=$(dig +short +time=2 +tries=1 "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)
    r2=$(dig +short +time=2 +tries=1 "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)
    r3=$(dig +short +time=2 +tries=1 "bb-no-such-$RANDOM-$RANDOM.$apex" A 2>/dev/null | head -1)
    [ -n "$r1" ] && hits=$((hits+1))
    [ -n "$r2" ] && hits=$((hits+1))
    [ -n "$r3" ] && hits=$((hits+1))
    if [ "$hits" -ge 2 ]; then
        export WILDCARD_DNS=1
        export WILDCARD_DNS_IP="$r1"
        log_warn "DNS wildcard detected on $apex (random labels resolved to $r1) — brute-forced subs will collapse to wildcard_ip"
        cat > "$RECON_DIR/subdomains/wildcard_dns.json" <<EOF
{"target":"$apex","wildcard":true,"wildcard_ip":"${WILDCARD_DNS_IP:-}","detected_at":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","note":"random labels resolved — brute-forced subs that resolve to wildcard_ip should be filtered before httpx live-probe to avoid wasted dirsearch on dead hosts."}
EOF
    fi
}
if [ "${BBASM_SKIP_HTTPX:-0}" != "1" ] && [ "${TARGET_TYPE:-domain}" = "domain" ]; then
    _detect_dns_wildcard "$TARGET"
fi

# ============================================================
# Phase 1: Subdomain Enumeration (or Host Discovery for IP/CIDR)
# ============================================================
log_info "Phase 1: Subdomain Enumeration"

# ── For domain-list targets: load the file directly, skip enum entirely ───
if [ "$TARGET_TYPE" = "list" ]; then
    log_info "Domain-list target — loading $LIST_FILE (skipping subdomain enum)"
    grep -vE '^[[:space:]]*(#|$)' "$LIST_FILE" \
        | tr -d '\r' \
        | tr '[:upper:]' '[:lower:]' \
        | sed 's/^\*\.//' \
        | awk 'NF' \
        | sort -u > "$RECON_DIR/subdomains/all.txt"
    LIST_COUNT=$(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
    if [ "$LIST_COUNT" -eq 0 ]; then
        log_err "Domain list $LIST_FILE has no usable entries — aborting"
        exit 1
    fi
    log_ok "Loaded $LIST_COUNT host(s) from list"
    SCOPE_LOCK=1
elif [ "$TARGET_TYPE" = "cidr" ]; then
    log_info "CIDR target — running nmap ping sweep to discover live hosts"
    if [ "${BBASM_SKIP_NMAP:-0}" != "1" ] && command -v nmap &>/dev/null; then
        nmap -sn "$TARGET" -oG - 2>/dev/null \
            | awk '/Up$/{print $2}' \
            > "$RECON_DIR/subdomains/all.txt" || true
        LIVE_COUNT=$(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
        if [ "$LIVE_COUNT" -eq 0 ]; then
            log_warn "nmap did not identify live hosts — expanding the CIDR locally for downstream probing"
            _expand_cidr_hosts "$TARGET" > "$RECON_DIR/subdomains/all.txt"
        fi
        log_ok "CIDR sweep: $(wc -l < "$RECON_DIR/subdomains/all.txt") live host(s) discovered"
    else
        log_warn "nmap not installed — expanding the CIDR locally for downstream probing"
        _expand_cidr_hosts "$TARGET" > "$RECON_DIR/subdomains/all.txt"
    fi
    # Skip all subdomain enum tools — jump straight to live host probing
elif [ "${SCOPE_LOCK:-0}" = "1" ] && [ "$TARGET_TYPE" = "ip" ]; then
    log_info "Single IP target — skipping subdomain enumeration"
    echo "$TARGET" > "$RECON_DIR/subdomains/all.txt"
else

# Subfinder (passive, fast)
if command -v subfinder &>/dev/null; then
    log_step "Running subfinder..."
    subfinder -d "$TARGET" -silent -all -t 50 -o "$RECON_DIR/subdomains/subfinder.txt" 2>/dev/null || true
    log_done "subfinder: $(wc -l < "$RECON_DIR/subdomains/subfinder.txt" 2>/dev/null || echo 0) subdomains"
else
    log_warn "subfinder not installed — skipping"
fi

# Amass (passive)
if command -v amass &>/dev/null && [ "$QUICK_MODE" != "--quick" ]; then
    log_step "Running amass (passive, 5min timeout)..."
    timeout 300 amass enum -passive -d "$TARGET" -o "$RECON_DIR/subdomains/amass.txt" 2>/dev/null || true
    # Ensure amass output file exists even if amass failed
    [ ! -f "$RECON_DIR/subdomains/amass.txt" ] && touch "$RECON_DIR/subdomains/amass.txt"
    log_done "amass: $(wc -l < "$RECON_DIR/subdomains/amass.txt" 2>/dev/null || echo 0) subdomains"
else
    [ "$QUICK_MODE" = "--quick" ] && log_warn "Skipping amass (quick mode)"
fi

# crt.sh (certificate transparency)
log_step "Querying crt.sh..."
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" 2>/dev/null \
    | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    names = set()
    for entry in data:
        for name in entry.get('name_value', '').split('\n'):
            name = name.strip().lower()
            if name and '*' not in name and name.endswith('.$TARGET'):
                names.add(name)
            elif name and '*' not in name and '.' in name:
                names.add(name)
    for n in sorted(names):
        print(n)
except: pass
" > "$RECON_DIR/subdomains/crtsh.txt" 2>/dev/null || true
log_done "crt.sh: $(wc -l < "$RECON_DIR/subdomains/crtsh.txt" 2>/dev/null || echo 0) subdomains"

# Wayback subdomains
log_step "Querying Wayback Machine for subdomains..."
curl -s "https://web.archive.org/cdx/search/cdx?url=*.$TARGET/*&output=text&fl=original&collapse=urlkey" 2>/dev/null \
    | sed -nE "s|.*://([a-zA-Z0-9._-]+\.$TARGET).*|\1|p" \
    | sort -u > "$RECON_DIR/subdomains/wayback_subs.txt" 2>/dev/null || true
log_done "wayback: $(wc -l < "$RECON_DIR/subdomains/wayback_subs.txt" 2>/dev/null || echo 0) subdomains"

# Merge and deduplicate all subdomains
cat "$RECON_DIR/subdomains/"*.txt 2>/dev/null | sort -u > "$RECON_DIR/subdomains/all.txt"
TOTAL_SUBS=$(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)
log_ok "Total unique subdomains: $TOTAL_SUBS"

fi  # end of domain-only subdomain enum block

# ============================================================
# Phase 2: HTTP Probing
# ============================================================
echo ""
log_info "Phase 2: HTTP Probing"

if [ "${BBASM_SKIP_HTTPX:-0}" = "1" ]; then
    log_warn "httpx and DNS checks skipped (BBASM)"
elif [ -x "$HTTPX_BIN" ] && [ -s "$RECON_DIR/subdomains/all.txt" ]; then
    log_step "Probing with httpx (status, title, tech, content-length)..."
    "$HTTPX_BIN" -l "$RECON_DIR/subdomains/all.txt" \
        -silent \
        -status-code \
        -title \
        -tech-detect \
        -content-length \
        ${BBASM_HTTPX_ARGS[@]+"${BBASM_HTTPX_ARGS[@]}"} \
        -threads "$THREADS" \
        -rate-limit "$RATE_LIMIT" \
        ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
        -o "$RECON_DIR/live/httpx_full.txt" 2>/dev/null || true

    # Extract just the URLs for other tools
    awk '{print $1}' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/urls.txt" 2>/dev/null || true

    LIVE_COUNT=$(wc -l < "$RECON_DIR/live/urls.txt" 2>/dev/null || echo 0)
    log_done "Live hosts: $LIVE_COUNT"

    # Separate by status code
    grep '\[200\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_200.txt" 2>/dev/null || true
    grep '\[30[12]\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_3xx.txt" 2>/dev/null || true
    grep '\[403\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_403.txt" 2>/dev/null || true
    grep '\[401\]' "$RECON_DIR/live/httpx_full.txt" > "$RECON_DIR/live/status_401.txt" 2>/dev/null || true

    log_done "200 OK: $(wc -l < "$RECON_DIR/live/status_200.txt" 2>/dev/null || echo 0)"
    log_done "3xx Redirect: $(wc -l < "$RECON_DIR/live/status_3xx.txt" 2>/dev/null || echo 0)"
    log_done "403 Forbidden: $(wc -l < "$RECON_DIR/live/status_403.txt" 2>/dev/null || echo 0)"
    log_done "401 Auth Required: $(wc -l < "$RECON_DIR/live/status_401.txt" 2>/dev/null || echo 0)"
else
    log_warn "httpx not installed or no subdomains found — skipping"
fi

# ============================================================
# Phase 4: URL Collection
# ============================================================
echo ""
log_info "Phase 4: URL Collection"

# GAU - Get All URLs (wayback, commoncrawl, otx, urlscan)
_bbasm_collect_history

# katana — active crawl on live hosts (5 min cap prevents infinite crawl on
# content-heavy sites like news/video portals). Same "D1" rule as nuclei/ffuf (2026-10-18): crawl every live host
# handed to this stage, not a hardcoded top-50 -- that cap stayed invisible under the ScanConfig.deep_hosts default
# of 50 but silently under-crawled as soon as a user raised deep_hosts (up to 200). The stage's own live/urls.txt
# is already the deep pass's chosen host list; the 5min timeout below remains the real safety net.
if [ "${BBASM_SKIP_ACTIVE_CRAWL:-0}" != "1" ] && [ "${BBASM_SKIP_KATANA:-0}" != "1" ] && command -v katana &>/dev/null && [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "Running katana (active crawl, 5min cap)..."
    timeout 300 katana \
        ${BBASM_KATANA_ARGS[@]+"${BBASM_KATANA_ARGS[@]}"} \
        -list "$RECON_DIR/live/urls.txt" \
        -d 3 -jc -kf all -silent -jsonl -omit-raw -omit-body -disable-update-check \
        -c 50 -p 20 \
        ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
        2>/dev/null | python3 "$(dirname "${BASH_SOURCE[0]}")/katana_output.py" \
        --urls "$RECON_DIR/urls/katana.txt" --statuses "$RECON_DIR/urls/http_status.jsonl" || true
    log_done "katana: $(wc -l < "$RECON_DIR/urls/katana.txt" 2>/dev/null || echo 0) URLs"
fi

# Merge all collected URLs
cat "$RECON_DIR/urls/"*.txt 2>/dev/null | sort -u > "$RECON_DIR/urls/all.txt" 2>/dev/null || true
log_done "Total unique URLs: $(wc -l < "$RECON_DIR/urls/all.txt" 2>/dev/null || echo 0)"

# Filter interesting URLs
if [ -s "$RECON_DIR/urls/all.txt" ]; then
    # URLs with parameters (potential injection points)
    grep '?' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/with_params.txt" 2>/dev/null || true
    log_done "URLs with parameters: $(wc -l < "$RECON_DIR/urls/with_params.txt" 2>/dev/null || echo 0)"

    # JS files
    grep -iE '\.js(\?|$)' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/js_files.txt" 2>/dev/null || true
    log_done "JS files: $(wc -l < "$RECON_DIR/urls/js_files.txt" 2>/dev/null || echo 0)"

    # API endpoints
    grep -iE '(/api/|/v[0-9]+/|/graphql|/rest/)' "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || true
    log_done "API endpoints: $(wc -l < "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || echo 0)"

    # Potentially sensitive paths
    grep -iE '\.(env|config|xml|json|yaml|yml|bak|backup|old|orig|sql|db|log|txt|conf|ini|htaccess|htpasswd|git)' \
        "$RECON_DIR/urls/all.txt" > "$RECON_DIR/urls/sensitive_paths.txt" 2>/dev/null || true
    log_done "Sensitive paths: $(wc -l < "$RECON_DIR/urls/sensitive_paths.txt" 2>/dev/null || echo 0)"
fi

# ============================================================
# Phase 5: JS Analysis
# ============================================================
echo ""
log_info "Phase 5: JavaScript Analysis"

if [ "${BBASM_SKIP_JS_ANALYSIS:-0}" = "1" ]; then
    log_warn "JS analysis: done by BBASM after this command (one download per file, jsmin)"
elif [ "${BBASM_SKIP_ACTIVE_CRAWL:-0}" != "1" ] && [ -s "$RECON_DIR/urls/js_files.txt" ]; then
    log_step "Extracting endpoints from JS files..."
    mkdir -p "$RECON_DIR/js"
    # js_files.txt is grepped out of urls/all.txt, which also carries gau/wayback (historical, not host-verified)
    # results -- a URL for a host nobody declared in scope can end up in there. Fetch only from this recon's own
    # enumerated hosts (subdomains/all.txt), same list every other phase here already treats as the real scope.
    # Same "D1" rule as nuclei/ffuf/katana (2026-10-18): no artificial head -50 cap on top of the scope filter --
    # that hid JS files independently of how many a scan was actually configured to cover, with nothing in the UI
    # to say so. The scan's own per-command budget (JobRunner caps this whole deep-stage command to what is left
    # of the scan's overall timeout) is the real safety net.
    JS_URLS="$RECON_DIR/js/.scoped_js_files.txt"
    _bbasm_filter_in_scope < "$RECON_DIR/urls/js_files.txt" > "$JS_URLS"
    SKIPPED=$(( $(wc -l < "$RECON_DIR/urls/js_files.txt") - $(wc -l < "$JS_URLS") ))
    [ "$SKIPPED" -gt 0 ] && log_warn "JS analysis: $SKIPPED URL(s) outside this recon's own scope skipped (not fetched)"

    # One download per file (it used to be two), and `grep -o` keeps every quoted path on a line: the old
    # `sed 's/.*"(...)".*/\1/p'` was greedy and kept only the LAST one, and minified bundles are a single line.
    JS_BODY="$RECON_DIR/js/.body"
    : > "$RECON_DIR/js/endpoints_raw.txt"
    while IFS= read -r js_url; do
        curl -s --max-time 10 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} -o "$JS_BODY" "$js_url" 2>/dev/null || continue
        grep -oE "[\"'][a-zA-Z0-9_/.-]*(/[a-zA-Z0-9_/.-]+)+[\"']" "$JS_BODY" | tr -d "\"'" \
            >> "$RECON_DIR/js/endpoints_raw.txt" 2>/dev/null || true
        grep -oiE '(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret[_-]?key)["\s]*[:=]["\s]*[a-zA-Z0-9_\-]{8,}' "$JS_BODY" \
            >> "$RECON_DIR/js/potential_secrets.txt" 2>/dev/null || true
    done < "$JS_URLS"
    rm -f "$JS_BODY"
    sort -u "$RECON_DIR/js/endpoints_raw.txt" > "$RECON_DIR/js/endpoints.txt"
    log_done "JS endpoints: $(wc -l < "$RECON_DIR/js/endpoints.txt" 2>/dev/null || echo 0)"
    if [ -s "$RECON_DIR/js/potential_secrets.txt" ]; then
        sort -u "$RECON_DIR/js/potential_secrets.txt" -o "$RECON_DIR/js/potential_secrets.txt"
        log_warn "Potential secrets found in JS: $(wc -l < "$RECON_DIR/js/potential_secrets.txt")"
    fi
else
    log_warn "No JS files found — skipping JS analysis"
fi

# ============================================================
# Phase 6: Directory Fuzzing
# ============================================================
echo ""
log_info "Phase 6: Directory Fuzzing"

WORDLIST_DIR="$BASE_DIR/wordlists"
LEGACY_WORDLIST_DIR="$BASE_DIR/tools/wordlists"

if [ "${BBASM_SKIP_ACTIVE_CRAWL:-0}" != "1" ] && [ "${BBASM_SKIP_FFUF:-0}" != "1" ] && command -v ffuf &>/dev/null && [ -s "$RECON_DIR/live/urls.txt" ]; then
    # Select wordlist
    WORDLIST=""
    if [ -f "$WORDLIST_DIR/common.txt" ]; then
        WORDLIST="$WORDLIST_DIR/common.txt"
    elif [ -f "$LEGACY_WORDLIST_DIR/common.txt" ]; then
        WORDLIST="$LEGACY_WORDLIST_DIR/common.txt"
    elif [ -f "$WORDLIST_DIR/raft-medium-dirs.txt" ]; then
        WORDLIST="$WORDLIST_DIR/raft-medium-dirs.txt"
    elif [ -f "$LEGACY_WORDLIST_DIR/raft-medium-dirs.txt" ]; then
        WORDLIST="$LEGACY_WORDLIST_DIR/raft-medium-dirs.txt"
    elif [ -f /usr/share/wordlists/dirb/common.txt ]; then
        WORDLIST="/usr/share/wordlists/dirb/common.txt"
    fi

    if [ -n "$WORDLIST" ]; then
        # Product decision (2026-10-18, same "D1" rule already applied to nuclei): fuzz every live host handed to
        # this stage, no artificial head -2/-5 cap. The old cap silently skipped most of a deep pass's live hosts
        # with nothing in the UI to say so, independent of how many hosts the scan was actually configured for
        # (ScanConfig.deep_hosts). The real safety net is BBASM's own per-command budget (JobRunner caps this
        # whole deep-stage command to what is left of the scan's overall timeout) plus each host's own -maxtime
        # (BBASM_FFUF_MAXTIME, applied by the ffuf shim) -- an external host-count cap on top of those only hid
        # hosts the scan's own budget already paid for.
        FUZZ_COUNT=0
        while IFS= read -r url; do
            [ -z "$url" ] && continue
            domain=$(echo "$url" | sed 's|https\?://||;s|[/:].*||')
            log_step "Fuzzing: $url"
            ffuf -u "${url}/FUZZ" \
                -w "$WORDLIST" \
                -mc 200,301,302,403,405 \
                -t "$THREADS" \
                -rate "$RATE_LIMIT" \
                -sf \
                -timeout 10 \
                ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
                -o "$RECON_DIR/dirs/ffuf_${domain}.json" \
                -of json 2>/dev/null || true
            ((FUZZ_COUNT++))
        done < "$RECON_DIR/live/urls.txt"

        log_done "Directory fuzzing complete ($FUZZ_COUNT hosts)"
    else
        log_warn "No wordlist found — run: python3 tools/hunt.py --setup-wordlists"
    fi
else
    log_warn "ffuf not installed or no live hosts — skipping directory fuzzing"
fi

# ============================================================
# Phase 6.5: Config File Exposure Check
# ============================================================
echo ""
log_info "Phase 6.5: Config File Exposure Check"

if [ "${BBASM_SKIP_ACTIVE_CRAWL:-0}" != "1" ] && [ -s "$RECON_DIR/live/urls.txt" ]; then
    log_step "Checking for exposed config files (env.js, app_env.js, .env, etc.)..."
    CONFIG_PATHS=(
        "/env.js"
        "/app_env.js"
        "/config.js"
        "/settings.js"
        "/.env"
        "/.env.local"
        "/.env.production"
        "/.env.development"
        "/config/env.js"
        "/static/env.js"
        "/assets/env.js"
    )

    mkdir -p "$RECON_DIR/exposure"
    : > "$RECON_DIR/exposure/config_files.txt"

    # Same "D1" rule as nuclei/ffuf/katana/JS-analysis (2026-10-18): check every live host handed to this stage,
    # no artificial head -30 cap -- that hid hosts independently of how many a scan was actually configured to
    # cover, with nothing in the UI to say so. The scan's own per-command budget (JobRunner caps this whole
    # deep-stage command to what is left of the scan's overall timeout) is the real safety net.
    while IFS= read -r base_url; do
        for path in "${CONFIG_PATHS[@]}"; do
            # One request gives both the status and the content type (it used to be a GET, then a HEAD).
            RESULT=$(curl -s -o /dev/null -w "%{http_code} %{content_type}" --max-time 5 ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} "${base_url}${path}" 2>/dev/null || echo "000")
            # Only flag if it returns JS/JSON/text (not HTML error pages)
            if [ "${RESULT%% *}" = "200" ] && echo "${RESULT#* }" | grep -qiE '(javascript|json|text/plain)'; then
                echo "[EXPOSED] ${base_url}${path}" >> "$RECON_DIR/exposure/config_files.txt"
                log_warn "Config exposed: ${base_url}${path}"
            fi
        done
    done < "$RECON_DIR/live/urls.txt"

    CONFIG_COUNT=$(wc -l < "$RECON_DIR/exposure/config_files.txt" 2>/dev/null | tr -d ' ')
    [ "$CONFIG_COUNT" -gt 0 ] && log_warn "Exposed config files: $CONFIG_COUNT" || log_done "Config files: clean"
else
    log_warn "No live hosts — skipping config check"
fi

# ============================================================
# Phase 7: Parameter Discovery
# ============================================================
echo ""
log_info "Phase 7: Parameter Discovery"

if [ "${BBASM_SKIP_ACTIVE_CRAWL:-0}" != "1" ] && [ -s "$RECON_DIR/urls/with_params.txt" ]; then
    log_step "Extracting parameters from collected URLs..."

    # Extract parameter names (macOS compatible - no grep -P)
    sed -nE 's/.*[?&]([^=&]+)=.*/\1/p' "$RECON_DIR/urls/with_params.txt" 2>/dev/null \
        | sort | uniq -c | sort -rn > "$RECON_DIR/params/param_frequency.txt" 2>/dev/null || true

    # Get unique param names
    awk '{print $2}' "$RECON_DIR/params/param_frequency.txt" > "$RECON_DIR/params/unique_params.txt" 2>/dev/null || true
    log_done "Unique parameters: $(wc -l < "$RECON_DIR/params/unique_params.txt" 2>/dev/null || echo 0)"

    # Flag interesting params (potential injection points)
    grep -iE '(url|redirect|next|return|callback|dest|file|path|page|template|include|src|ref|uri|link|target|goto|out|view|dir|show|site|domain|rurl|return_to|continue|window|data|reference|to|img|load|doc|download)' \
        "$RECON_DIR/params/unique_params.txt" > "$RECON_DIR/params/interesting_params.txt" 2>/dev/null || true

    if [ -s "$RECON_DIR/params/interesting_params.txt" ]; then
        log_warn "Interesting params (potential vulns): $(wc -l < "$RECON_DIR/params/interesting_params.txt")"
        echo "      Params: $(head -5 "$RECON_DIR/params/interesting_params.txt" | tr '\n' ', ')"
    fi
else
    log_warn "No parameterized URLs found — skipping"
fi

# ============================================================
# Phase 8: CI/CD Workflow Scan (auto-detect GitHub org)
# ============================================================
log_info "Phase 8: CI/CD Workflow Scan"

GITHUB_ORGS=""
CICD_SCANNER="$(dirname "$0")/cicd_scanner.sh"

# Extract github.com/<org> patterns from recon data
for f in "$RECON_DIR/live/httpx_full.txt" "$RECON_DIR/js/endpoints.txt" "$RECON_DIR/urls/all.txt"; do
    if [ -f "$f" ]; then
        GITHUB_ORGS="$GITHUB_ORGS $(grep -oP 'github\.com/\K[a-zA-Z0-9_-]+' "$f" 2>/dev/null || true)"
    fi
done

# Deduplicate and limit to 5
GITHUB_ORGS=$(echo "$GITHUB_ORGS" | tr ' ' '\n' | grep -v '^$' | sort -u | head -5)

if [ "${BBASM_SKIP_ACTIVE_CRAWL:-0}" != "1" ] && [ "${BBASM_SKIP_CICD:-0}" != "1" ] && [ -n "$GITHUB_ORGS" ] && [ -x "$CICD_SCANNER" ] && command -v sisakulint &>/dev/null; then
    for ORG in $GITHUB_ORGS; do
        log_info "CI/CD scan: org:$ORG"
        bash "$CICD_SCANNER" "org:$ORG" --output-dir "$RECON_DIR/cicd/$ORG/" || true
    done
else
    if [ -z "$GITHUB_ORGS" ]; then
        log_warn "GitHub org not detected — CI/CD scan skipped"
    elif ! command -v sisakulint &>/dev/null; then
        log_warn "sisakulint not installed — CI/CD scan skipped"
    fi
fi

# ============================================================
# Phase 9: Nuclei vulnerability sweep (optional, gated on installed binary)
# ============================================================
echo ""
log_info "Phase 9: Nuclei Vulnerability Sweep"

if [ "${BBASM_SKIP_NUCLEI:-0}" = "1" ]; then
    log_warn "nuclei skipped (BBASM)"
elif command -v nuclei &>/dev/null && [ -s "$RECON_DIR/live/urls.txt" ]; then
    NUCLEI_OUT="$RECON_DIR/nuclei"
    mkdir -p "$NUCLEI_OUT"
    NUC_SEV=$([ "$QUICK_MODE" = "--quick" ] && echo "high,critical" || echo "medium,high,critical")
    NUC_SEV="${BBASM_NUC_SEV:-$NUC_SEV}"
    # Product decision (2026-10-17, "D1"): every live URL gets nuclei, no per-run cap. The old head -50/-200
    # silently dropped the rest of a scan's live URLs; the real safety net is BBASM's own per-command budget
    # (JobRunner caps this whole deep-stage command to what is left of the scan's overall timeout and reports
    # "Chạy dở dang" if it is cut) -- an inner timeout that trips earlier than that just hid time the user already
    # budgeted for the scan. NUC_TIMEOUT below is only a generous local backstop for when this script runs outside
    # that supervision (manual testing); BBASM overrides it with BBASM_NUCLEI_TIMEOUT (ScanConfig.nuclei_timeout).
    NUC_TIMEOUT="${BBASM_NUCLEI_TIMEOUT:-$([ "$QUICK_MODE" = "--quick" ] && echo 3600 || echo 7200)}"

    NUC_LIVE=$(wc -l < "$RECON_DIR/live/urls.txt" | tr -d ' ')
    cp "$RECON_DIR/live/urls.txt" "$NUCLEI_OUT/targets.txt"
    NUC_GIVEN=$(wc -l < "$NUCLEI_OUT/targets.txt" | tr -d ' ')
    log_step "nuclei on $NUC_GIVEN hosts (severity=$NUC_SEV, timeout=${NUC_TIMEOUT}s)..."

    NUC_RL="${NUC_RATE_LIMIT:-300}"
    NUC_C="${NUC_CONCURRENCY:-50}"
    NUC_BS="${NUC_BULK_SIZE:-50}"

    # -stats-json: nuclei's own running count of templates/requests/hosts/matches, written as JSONL to stderr every
    # -si seconds and once more when the run ends. BBASM used to throw this away with `2>/dev/null`, leaving only
    # "14,036 templates installed" (snapshot.py, taken at launch) to describe what a scan actually ran. findings.jsonl
    # (via -o) stays the only source for findings; stats.jsonl below is read-only telemetry.
    timeout "$NUC_TIMEOUT" nuclei \
        ${BBASM_NUCLEI_ARGS[@]+"${BBASM_NUCLEI_ARGS[@]}"} \
        -l "$NUCLEI_OUT/targets.txt" \
        -severity "$NUC_SEV" \
        -rl "$NUC_RL" \
        -c "$NUC_C" \
        -bs "$NUC_BS" \
        -silent \
        -stats -stats-json \
        ${BB_AUTH_ARGS[@]+"${BB_AUTH_ARGS[@]}"} \
        -jsonl \
        -o "$NUCLEI_OUT/findings.jsonl" 2>"$NUCLEI_OUT/stats.jsonl"
    NUC_EXIT=$?
    [ "$NUC_EXIT" = 124 ] && log_warn "nuclei: stopped after ${NUC_TIMEOUT}s (timeout) — the stats and findings below are PARTIAL"
    if [ "$NUC_EXIT" != 0 ] && [ "$NUC_EXIT" != 124 ]; then
        NUC_FAILED=true
        log_warn "nuclei: exited with code $NUC_EXIT (not a clean 'no findings' run) — see nuclei/stats.jsonl for its own message"
    else
        NUC_FAILED=false
    fi

    # One small, stable file so BBASM can report real coverage without parsing stats.jsonl itself: how many live
    # URLs existed vs. how many were actually handed to nuclei (no per-run cap since 2026-10-17 -- "limit":0 --
    # so the two should always be equal; kept so old scans with a real cap still read correctly), and nuclei's own
    # last stats-json line (null if nuclei produced none, e.g. it failed before the first interval).
    # v1.6.2 (V161_HOST_AUDIT.md "P2 coverage.json hỏng"): nuclei can print a non-JSON line (e.g. "[FTL] Could not
    # run nuclei: ...") to the SAME stderr this redirects to stats.jsonl, after its last stats-json tick; a plain
    # `tail -n1` then grabbed that error text and broke the whole coverage.json. Only a line shaped like a JSON
    # object is ever used as last_stats now; `failed` tells a real nuclei error apart from "ran, 0 findings".
    NUC_LAST="$(grep -E '^\{.*\}$' "$NUCLEI_OUT/stats.jsonl" 2>/dev/null | tail -n1)"
    printf '{"live_urls":%s,"given_urls":%s,"limit":0,"quick":%s,"timed_out":%s,"failed":%s,"last_stats":%s}\n' \
        "$NUC_LIVE" "$NUC_GIVEN" \
        "$([ "$QUICK_MODE" = "--quick" ] && echo true || echo false)" \
        "$([ "$NUC_EXIT" = 124 ] && echo true || echo false)" \
        "$NUC_FAILED" \
        "${NUC_LAST:-null}" > "$NUCLEI_OUT/coverage.json"

    if [ -s "$NUCLEI_OUT/findings.jsonl" ]; then
        # Severity buckets for human review
        for sev in critical high medium low info; do
            grep -F "\"severity\":\"$sev\"" "$NUCLEI_OUT/findings.jsonl" \
                > "$NUCLEI_OUT/${sev}.jsonl" 2>/dev/null || true
            n=$(wc -l < "$NUCLEI_OUT/${sev}.jsonl" 2>/dev/null | tr -d ' ')
            [ "$n" -gt 0 ] && log_done "nuclei $sev: $n"
        done
    elif [ "$NUC_FAILED" = true ]; then
        # V162_HOST_AUDIT.md note: "[DONE] nuclei: no findings" after the exit-code warning above read as nuclei
        # having run cleanly. It did not — say so here too, not just in coverage.json.
        log_warn "nuclei: failed (exit $NUC_EXIT), not a clean \"no findings\" run — see the warning above"
    elif [ "$NUC_EXIT" = 124 ]; then
        # V168_HOST_AUDIT.md P2: same problem for a timeout -- "[DONE] no findings" right after the "stopped after
        # Ns (timeout) ... PARTIAL" warning above read as a finished, clean run with zero matches, when it was cut
        # short with most of the target list never reached.
        log_warn "nuclei: no findings in the part it got through before the timeout above — not a finished run"
    else
        log_done "nuclei: no findings"
    fi
else
    [ -z "$(command -v nuclei)" ] && log_warn "nuclei not installed — see ./tools/external_arsenal.sh --install-hint nuclei"
fi

# ============================================================
# Phase 3: Port Scanning (runs last: slow, and the web phases matter more for the same budget)
# ============================================================
echo ""
log_info "Phase 3: Port Scanning"

if [ "${BBASM_SKIP_NMAP:-0}" = "1" ]; then
    log_warn "nmap skipped (BBASM)"
elif command -v nmap &>/dev/null; then
    log_step "Running nmap (top 1000 ports) on $TARGET..."
    BBASM_NMAP_ARGS=()
    [ "${BBASM_NMAP_CONNECT:-0}" = "1" ] && BBASM_NMAP_ARGS+=(-sT)
    if [ "${BBASM_MANAGED:-0}" = "1" ] && [ "$TARGET_TYPE" = "list" ]; then
        BBASM_NMAP_ARGS+=(-iL "$LIST_FILE")
    else
        BBASM_NMAP_ARGS+=("$TARGET")
    fi
    nmap -sV --top-ports 1000 -T4 --open "${BBASM_NMAP_ARGS[@]}" \
        -oN "$RECON_DIR/ports/nmap_results.txt" \
        -oG "$RECON_DIR/ports/nmap_greppable.txt" 2>/dev/null || true
    log_done "Nmap scan complete"

    # Extract open ports (macOS compatible - no grep -P). One greppable line can list several open ports
    # ("Ports: 80/open/tcp//.../, 443/open/tcp//.../"); the previous `sed 's/.*(...).../ '` was greedy and kept
    # only the LAST port of each line (BBASM's results.py reads nmap_greppable.txt directly to work around this —
    # see NOTES.md FN2 — but this file is still shown in Phase 3's own summary below). `grep -oE` returns every
    # non-overlapping match on its own line, so every port a line lists is kept.
    grep -oE '[0-9]+/open' "$RECON_DIR/ports/nmap_greppable.txt" 2>/dev/null \
        | sort -t/ -k1,1n -u > "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || true
    log_done "Open ports: $(wc -l < "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || echo 0)"
else
    log_warn "nmap not installed — skipping"
fi

# ============================================================
# Summary
# ============================================================
echo ""
echo "============================================="
echo "  Recon Summary — $TARGET"
echo "  Completed: $(date)"
echo "============================================="
echo ""
echo "  Subdomains:        $(wc -l < "$RECON_DIR/subdomains/all.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/live/urls.txt" ] && \
echo "  Live hosts:        $(wc -l < "$RECON_DIR/live/urls.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/ports/open_ports.txt" ] && \
echo "  Open ports:        $(wc -l < "$RECON_DIR/ports/open_ports.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/all.txt" ] && \
echo "  URLs collected:    $(wc -l < "$RECON_DIR/urls/all.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/with_params.txt" ] && \
echo "  Parameterized:     $(wc -l < "$RECON_DIR/urls/with_params.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/urls/api_endpoints.txt" ] && \
echo "  API endpoints:     $(wc -l < "$RECON_DIR/urls/api_endpoints.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/js/endpoints.txt" ] && \
echo "  JS endpoints:      $(wc -l < "$RECON_DIR/js/endpoints.txt" 2>/dev/null || echo 0)"
[ -f "$RECON_DIR/params/unique_params.txt" ] && \
echo "  Unique params:     $(wc -l < "$RECON_DIR/params/unique_params.txt" 2>/dev/null || echo 0)"

[ -d "$RECON_DIR/cicd" ] && \
echo "  CI/CD findings:   $(find "$RECON_DIR/cicd" -name 'scan_results.txt' -exec grep -cP '\.github/workflows/' {} + 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}')"

[ -f "$RECON_DIR/nuclei/findings.jsonl" ] && \
echo "  Nuclei hits:       $(wc -l < "$RECON_DIR/nuclei/findings.jsonl" | tr -d ' ')"

echo ""
echo "  Results: $RECON_DIR/"
echo "============================================="
echo ""
echo "  Next:"
echo "    ./tools/vuln_scanner.sh $RECON_DIR        # active vuln probes"
echo "    ./tools/takeover_scanner.sh --recon $RECON_DIR   # confirm CNAME takeovers"
echo "    ./tools/secrets_hunter.sh --js-bundle $RECON_DIR  # leaked-cred sweep"
echo "============================================="
