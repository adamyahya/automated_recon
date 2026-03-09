#!/usr/bin/env bash
# =============================================================================
#
#  Usage:
#    chmod +x recon.sh
#    bash recon.sh example.com
#    bash recon.sh example.com "Example Corp"
#
#  Required tools:
#    subfinder amass findomain assetfinder dnsx puredns
#    httpx nuclei katana gospider ffuf gau
#    unfurl alterx nmap wafw00f gf uro whois dig curl python3
#
#  Optional (skipped if missing):
#    rustscan trufflehog theHarvester asnmap mapcidr
#    s3scanner cloud_enum arjun paramspider
#    ~/tools/LinkFinder/linkfinder.py
#    ~/tools/SecretFinder/SecretFinder.py
#
#  Wordlists needed (script warns if missing, skips that phase):
#    ~/wordlists/best-dns-wordlist.txt  — DNS bruteforce
#    ~/wordlists/dirsearch.txt          — directory fuzzing 
#    ~/wordlists/buckets.txt            — cloud bucket fuzzing
#    ~/resolvers.txt                    — trusted DNS resolvers
#
#  Recommended wordlist sources:
#    dns      : https://github.com/danielmiessler/SecLists
#    dirsearch: https://github.com/maurosoria/dirsearch/blob/master/db/dicc.txt
#    resolvers: https://github.com/trickest/resolvers
# =============================================================================

set -uo pipefail
# NOTE: We intentionally do NOT use set -e so that individual tool
# failures don't abort the whole scan. Each command uses || true / || warn.

# ─────────────────────────────────────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
readonly BASE_DIR="${BASE_DIR:-$HOME/recon}"
readonly WORDLIST_DNS="${WORDLIST_DNS:-$HOME/wordlists/best-dns-wordlist.txt}"
readonly WORDLIST_DIR="${WORDLIST_DIR:-$HOME/wordlists/dirsearch.txt}"
readonly WORDLIST_BUCKETS="${WORDLIST_BUCKETS:-$HOME/wordlists/buckets.txt}"
readonly RESOLVERS="${RESOLVERS:-$HOME/resolvers.txt}"
readonly USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
readonly THREADS_HTTP=30
readonly THREADS_DNS=30
readonly THREADS_FFUF=20

# Script-based tool paths
LINKFINDER="${LINKFINDER:-$HOME/tools/LinkFinder/linkfinder.py}"
SECRETFINDER="${SECRETFINDER:-$HOME/tools/SecretFinder/SecretFinder.py}"

# ─────────────────────────────────────────────────────────────────────────────
#  COLORS
# ─────────────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

info()    { echo -e "${CYAN}[*]${RESET} $*"; }
success() { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
err()     { echo -e "${RED}[-]${RESET} $*" >&2; }
die()     { err "$*"; exit 1; }

banner() {
    local msg="$*"
    local line
    line=$(printf '═%.0s' $(seq 1 50))
    echo -e "\n${BOLD}${BLUE}╔${line}╗${RESET}"
    printf "${BOLD}${BLUE}║  %-48s║${RESET}\n" "$msg"
    echo -e "${BOLD}${BLUE}╚${line}╝${RESET}\n"
}

# ─────────────────────────────────────────────────────────────────────────────
#  HELPER FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────
check_tool()    { command -v "$1" >/dev/null 2> >(log_fail "check_tool"); }
require_tool()  { for t in "$@"; do check_tool "$t" || die "Missing required tool: $t"; done; }

# Returns 0 if tool exists, 1 if not (with warning) — use in if statements
optional_tool() {
    if check_tool "$1"; then
        return 0
    else
        warn "Optional tool not found, skipping: $1"
        return 1
    fi
}

# Only cat a file if it exists and is non-empty
safe_cat() {
    for f in "$@"; do
        [[ -s "$f" ]] && cat "$f"
    done
}

# Count lines in a file safely — returns 0 if file missing
count_lines() {
    local f="$1"
    if [[ -f "$f" ]]; then
        wc -l < "$f" | tr -d ' '
    else
        echo "0"
    fi
}

# Log phase to file and print banner
log_phase() {
    echo "[$(date '+%H:%M:%S')] $*" >> "${FOLDER}/recon.log"
    banner "$*"
}
#log error of each tool
log_fail() {
    local tool="$1"
    while read -r line; do
        echo "[$(date '+%H:%M:%S')] $line" >> "${LOGS}/${tool}_fail.txt"
    done
}

# Strip protocol/www/trailing dot/path from domain input
normalize_domain() {
    local d="$1"
    d="${d#https://}"
    d="${d#http://}"
    d="${d#www.}"
    d="${d%%/*}"
    d="${d%%:*}"   # remove port if present
    d="${d%.}"     # remove trailing dot
    echo "$d"
}

# extract_sld: pull the meaningful registrable label from any domain.
# ${DOMAIN%%.*} is broken — it returns the leftmost subdomain (www, api, test)
# not the brand name. This function handles compound ccSLDs (co.uk, com.au…).
extract_sld() {
    local d="$1"
    d="${d#www.}"
    IFS='.' read -ra _LABELS <<< "$d"
    local _count="${#_LABELS[@]}"
    local _second_last="${_LABELS[$(( _count - 2 ))]}"
    local _last="${_LABELS[$(( _count - 1 ))]}"
    local _last_two="${_second_last}.${_last}"
    local _tld2='^(co|com|net|org|gov|edu|ac|me|ltd|plc|sch)\.'
    local _idx
    if [[ "$_last_two" =~ $_tld2 ]] && [[ "$_count" -ge 3 ]]; then
        _idx=$(( _count - 3 ))
    else
        _idx=$(( _count - 2 ))
    fi
    [[ "$_idx" -lt 0 ]] && _idx=0
    echo "${_LABELS[$_idx]}"
}

# build_exclude_pattern / apply_exclusions:
# grep -v -F does exact-line matching only — it cannot match subdomains of an
# excluded entry, and it cannot match https:// URLs against bare domain entries.
# These functions build an ERE pattern that handles both cases.
build_exclude_pattern() {
    [[ -z "${EXCLUDE_FILE:-}" ]] && return 0
    [[ ! -s "$EXCLUDE_FILE"  ]] && return 0
    grep -v '^[[:space:]]*$' "$EXCLUDE_FILE" | grep -v '^#' \
        | sed 's/[.]/\\./g; s/^\*\\\.//' \
        | awk '{print "(^|[./])" $1 "([/:#]|$)"}' \
        | paste -sd'|'
}

apply_exclusions() {
    local input="$1" output="$2"
    if [[ -z "${EXCLUDE_FILE:-}" ]] || [[ ! -s "${EXCLUDE_FILE}" ]]; then
        cp "$input" "$output"; return
    fi
    local pattern; pattern=$(build_exclude_pattern)
    if [[ -z "$pattern" ]]; then cp "$input" "$output"; return; fi
    local before after removed
    before=$(count_lines "$input")
    grep -Ev "$pattern" "$input" > "$output" || true
    after=$(count_lines "$output")
    removed=$(( before - after ))
    [[ "$removed" -gt 0 ]] && warn "Excluded $removed out-of-scope entries (exclude: ${EXCLUDE_FILE})"
}

# ─────────────────────────────────────────────────────────────────────────────
#  ARGUMENT PARSING
#
#  Supported forms:
#    script.sh example.com
#    script.sh example.com "Company Name"
#    script.sh example.com -e /path/to/exclude.txt
#    script.sh example.com "Company Name" -e /path/to/exclude.txt
#    EXCLUDE_FILE=/path/to/exclude.txt script.sh example.com
# ─────────────────────────────────────────────────────────────────────────────
RAW_INPUT=""
COMPANY=""
EXCLUDE_FILE="${EXCLUDE_FILE:-}"

if [[ $# -lt 1 ]]; then
    read -rp "$(echo -e "${CYAN}[?]${RESET} Enter target domain (e.g. example.com): ")" RAW_INPUT
else
    _pos=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -e|--exclude|-E)
                [[ -z "${2:-}" ]] && die "Flag $1 requires a file path argument"
                EXCLUDE_FILE="$2"; shift 2 ;;
            -e=*|--exclude=*)
                EXCLUDE_FILE="${1#*=}"; shift ;;
            -*)
                die "Unknown flag: $1  (supported: -e/--exclude <file>)" ;;
            *)
                if   [[ "$_pos" -eq 0 ]]; then RAW_INPUT="$1"
                elif [[ "$_pos" -eq 1 ]]; then COMPANY="$1"
                else die "Unexpected extra argument: $1"
                fi
                (( _pos++ )) || true; shift ;;
        esac
    done
fi

[[ -z "${RAW_INPUT:-}" ]] && die "No domain provided"

DOMAIN=$(normalize_domain "$RAW_INPUT")
[[ -z "$DOMAIN" ]] && die "Could not parse domain from: $RAW_INPUT"

if ! echo "$DOMAIN" | grep -qE "^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$"; then
    die "Domain doesn't look valid: $DOMAIN"
fi

if [[ -n "$EXCLUDE_FILE" ]]; then
    [[ -f "$EXCLUDE_FILE" ]] || die "Exclude file not found: $EXCLUDE_FILE"
    [[ -s "$EXCLUDE_FILE" ]] || warn "Exclude file is empty: $EXCLUDE_FILE"
fi
if [[ -z "$EXCLUDE_FILE" ]] && [[ -f "${BASE_DIR}/exclude.txt" ]]; then
    EXCLUDE_FILE="${BASE_DIR}/exclude.txt"
fi

# ─────────────────────────────────────────────────────────────────────────────
#  FOLDER STRUCTURE
# ─────────────────────────────────────────────────────────────────────────────
TIMESTAMP=$(date +%Y-%m-%d_%H-%M)
FOLDER="${BASE_DIR}/${DOMAIN}/${TIMESTAMP}"
SUB="${FOLDER}/subdomains"
PARAM="${FOLDER}/param"
ENDPOINTS="${FOLDER}/endpoints"
PORTS="${FOLDER}/ports"
JS="${FOLDER}/js"
CLOUD="${FOLDER}/cloud"
OSINT="${FOLDER}/osint"
VULN="${FOLDER}/vuln"
SCREENSHOTS="${FOLDER}/screenshots"
LOGS="${FOLDER}/logs"

# Create all dirs at once
mkdir -p \
    "${SUB}" "${PARAM}" "${ENDPOINTS}/ffuf" "${PORTS}" \
    "${JS}/downloads" "${CLOUD}" "${OSINT}" \
    "${VULN}" "${SCREENSHOTS}" "${LOGS}"

# Touch log file before cd so log_phase can write to it
touch "${FOLDER}/recon.log"

cd "${FOLDER}" || die "Cannot cd into ${FOLDER}"

# ─────────────────────────────────────────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────────────────────────────────────────
echo -e "${BOLD}${GREEN}"
cat << 'ASCII'
 ____  _____ ____ ___  _   _   _____ ____
|  _ \| ____/ ___/ _ \| \ | | |  ___|  _ \
| |_) |  _|| |  | | | |  \| | | |_  | |_) |
|  _ <| |__| |__| |_| | |\  | |  _| |  _ <
|_| \_\_____\____\___/|_| \_| |_|   |_| \_\
      Zero API Key Edition  v5.0
ASCII
echo -e "${RESET}"
info  "Target   : ${BOLD}${DOMAIN}${RESET}"
info  "Company  : ${BOLD}${COMPANY:-N/A}${RESET}"
info  "Exclude  : ${BOLD}${EXCLUDE_FILE:-none}${RESET}"
info  "Output   : ${FOLDER}"
info  "Started  : $(date)"
echo ""

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 0 — TOOL CHECK
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 0 — TOOL VERIFICATION"

REQUIRED_TOOLS=(
    subfinder amass findomain assetfinder
    dnsx puredns httpx nuclei katana gospider
    ffuf gau unfurl alterx
    nmap wafw00f gf uro
    whois dig curl python3
)

OPTIONAL_TOOLS=(
    waybackurls
    rustscan trufflehog theHarvester
    asnmap mapcidr s3scanner cloud_enum
    arjun paramspider
    uncover notify
    git pip3
)

MISSING_REQUIRED=()

info "Required tools:"
for t in "${REQUIRED_TOOLS[@]}"; do
    if check_tool "$t"; then
        echo -e "  ${GREEN}✓${RESET} $t"
    else
        echo -e "  ${RED}✗ MISSING${RESET} $t"
        MISSING_REQUIRED+=("$t")
    fi
done

info "Optional tools:"
for t in "${OPTIONAL_TOOLS[@]}"; do
    if check_tool "$t"; then
        echo -e "  ${GREEN}✓${RESET} $t"
    else
        echo -e "  ${YELLOW}✗${RESET} $t (skip)"
    fi
done

info "Script-based tools (auto-installing if missing):"

# Auto-clone and pip-install a Python tool from GitHub if not already present.
# Arguments: display-name  local-script-path  git-clone-url  requirements-file
auto_install_pytool() {
    local name="$1"
    local script_path="$2"
    local repo_url="$3"
    local req_file="$4"
    local install_dir
    install_dir="$(dirname "$script_path")"

    if [[ -f "$script_path" ]]; then
        echo -e "  ${GREEN}✓${RESET} $name: $script_path"
        return 0
    fi

    echo -e "  ${YELLOW}↓${RESET} $name not found — attempting install..."

    if ! check_tool "git"; then
        echo -e "  ${RED}✗${RESET} $name install skipped — git not installed"
        return 1
    fi

    mkdir -p "$install_dir" 2>/dev/null
    if git clone --depth 1 "$repo_url" "$install_dir" \
            2> >(log_fail "${name}_clone"); then
        echo -e "  ${GREEN}✓${RESET} $name cloned to $install_dir"
    else
        echo -e "  ${RED}✗${RESET} $name git clone failed — skipping"
        return 1
    fi

    # Install Python dependencies if a requirements file exists
    if [[ -f "${install_dir}/${req_file}" ]]; then
        if check_tool "pip3"; then
            pip3 install -r "${install_dir}/${req_file}" --quiet \
                2> >(log_fail "${name}_pip") \
                && echo -e "  ${GREEN}✓${RESET} $name dependencies installed" \
                || echo -e "  ${YELLOW}!${RESET} $name pip install had warnings — tool may still work"
        else
            echo -e "  ${YELLOW}!${RESET} pip3 not found — $name dependencies not installed"
        fi
    fi

    [[ -f "$script_path" ]] \
        && echo -e "  ${GREEN}✓${RESET} $name ready: $script_path" \
        || echo -e "  ${RED}✗${RESET} $name install incomplete — script not found at $script_path"
}

auto_install_pytool \
    "LinkFinder" \
    "$LINKFINDER" \
    "https://github.com/GerbenJavado/LinkFinder.git" \
    "requirements.txt"

auto_install_pytool \
    "SecretFinder" \
    "$SECRETFINDER" \
    "https://github.com/m4ll0k/SecretFinder.git" \
    "requirements.txt"

info "Wordlists / resolvers:"
[[ -f "$RESOLVERS" ]] \
    && echo -e "  ${GREEN}✓${RESET} Resolvers: $RESOLVERS" \
    || echo -e "  ${YELLOW}✗${RESET} Resolvers missing — bruteforce will skip"

# ── Auto-download missing wordlists ──────────────────────────────────────────
mkdir -p "$HOME/wordlists"

auto_download() {
    local name="$1" path="$2" url="$3"
    if [[ -f "$path" ]]; then
        echo -e "  ${GREEN}✓${RESET} $name: $path"
    else
        echo -e "  ${YELLOW}↓${RESET} $name missing — downloading..."
        if curl -fsSL --max-time 120 -o "$path" "$url" 2> >(log_fail "autodownload"); then
            echo -e "  ${GREEN}✓${RESET} $name downloaded: $path ($(wc -l < "$path") lines)"
        else
            echo -e "  ${RED}✗${RESET} $name download failed — that phase will skip"
        fi
    fi
}

# DNS bruteforce wordlist — subdomains-top1million-5000 from SecLists
auto_download \
    "DNS wordlist" \
    "$WORDLIST_DNS" \
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt"

# Directory fuzzing wordlist — dirsearch default wordlist
auto_download \
    "Dir wordlist" \
    "$WORDLIST_DIR" \
    "https://raw.githubusercontent.com/maurosoria/dirsearch/master/db/dicc.txt"

# Cloud bucket wordlist — assetnote CDN (SecLists s3-buckets.txt path 404'd)
auto_download \
    "Bucket wordlist" \
    "$WORDLIST_BUCKETS" \
    "https://wordlists-cdn.assetnote.io/data/manual/best-bucket-wordlist.txt"

if [[ ${#MISSING_REQUIRED[@]} -gt 0 ]]; then
    err "Missing required tools: ${MISSING_REQUIRED[*]}"
    err "Install them then re-run. Aborting."
    exit 1
fi

success "All required tools present — starting recon"

# ─────────────────────────────────────────────────────────────────────────────
#  NUCLEI TEMPLATE CHECK
#  Runs before Phase 1. Nuclei is first called in Phase 9 (takeover check).
#  Without templates all nuclei phases fail with:
#    [FTL] Could not run nuclei: no templates provided for scan
# ─────────────────────────────────────────────────────────────────────────────
NUCLEI_TEMPLATES_DIR="${NUCLEI_TEMPLATES_DIR:-$HOME/.local/share/nuclei-templates}"
if [[ ! -d "$NUCLEI_TEMPLATES_DIR" ]] || [[ -z "$(ls -A "$NUCLEI_TEMPLATES_DIR" 2>/dev/null)" ]]; then
    info "Nuclei templates not found — installing now (one-time, ~200MB)..."
    nuclei -update-templates -silent 2> >(log_fail "template_install") \
        && success "Nuclei templates installed: $NUCLEI_TEMPLATES_DIR" \
        || warn "Nuclei template install failed — all nuclei scans will be skipped"
else
    info "Nuclei templates: $NUCLEI_TEMPLATES_DIR"
fi
echo ""

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 1 — WHOIS & DNS RECON
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 1 — WHOIS & DNS RECON"

info "Running whois..."
whois "$DOMAIN" > "${OSINT}/whois.txt" 2> >(log_fail "whois") || warn "whois failed"

info "Collecting DNS records..."
for rtype in A AAAA MX NS TXT SOA CNAME CAA; do
    dig +short "$DOMAIN" "$rtype" 2> >(log_fail "digdns") > "${OSINT}/dns-${rtype}.txt" || true
done

info "Attempting zone transfer (usually blocked, sometimes not)..."
while IFS= read -r ns; do
    [[ -z "$ns" ]] && continue
    dig axfr "$DOMAIN" "@${ns}" 2> >(log_fail "dig_axfr") >> "${OSINT}/zone-transfer.txt" || true
done < <(dig +short "$DOMAIN" NS  2> >(log_fail "dig") | sed 's/\.$//')

info "Extracting SPF/DMARC records..."
dig +short TXT "$DOMAIN" 2> >(log_fail "dig_txt") \
    | grep -i "v=spf\|v=DMARC" \
    > "${OSINT}/spf-dmarc.txt" 2> >(log_fail "spf_dmarc") || true

# theHarvester — email/host harvesting from free sources
if optional_tool "theHarvester"; then
    info "Running theHarvester (free sources)..."
    theHarvester \
        -d "$DOMAIN" \
        -b duckduckgo,certspotter,rapiddns,dnsdumpster,crtsh,hackertarget,otx \
        -f "${OSINT}/harvester" \
        2> >(log_fail "theharvester") || warn "theHarvester failed or returned no results"
fi

cat "${OSINT}"/dns-*.txt 2> >(log_fail "cat_failed_dns") | sort -u > "${OSINT}/all-dns.txt"
success "WHOIS + DNS collected"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 2 — PASSIVE SUBDOMAIN ENUMERATION
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 2 — PASSIVE SUBDOMAIN ENUMERATION"

info "Launching all passive sources in parallel..."

# --- Dedicated tools ---

subfinder -d "$DOMAIN" -all -recursive -silent \
    -o "${SUB}/subfinder.txt" 2> >(log_fail "subfinder") &
PIDS=("$!")

amass enum -passive -d "$DOMAIN" \
    -o "${SUB}/amass.txt" 2> >(log_fail "amass_enum") &
PIDS+=("$!")

findomain -t "$DOMAIN" --quiet \
    2> >(log_fail "findomain") > "${SUB}/findomain.txt" &
PIDS+=("$!")

assetfinder --subs-only "$DOMAIN" \
    > "${SUB}/assetfinder.txt" 2> >(log_fail "assetfinder") &
PIDS+=("$!")

# --- curl-based free sources (each with a small sleep to avoid 429) ---

# crt.sh — Certificate Transparency logs
(
    sleep 1
    CRTSH_JSON=$(curl -s --max-time 30 --retry 2 \
        -H "User-Agent: $USER_AGENT" \
        "https://crt.sh/?q=%25.${DOMAIN}&output=json" 2> >(log_fail "crtsh"))
    echo "$CRTSH_JSON" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    seen = set()
    for e in data:
        for name in e.get('name_value','').split('\n'):
            name = name.strip().lstrip('*.')
            if name and name not in seen:
                seen.add(name)
                print(name)
except Exception:
    pass
" 2> >(log_fail "crtsh") \
        | grep -E "\.${DOMAIN}$" \
        | sort -u > "${SUB}/crtsh.txt"
) &
PIDS+=("$!")

# HackerTarget — 100 free req/day, no key
(
    sleep 2
    curl -s --max-time 15 \
        -H "User-Agent: $USER_AGENT" \
        "https://api.hackertarget.com/hostsearch/?q=${DOMAIN}" \
    | cut -d',' -f1 \
    | grep -E "\.${DOMAIN}$" \
    | sort -u > "${SUB}/hackertarget.txt"
) 2> >(log_fail "hackertarget") &
PIDS+=("$!")

# RapidDNS — HTML scrape
(
    sleep 3
    curl -s --max-time 15 \
        -H "User-Agent: $USER_AGENT" \
        "https://rapiddns.io/subdomain/${DOMAIN}?full=1" \
    | grep -oE "[a-zA-Z0-9._-]+\.${DOMAIN}" \
    | sort -u > "${SUB}/rapiddns.txt"
) 2> >(log_fail "rapiddns") &
PIDS+=("$!")

# ThreatCrowd — public JSON API, no key
(
    sleep 2
    TC_JSON=$(curl -s --max-time 15 \
        -H "User-Agent: $USER_AGENT" \
        "https://www.threatcrowd.org/searchApi/v2/domain/report/?domain=${DOMAIN}" 2> >(log_fail "threatcrowd"))
    echo "$TC_JSON" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    for s in d.get('subdomains', []):
        print(s)
except Exception:
    pass
" 2> >(log_fail "threatcrowds") \
        | grep -E "\.${DOMAIN}$" \
        | sort -u > "${SUB}/threatcrowd.txt"
) &
PIDS+=("$!")

# URLScan.io — free search API, no key required
(
    sleep 3
    URLSCAN_JSON=$(curl -s --max-time 15 \
        -H "User-Agent: $USER_AGENT" \
        "https://urlscan.io/api/v1/search/?q=domain:${DOMAIN}&size=200" 2> >(log_fail "urlscan"))
    echo "$URLSCAN_JSON" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    for r in d.get('results', []):
        dom = r.get('page', {}).get('domain', '')
        if dom:
            print(dom)
except Exception:
    pass
" 2> >(log_fail "urlscans") \
        | grep -E "\.${DOMAIN}$" \
        | sort -u > "${SUB}/urlscan.txt"
) &
PIDS+=("$!")

# BufferOver — free, no key
(
    sleep 2
    BUFOVER_JSON=$(curl -s --max-time 15 \
        -H "User-Agent: $USER_AGENT" \
        "https://dns.bufferover.run/dns?q=.${DOMAIN}" 2> >(log_fail "bufferover"))
    echo "$BUFOVER_JSON" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    for r in d.get('FDNS_A', []) + d.get('RDNS', []):
        parts = r.split(',')
        if len(parts) > 1:
            print(parts[1])
except Exception:
    pass
" 2> >(log_fail "bufferovers") \
        | grep -E "\.${DOMAIN}$" \
        | sort -u > "${SUB}/bufferover.txt"
) &
PIDS+=("$!")

# Wait for all background jobs
wait "${PIDS[@]}" 2> >(log_fail "backgroundjobs") || true

success "All passive sources done"

# Combine and clean — only valid FQDN subdomains of our target
info "Combining passive results..."
safe_cat "${SUB}"/*.txt \
    | sed 's/\*\.//g' \
    | tr '[:upper:]' '[:lower:]' \
    | grep -E "^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+${DOMAIN}$" \
    | sort -u > "${SUB}/passive-subs.txt"

success "Passive unique subdomains: $(count_lines "${SUB}/passive-subs.txt")"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 3 — DNS RESOLUTION
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 3 — DNS RESOLUTION"

if [[ -s "${SUB}/passive-subs.txt" ]]; then
    info "Resolving passive subdomains..."
    dnsx \
        -l "${SUB}/passive-subs.txt" \
        -silent \
        -threads "$THREADS_DNS" \
        -a -cname -resp \
        -o "${SUB}/resolved-passive.txt" 2> >(log_fail "dnsresolution") || warn "dnsx resolution failed"
    success "Resolved (passive): $(count_lines "${SUB}/resolved-passive.txt")"
else
    warn "No passive subdomains to resolve"
    touch "${SUB}/resolved-passive.txt"
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 4 — ACTIVE DNS BRUTEFORCE
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 4 — ACTIVE DNS BRUTEFORCE"

touch "${SUB}/brute.txt"   # ensure file always exists for later merges

if [[ -f "$WORDLIST_DNS" && -f "$RESOLVERS" ]]; then
    info "Bruteforcing subdomains with puredns..."
    puredns bruteforce "$WORDLIST_DNS" "$DOMAIN" \
        -r "$RESOLVERS" \
        --skip-validation \
        -w "${SUB}/brute.txt" 2> >(log_fail "bruteforce") || warn "puredns bruteforce failed"
    success "Bruteforce found: $(count_lines "${SUB}/brute.txt")"
else
    [[ ! -f "$WORDLIST_DNS" ]] && warn "DNS wordlist not found: $WORDLIST_DNS — skipping bruteforce"
    [[ ! -f "$RESOLVERS" ]]   && warn "Resolvers not found: $RESOLVERS — skipping bruteforce"
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 5 — SMART PERMUTATIONS
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 5 — SMART PERMUTATIONS"

touch "${SUB}/resolved-permutations.txt"   # ensure always exists

if [[ -s "${SUB}/resolved-passive.txt" ]]; then
    info "Generating permutations with alterx..."
    # Feed only the hostname column (field 1) to alterx
    awk '{print $1}' "${SUB}/resolved-passive.txt" 2> >(log_fail "awk") \
        | alterx -silent 2> >(log_fail "alterx") \
        > "${SUB}/permutations-raw.txt" || warn "alterx failed"

    if [[ -s "${SUB}/permutations-raw.txt" ]]; then
        info "Resolving permutations..."
        dnsx \
            -l "${SUB}/permutations-raw.txt" \
            -silent \
            -threads "$THREADS_DNS" \
            -o "${SUB}/resolved-permutations.txt" 2> >(log_fail "permutation_resoltion_failed") || warn "permutation resolution failed"
        success "Permutations resolved: $(count_lines "${SUB}/resolved-permutations.txt")"
    fi
else
    warn "No resolved passives to permute — skipping"
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 6 — HISTORICAL URL MINING
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 6 — HISTORICAL URL MINING"

touch "${FOLDER}/wayback-all.txt"
touch "${FOLDER}/gau-urls.txt"
touch "${FOLDER}/waybackurls-urls.txt"

info "Pulling historical URLs with gau..."
(
    gau "$DOMAIN" \
        --threads 5 \
        --subs \
        --blacklist png,jpg,gif,jpeg,ico,css,woff,woff2,ttf,svg,eot,mp4,zip,pdf \
        2> >(log_fail "gau") > "${FOLDER}/gau-urls.txt" || true
) &
P1=$!

# waybackurls is optional — use if installed, skip silently if not
if check_tool "waybackurls"; then
    info "Also running waybackurls..."
    (
        waybackurls "$DOMAIN" \
            2> >(log_fail "waybackurls") > "${FOLDER}/waybackurls-urls.txt" || true
    ) &
    P2=$!
    wait "$P1" "$P2" 2> >(log_fail "job1_2_waited") || true
else
    wait "$P1" 2> >(log_fail "error") || true
    warn "waybackurls not installed — using gau only (install: go install github.com/tomnomnom/waybackurls@latest)"
fi

# Merge wayback sources
safe_cat "${FOLDER}/gau-urls.txt" "${FOLDER}/waybackurls-urls.txt" \
    | sort -u > "${FOLDER}/wayback-all.txt"

WAYBACK_COUNT=$(count_lines "${FOLDER}/wayback-all.txt")
success "Total wayback URLs: $WAYBACK_COUNT"

# Extract new subdomains hidden in wayback URLs
if [[ "$WAYBACK_COUNT" -gt 0 ]]; then
    cat "${FOLDER}/wayback-all.txt" \
        | unfurl domains 2> >(log_fail "unfurl") \
        | grep -E "\.${DOMAIN}$" \
        | sort -u > "${SUB}/wayback-subs.txt"

    if [[ -s "${SUB}/wayback-subs.txt" ]]; then
        dnsx \
            -l "${SUB}/wayback-subs.txt" \
            -silent -threads "$THREADS_DNS" \
            -o "${SUB}/resolved-wayback.txt" 2> >(log_fail "wayback_sub_resol") || warn "wayback sub resolution failed"
        success "Wayback subdomains resolved: $(count_lines "${SUB}/resolved-wayback.txt")"
    fi
fi

touch "${SUB}/resolved-wayback.txt"

# Pull JS URLs from wayback
cat "${FOLDER}/wayback-all.txt" 2> >(log_fail "cat_js_from_wayback") \
    | grep -iE "\.js(\?|$)" \
    | grep -iv "\.json" \
    | sort -u > "${JS}/wayback-js-urls.txt"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 7 — ASN & NETWORK DISCOVERY
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 7 — ASN & NETWORK DISCOVERY"

touch "${PORTS}/ips-from-asn.txt"   # ensure always exists

if [[ -n "$COMPANY" ]]; then
    info "ASN discovery via amass intel for: $COMPANY"
    amass intel -org "$COMPANY" \
        -o "${OSINT}/asn-raw.txt" 2> >(log_fail "amass_intel") || warn "amass intel -org failed"

    if [[ -s "${OSINT}/asn-raw.txt" ]]; then
        # Extract AS numbers like AS12345
        ASN_LIST=$(grep -oE "AS[0-9]+" "${OSINT}/asn-raw.txt" \
            | sort -u | tr '\n' ',' | sed 's/,$//')

        if [[ -n "$ASN_LIST" ]]; then
            info "Looking up CIDRs for ASNs: $ASN_LIST"
            amass intel -asn "$ASN_LIST" \
                -o "${OSINT}/cidr-from-asn.txt" 2> >(log_fail "amass_intel_asn") || warn "amass intel -asn failed"
        fi
    fi
else
    # Even without company, try ASN from domain IP
    TARGET_IP=$(dig +short A "$DOMAIN" 2> >(log_fail "dig_asn") | grep -E "^[0-9]{1,3}\." | head -1)
    if [[ -n "$TARGET_IP" ]]; then
        info "Deriving ASN from IP: $TARGET_IP"
        amass intel -addr "$TARGET_IP" \
            -o "${OSINT}/asn-from-ip.txt" 2> >(log_fail "amass_intel_ip") || warn "amass intel -addr failed"
    fi
fi

# asnmap — fast ASN → CIDR (uses BGP data, no API key)
if optional_tool "asnmap"; then
    info "Running asnmap for CIDR ranges..."
    asnmap -d "$DOMAIN" \
        -o "${OSINT}/asnmap-cidrs.txt" 2> >(log_fail "asnmap") || warn "asnmap failed"
fi

# Expand CIDRs to individual IPs and do reverse DNS
if optional_tool "mapcidr"; then
    # Pick best available CIDR file
    CIDR_FILE=""
    [[ -s "${OSINT}/cidr-from-asn.txt" ]] && CIDR_FILE="${OSINT}/cidr-from-asn.txt"
    [[ -s "${OSINT}/asnmap-cidrs.txt" ]]  && CIDR_FILE="${OSINT}/asnmap-cidrs.txt"

    if [[ -n "$CIDR_FILE" ]]; then
        info "Expanding CIDRs to IPs..."
        mapcidr -cidr "$CIDR_FILE" \
            -o "${PORTS}/ips-from-asn.txt" 2> >(log_fail "mapcidr") || warn "mapcidr failed"

        if [[ -s "${PORTS}/ips-from-asn.txt" ]]; then
            info "Reverse DNS on ASN IPs..."
            dnsx \
                -l "${PORTS}/ips-from-asn.txt" \
                -ptr -silent \
                -o "${OSINT}/ptr-records.txt" 2> >(log_fail "PTR_lookup") || warn "PTR lookup failed"

            # Feed PTR results that match our domain back into subdomain pool
            if [[ -s "${OSINT}/ptr-records.txt" ]]; then
                grep -i "$DOMAIN" "${OSINT}/ptr-records.txt" 2> >(log_fail "PTR_lookup_records") \
                    | grep -oE "([a-zA-Z0-9_-]+\.)+${DOMAIN}" \
                    | sort -u >> "${SUB}/passive-subs.txt" || true
            fi
        fi
        success "ASN/CIDR/IP/PTR done"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 8 — COMBINE ALL SUBDOMAINS & SCOPE FILTER
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 8 — COMBINE & SCOPE FILTER"

info "Merging all resolved subdomain sources..."
safe_cat \
    "${SUB}/resolved-passive.txt" \
    "${SUB}/brute.txt" \
    "${SUB}/resolved-permutations.txt" \
    "${SUB}/resolved-wayback.txt" \
    | grep -oE "([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+${DOMAIN}" \
    | tr '[:upper:]' '[:lower:]' \
    | sort -u > "${SUB}/all-resolved.txt"

TOTAL_RESOLVED=$(count_lines "${SUB}/all-resolved.txt")
success "Total resolved (all sources): $TOTAL_RESOLVED"

apply_exclusions "${SUB}/all-resolved.txt" "${SUB}/inscope.txt"

success "In-scope subdomains: $(count_lines "${SUB}/inscope.txt")"

success "In-scope subdomains: $(count_lines "${SUB}/inscope.txt")"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 9 — SUBDOMAIN TAKEOVER
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 9 — SUBDOMAIN TAKEOVER CHECK"

touch "${VULN}/nuclei-takeover.txt"

if [[ -s "${SUB}/inscope.txt" ]]; then
    info "Checking for subdomain takeovers..."
    nuclei \
        -l "${SUB}/inscope.txt" \
        -t takeover/ \
        -c 25 \
        -rl 60 \
        -bulk-size 25 \
        -max-host-error 30 \
        -silent \
        -o "${VULN}/nuclei-takeover.txt" 2> >(log_fail "nuclei_takeover_scan") || warn "nuclei takeover scan failed"

    TAKEOVER_COUNT=$(count_lines "${VULN}/nuclei-takeover.txt")
    if [[ "$TAKEOVER_COUNT" -gt 0 ]]; then
        success "⚠  POTENTIAL TAKEOVERS: $TAKEOVER_COUNT — ${VULN}/nuclei-takeover.txt"
    else
        info "No takeovers found"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 10 — HTTP PROBING & FINGERPRINTING
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 10 — HTTP PROBING & FINGERPRINTING"

touch "${SUB}/live-urls.txt"

if [[ ! -s "${SUB}/inscope.txt" ]]; then
    warn "No in-scope subdomains — skipping HTTP probing"
else
    info "Probing standard ports (80/443)..."
    httpx \
        -l "${SUB}/inscope.txt" \
        -title -status-code -tech-detect -web-server \
        -content-length -cdn -ip -cname \
        -follow-redirects \
        -threads "$THREADS_HTTP" \
        -rate-limit 50 \
        -H "User-Agent: $USER_AGENT" \
        -o "${SUB}/live-full.txt" 2> >(log_fail "httpx_standard_ports") || warn "httpx standard ports failed"

    info "Probing non-standard ports..."
    httpx \
        -l "${SUB}/inscope.txt" \
        -ports 8080,8000,8888,8443,3000,5000,4443,9000,9090,9443,7443,6443 \
        -title -status-code -tech-detect \
        -threads "$THREADS_HTTP" \
        -rate-limit 50 \
        -H "User-Agent: $USER_AGENT" \
        -o "${SUB}/live-nonstandard.txt" 2> >(log_fail "httpx_non_standard_ports") || warn "httpx non-standard ports failed"

    # Merge all live results
    safe_cat "${SUB}/live-full.txt" "${SUB}/live-nonstandard.txt" \
        | sort -u > "${SUB}/live-all.txt"

    # Filter interesting status codes
    grep -E "\[200\]|\[204\]|\[301\]|\[302\]|\[307\]|\[401\]|\[403\]|\[500\]|\[503\]" \
        "${SUB}/live-all.txt" 2> >(log_fail "grep_live_filtered") > "${SUB}/live-filtered.txt" || true

    # Extract clean URLs — first field only
    awk '{print $1}' "${SUB}/live-filtered.txt" 2> >(log_fail "awk_live_filtered") \
        | grep -E "^https?://" \
        | sort -u > "${SUB}/live-urls-raw.txt"

    # Second exclusion pass — live-urls have https:// prefix so they were not
    # matched by the bare-domain inscope.txt filter. apply_exclusions handles
    # URL format via the [/] char class in the generated pattern.
    apply_exclusions "${SUB}/live-urls-raw.txt" "${SUB}/live-urls.txt"

    LIVE=$(count_lines "${SUB}/live-urls.txt")
    success "Live hosts: $LIVE"

    # WAF detection — network-based, no API key
    if optional_tool "wafw00f" && [[ "$LIVE" -gt 0 ]]; then
        info "Detecting WAFs (first 20 hosts)..."
        {
            while IFS= read -r url; do
                wafw00f "$url" 2> >(log_fail "waf_tection") || true
            done < <(head -20 "${SUB}/live-urls.txt")
        } > "${OSINT}/waf-results.txt"
        success "WAF detection done"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 11 — SCREENSHOTS
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 11 — SCREENSHOTS"

if [[ -s "${SUB}/live-urls.txt" ]]; then
    info "Taking screenshots (requires chromium/chrome)..."
    httpx \
        -l "${SUB}/live-urls.txt" \
        -screenshot \
        -screenshot-path "${SCREENSHOTS}" \
        -rate-limit 50 \
        -threads "$THREADS_HTTP" \
        -H "User-Agent: $USER_AGENT" \
        -o "${SCREENSHOTS}/index.txt" 2> >(log_fail "screenshots") || warn "Screenshots failed — is chromium installed?"
    success "Screenshots saved: ${SCREENSHOTS}"
else
    warn "No live hosts — skipping screenshots"
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 12 — PORT SCANNING
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 12 — PORT SCANNING & SERVICE ENUM"

touch "${PORTS}/all-ips.txt"
touch "${PORTS}/open-ports.txt"

if [[ -s "${SUB}/inscope.txt" ]]; then
    info "Resolving hostnames to IPs..."
    dnsx \
        -l "${SUB}/inscope.txt" \
        -a -resp-only -silent \
        -threads "$THREADS_DNS" \
        -o "${PORTS}/ips-from-subs.txt" 2> >(log_fail "ip_resoltution") || warn "IP resolution failed"

    # Merge with ASN IPs
    safe_cat "${PORTS}/ips-from-subs.txt" "${PORTS}/ips-from-asn.txt" \
        | grep -E "^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$" \
        | sort -u > "${PORTS}/all-ips.txt"

    IP_COUNT=$(count_lines "${PORTS}/all-ips.txt")
    info "Unique IPs to scan: $IP_COUNT"

    if [[ "$IP_COUNT" -gt 0 ]]; then

        # RustScan for fast port discovery
        if optional_tool "rustscan"; then
            info "Running RustScan..."
            rustscan \
                -a "${PORTS}/all-ips.txt" \
                --ulimit 5000 \
                --batch-size 500 \
                -- -Pn -sV \
                -oN "${PORTS}/rustscan.txt" 2> >(log_fail "rustscan") || warn "RustScan failed"
        fi

        # Extract open ports from rustscan for targeted nmap
        OPEN_PORTS=""
        if [[ -s "${PORTS}/rustscan.txt" ]]; then
            OPEN_PORTS=$(grep -oE "[0-9]+/tcp" "${PORTS}/rustscan.txt" 2> >(log_fail "open__rustscan_ports") \
                | cut -d'/' -f1 \
                | sort -un \
                | tr '\n' ',' \
                | sed 's/,$//')
        fi

        if [[ -n "$OPEN_PORTS" ]]; then
            info "Nmap targeted scan on: $OPEN_PORTS"
            nmap \
                -iL "${PORTS}/all-ips.txt" \
                -p "$OPEN_PORTS" \
                -sV -sC -Pn -T4 \
                --min-rate 1000 \
                --open \
                -oA "${PORTS}/nmap-targeted" 2> >(log_fail "nmap_targeted") || warn "Nmap targeted scan failed"
        else
            info "Nmap top-1000 scan (no rustscan results)..."
            nmap \
                -iL "${PORTS}/all-ips.txt" \
                --top-ports 1000 \
                -sV -sC -Pn -T4 \
                --min-rate 1000 \
                --open \
                -oA "${PORTS}/nmap-top1000" 2> >(log_fail "nmap_top_1000") || warn "Nmap top-1000 failed"
        fi

        grep "open" "${PORTS}"/nmap*.nmap 2> >(log_fail "grep_ports") \
            | sort -u > "${PORTS}/open-ports.txt" || true

        success "Port scan done — open ports found: $(count_lines "${PORTS}/open-ports.txt")"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 13 — DIRECTORY & ENDPOINT DISCOVERY
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 13 — DIRECTORY & ENDPOINT DISCOVERY"

touch "${ENDPOINTS}/all-endpoints.txt"

if [[ ! -s "${SUB}/live-urls.txt" ]]; then
    warn "No live URLs — skipping endpoint discovery"
else
    # katana — deep JS-aware crawl
    info "Deep crawling with katana..."
    katana \
        -list "${SUB}/live-urls.txt" \
        -depth 3 \
        -js-crawl \
        -silent \
        -c 25 \
        -p 15 \
        -rate-limit 150 \
        -H "User-Agent: $USER_AGENT" \
        -o "${ENDPOINTS}/katana.txt" 2> >(log_fail "katana") || warn "katana failed"

    # gospider — spider + form extraction
    info "Spidering with gospider..."
    gospider \
        -S "${SUB}/live-urls.txt" \
        --depth 3 \
        -t 10 \
        --delay 600 \
        -H "User-Agent: $USER_AGENT" \
        -o "${ENDPOINTS}/gospider-raw" 2> >(log_fail "gospider") || warn "gospider failed"

    # Extract URLs from gospider output directory
    if [[ -d "${ENDPOINTS}/gospider-raw" ]]; then
        grep -rEoh "https?://[^\"' >]+" "${ENDPOINTS}/gospider-raw/" 2> >(log_fail "grep_gospider") \
            | sort -u > "${ENDPOINTS}/gospider.txt" || true
    fi
    touch "${ENDPOINTS}/gospider.txt"

    # ffuf directory bruteforce — one job per live host
    if [[ -f "$WORDLIST_DIR" ]]; then
        info "ffuf directory bruteforce on $(count_lines "${SUB}/live-urls.txt") hosts..."
        while IFS= read -r url; do
            # Make a safe filename from the URL
            SAFE_NAME=$(echo "$url" | sed 's|https\?://||;s|[/: ]|_|g' | cut -c1-80)
            ffuf \
                -w "$WORDLIST_DIR" \
                -u "${url}/FUZZ" \
                -H "User-Agent: $USER_AGENT" \
                -mc 200,204,301,302,307,401,403,500 \
                -ac \
                -rate 40 \
                -t "$THREADS_FFUF" \
                -noninteractive \
                -of json \
                -o "${ENDPOINTS}/ffuf/${SAFE_NAME}.json" \
                -s 2> >(log_fail "ffuf") || true
        done < "${SUB}/live-urls.txt"
        success "ffuf complete"
    else
        warn "No directory wordlist — skipping ffuf"
    fi

    # Parse ffuf JSON results
    find "${ENDPOINTS}/ffuf" -name "*.json" 2> >(log_fail "parse_ffuf") \
        | while IFS= read -r jf; do
            python3 - "$jf" << 'PYEOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    for r in d.get("results", []):
        u = r.get("url", "")
        if u:
            print(u)
except Exception:
    pass
PYEOF
        done | sort -u > "${ENDPOINTS}/ffuf-urls.txt"

    # Merge ALL endpoint sources
    safe_cat \
        "${ENDPOINTS}/katana.txt" \
        "${ENDPOINTS}/gospider.txt" \
        "${ENDPOINTS}/ffuf-urls.txt" \
        "${FOLDER}/wayback-all.txt" \
        | grep -oE "https?://[^\"' >]+" \
        | sort -u > "${ENDPOINTS}/all-endpoints.txt"

    ENDPOINT_COUNT=$(count_lines "${ENDPOINTS}/all-endpoints.txt")
    success "Total unique endpoints: $ENDPOINT_COUNT"

    # Flag sensitive paths
    grep -Ei \
        "\.git$|\.env$|\.bak$|\.zip$|\.sql$|\.log$|\.conf$|\.key$|\.pem$|\
backup|/config|/admin|/debug|/dashboard|/login|/console|/test|/dev|\
swagger|api-docs|openapi|graphql|phpinfo|wp-admin|wp-config|\
jenkins|jira|confluence|kibana|grafana|elastic|\.DS_Store|\
/.git/|/.svn/|/.hg/|/WEB-INF/|/actuator|/heapdump|/env|/trace|\
/manager|/phpmyadmin|/panel|/cpanel|/server-status|/server-info" \
        "${ENDPOINTS}/all-endpoints.txt" 2> >(log_fail "sensitve_flags") \
        | sort -u > "${ENDPOINTS}/sensitive.txt" || true

    success "Sensitive paths flagged: $(count_lines "${ENDPOINTS}/sensitive.txt")"
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 14 — JS ANALYSIS & SECRET HUNTING
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 14 — JS ANALYSIS & SECRET HUNTING"

touch "${JS}/live-js.txt"
touch "${JS}/js-endpoints.txt"
touch "${JS}/potential-secrets.txt"

# Collect all JS URLs from every source
safe_cat \
    "${ENDPOINTS}/all-endpoints.txt" \
    "${FOLDER}/wayback-all.txt" \
    "${JS}/wayback-js-urls.txt" \
    | grep -iE "\.js(\?[^\"' >]*)?$" \
    | grep -iv "\.json" \
    | sort -u > "${JS}/js-urls-raw.txt"

JS_RAW=$(count_lines "${JS}/js-urls-raw.txt")
info "JS URLs collected: $JS_RAW"

if [[ "$JS_RAW" -gt 0 ]]; then
    # Probe which are alive
    info "Probing live JS files..."
    httpx \
        -l "${JS}/js-urls-raw.txt" \
        -silent \
        -mc 200 \
        -H "User-Agent: $USER_AGENT" \
        -rate-limit 50 \
        -threads "$THREADS_HTTP" \
        -o "${JS}/live-js.txt" 2> >(log_fail "js_probing") || warn "JS probing failed"

    JS_LIVE=$(count_lines "${JS}/live-js.txt")
    info "Live JS files: $JS_LIVE"

    # Download JS files
    if [[ "$JS_LIVE" -gt 0 ]]; then
        info "Downloading JS files..."
        while IFS= read -r jsurl; do
            SAFE=$(printf '%s' "$jsurl" | md5sum | cut -d' ' -f1)
            curl -s -L \
                -H "User-Agent: $USER_AGENT" \
                --max-time 10 \
                -o "${JS}/downloads/${SAFE}.js" \
                "$jsurl" 2> >(log_fail "js_url") || true
        done < "${JS}/live-js.txt"

        JS_DL=$(find "${JS}/downloads" -name "*.js" 2> >(log_fail "js_url_findings") | wc -l)
        success "Downloaded: $JS_DL JS files"

        # LinkFinder — extract relative/absolute endpoints from JS
        if [[ -f "$LINKFINDER" ]]; then
            info "Running LinkFinder..."
            while IFS= read -r jsf; do
                python3 "$LINKFINDER" -i "$jsf" -o cli 2> >(log_fail "linkfinder") || true
            done < <(find "${JS}/downloads" -name "*.js") \
                | grep -Ev "^(#|$)" \
                | sort -u > "${JS}/js-endpoints.txt"
            success "LinkFinder: $(count_lines "${JS}/js-endpoints.txt") endpoints"
        fi

        # SecretFinder — regex-based secret detection in JS
        if [[ -f "$SECRETFINDER" ]]; then
            info "Running SecretFinder..."
            while IFS= read -r jsf; do
                python3 "$SECRETFINDER" -i "$jsf" -o cli 2> >(log_fail "secretfinder") || true
            done < <(find "${JS}/downloads" -name "*.js") \
                > "${JS}/secrets-secretfinder.txt"
            success "SecretFinder: $(count_lines "${JS}/secrets-secretfinder.txt") findings"
        fi

        # Grep-based secret patterns — works with no extra tools
        info "Grep-based secret hunting in JS..."
        grep -rEih \
            "api[_-]?key[[:space:]]*[=:][[:space:]]*['\"][a-zA-Z0-9_./-]{16,}['\"]|\
api[_-]?secret[[:space:]]*[=:][[:space:]]*['\"][a-zA-Z0-9_./-]{16,}['\"]|\
(aws_access_key_id|aws_secret_access_key)[[:space:]]*[=:][[:space:]]*['\"]?[A-Z0-9/+]{20,}['\"]?|\
AKIA[A-Z0-9]{16}|\
bearer[[:space:]]+[a-zA-Z0-9._-]{20,}|\
private[_-]?key[[:space:]]*[=:][[:space:]]*['\"][^'\"]{20,}['\"]|\
password[[:space:]]*=[[:space:]]*['\"][^'\"]{8,}['\"]|\
secret[_-]?key[[:space:]]*[=:][[:space:]]*['\"][^'\"]{16,}['\"]|\
client[_-]?secret[[:space:]]*[=:][[:space:]]*['\"][^'\"]{16,}['\"]|\
db_pass(word)?[[:space:]]*[=:][[:space:]]*['\"][^'\"]{8,}['\"]|\
ghp_[a-zA-Z0-9]{36}|\
gho_[a-zA-Z0-9]{36}|\
-----BEGIN[[:space:]]+(RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----" \
            "${JS}/downloads/" 2> >(log_fail "downloading_js") \
            > "${JS}/potential-secrets.txt" || true

        success "Grep secrets: $(count_lines "${JS}/potential-secrets.txt") lines"

        # trufflehog on local filesystem — no API, no network call
        if optional_tool "trufflehog"; then
            info "Running trufflehog (filesystem mode)..."
            trufflehog filesystem "${JS}/downloads/" \
                --json \
                --only-verified \
                2> >(log_fail "trufflehog") > "${JS}/trufflehog.json" || warn "trufflehog failed"
        fi
    fi
fi

# nuclei JS secret templates
if [[ -s "${JS}/live-js.txt" ]]; then
    nuclei \
        -l "${JS}/live-js.txt" \
        -t exposures/tokens/ \
        -t exposures/secrets/ \
        -c 25 \
        -rl 60 \
        -bulk-size 25 \
        -max-host-error 30 \
        -silent \
        -o "${JS}/nuclei-js-secrets.txt" 2> >(log_fail "nuclei_js_scan") || warn "nuclei JS scan failed"
fi
touch "${JS}/nuclei-js-secrets.txt"

success "JS analysis complete"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 15 — PARAMETER DISCOVERY
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 15 — PARAMETER DISCOVERY"

touch "${PARAM}/all-params.txt"
touch "${PARAM}/juicy-params.txt"

info "Extracting URLs with parameters..."
safe_cat \
    "${ENDPOINTS}/all-endpoints.txt" \
    "${FOLDER}/wayback-all.txt" \
    "${JS}/js-endpoints.txt" \
    | grep "=" \
    | uro 2> >(log_fail "uro_param") \
    | sort -u > "${PARAM}/raw-params.txt"

info "After uro dedup: $(count_lines "${PARAM}/raw-params.txt") URLs"

# Extract parameter keys from JS endpoints
if [[ -s "${JS}/js-endpoints.txt" ]]; then
    cat "${JS}/js-endpoints.txt" \
        | unfurl keys 2> >(log_fail "unfurl_param") \
        | sort -u > "${PARAM}/js-param-keys.txt" || true
fi

# arjun — discover hidden parameters in API endpoints
if optional_tool "arjun" && [[ -s "${SUB}/live-urls.txt" ]]; then
    info "Running arjun on API endpoints (first 15)..."
    grep -Ei "/api/|api\." "${SUB}/live-urls.txt" 2> >(log_fail "grep_api_param") \
        | head -15 \
        | while IFS= read -r apiurl || [[ -n "$apiurl" ]]; do
            SAFE=$(printf '%s' "$apiurl" | md5sum | cut -c1-8)
            arjun \
                -u "$apiurl" \
                -oT "${PARAM}/arjun-${SAFE}.json" \
                --stable 2> >(log_fail "arjun") || true
        done
fi

# paramspider — crawls for parameters from wayback/google
if optional_tool "paramspider"; then
    info "Running paramspider..."
    paramspider \
        -d "$DOMAIN" \
        -o "${PARAM}/paramspider.txt" 2> >(log_fail "paramspider") || warn "paramspider failed"
fi

# Final merge of all param sources
safe_cat \
    "${PARAM}/raw-params.txt" \
    "${PARAM}/paramspider.txt" \
    | uro 2> >(log_fail "uro_cat") \
    | sort -u > "${PARAM}/all-params.txt"

PARAM_COUNT=$(count_lines "${PARAM}/all-params.txt")
success "Total unique param URLs: $PARAM_COUNT"

# GF pattern matching across 11 vuln categories
info "Running GF pattern matching..."
GF_PATTERNS=(
    xss sqli ssrf redirect rce lfi idor ssti
    cors interestingparams interestingEXT
)

for pattern in "${GF_PATTERNS[@]}"; do
    touch "${PARAM}/gf-${pattern}.txt"
    if [[ "$PARAM_COUNT" -gt 0 ]]; then
        cat "${PARAM}/all-params.txt" \
            | gf "$pattern" 2> >(log_fail "gf_pattern") \
            > "${PARAM}/gf-${pattern}.txt" || true
        COUNT=$(count_lines "${PARAM}/gf-${pattern}.txt")
        [[ "$COUNT" -gt 0 ]] && success "  GF ${pattern}: $COUNT"
    fi
done

# Juicy parameter names — quick filter for high-value targets
grep -Ei \
    "(\?|&)(id|user|uid|account|token|key|pass(word)?|admin|debug|\
redirect|url|path|file|cmd|exec|load|include|page|src|dest|target|\
next|return|back|callback|open|data|input|query|search|template|\
view|to|from|ref|forward|host|server|img|image|lang|dir)=" \
    "${PARAM}/all-params.txt" 2> >(log_fail "juicy_param") \
    > "${PARAM}/juicy-params.txt" || true

success "Parameter discovery complete — $(count_lines "${PARAM}/juicy-params.txt") juicy params"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 16 — CLOUD ASSET DISCOVERY
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 16 — CLOUD & BUCKET DISCOVERY"

# Build keyword list from domain/company
KEYWORDS=()
KEYWORDS+=("${DOMAIN}")
KEYWORDS+=("${DOMAIN//./-}")
# extract_sld gives the actual brand name — ${DOMAIN%%.*} wrongly returns the
# leftmost subdomain label (www, api, test…) instead of the registrable SLD.
KEYWORDS+=("$(extract_sld "$DOMAIN")")

if [[ -n "$COMPANY" ]]; then
    C_LOWER=$(echo "$COMPANY" | tr '[:upper:]' '[:lower:]')
    KEYWORDS+=("$(echo "$C_LOWER" | tr ' ' '-')")
    KEYWORDS+=("$(echo "$C_LOWER" | tr -d ' ')")
fi

# Deduplicate in case extract_sld result matches an existing entry
mapfile -t KEYWORDS < <(printf '%s\n' "${KEYWORDS[@]}" | sort -u)

# Generate keyword + suffix combinations
{
    for kw in "${KEYWORDS[@]}"; do
        for sfx in "" "-backup" "-dev" "-prod" "-staging" "-assets" \
                   "-uploads" "-static" "-media" "-data" "-files" \
                   "-images" "-logs" "-archive" "-public"; do
            echo "${kw}${sfx}"
        done
    done
} | sort -u > "${CLOUD}/bucket-keywords.txt"

# s3scanner — pure HTTP-based bucket probing, no API
if optional_tool "s3scanner"; then
    info "Scanning for S3 buckets..."
    s3scanner scan \
        -l "${CLOUD}/bucket-keywords.txt" \
        -o "${CLOUD}/s3-results.txt" 2> >(log_fail "s3scanner") || warn "s3scanner failed"
fi

# cloud_enum — checks S3/GCP/Azure naming patterns via HTTP
if optional_tool "cloud_enum"; then
    info "Running cloud_enum (S3/GCP/Azure)..."
    for kw in "${KEYWORDS[@]}"; do
        cloud_enum -k "$kw" \
            -l "${CLOUD}/cloud-enum-${kw}.txt" 2> >(log_fail "cloud_enum") || true
    done
    safe_cat "${CLOUD}"/cloud-enum-*.txt 2> >(log_fail "cat_cloud_enum") \
        | sort -u > "${CLOUD}/cloud-enum-all.txt"
fi

# ffuf against S3 / GCP / Azure (unauthenticated HTTP probing)
if [[ -f "$WORDLIST_BUCKETS" ]]; then
    info "Fuzzing cloud bucket names..."

    ffuf -w "$WORDLIST_BUCKETS" \
        -u "https://FUZZ.s3.amazonaws.com" \
        -H "User-Agent: $USER_AGENT" \
        -mc 200,403 -of json \
        -o "${CLOUD}/ffuf-s3.json" -s 2> >(log_fail "ffuf_s3") || true

    ffuf -w "$WORDLIST_BUCKETS" \
        -u "https://storage.googleapis.com/FUZZ" \
        -H "User-Agent: $USER_AGENT" \
        -mc 200,403 -of json \
        -o "${CLOUD}/ffuf-gcp.json" -s 2> >(log_fail "ffuf_gcp") || true

    ffuf -w "$WORDLIST_BUCKETS" \
        -u "https://FUZZ.blob.core.windows.net" \
        -H "User-Agent: $USER_AGENT" \
        -mc 200,403 -of json \
        -o "${CLOUD}/ffuf-azure.json" -s 2> >(log_fail "ffuf_azure") || true
fi

success "Cloud discovery complete"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 17 — API ENDPOINT DISCOVERY
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 17 — API DISCOVERY"

touch "${ENDPOINTS}/live-api.txt"

if [[ -s "${ENDPOINTS}/all-endpoints.txt" ]]; then
    grep -Ei \
        "swagger|api-docs|openapi|graphql|graphiql|/v[0-9]+/|/api/|/rest/|\
/rpc/|/service/|wsdl|/soap/|/json/|/xml/|/endpoint" \
        "${ENDPOINTS}/all-endpoints.txt" 2> >(log_fail "api_endpoints") \
        | sort -u > "${ENDPOINTS}/api-endpoints.txt"

    if [[ -s "${ENDPOINTS}/api-endpoints.txt" ]]; then
        httpx \
            -l "${ENDPOINTS}/api-endpoints.txt" \
            -silent \
            -mc 200,401,403 \
            -H "User-Agent: $USER_AGENT" \
            -threads "$THREADS_HTTP" \
            -rate-limit 50 \
            -o "${ENDPOINTS}/live-api.txt" 2> >(log_fail "api_probing") || warn "API probing failed"
    fi

    if [[ -s "${ENDPOINTS}/live-api.txt" ]]; then
        nuclei \
            -l "${ENDPOINTS}/live-api.txt" \
            -t exposures/apis/ \
            -c 25 \
            -rl 60 \
            -bulk-size 25 \
            -max-host-error 30 \
            -silent \
            -o "${VULN}/nuclei-api.txt" 2> >(log_fail "nuclei_api") || true
    fi
fi

success "Live API endpoints: $(count_lines "${ENDPOINTS}/live-api.txt")"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 18 — NUCLEI FULL VULNERABILITY SCAN
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 18 — NUCLEI FULL VULNERABILITY SCAN"

touch "${VULN}/nuclei-full.txt"

if [[ ! -s "${SUB}/live-urls.txt" ]]; then
    warn "No live URLs — skipping nuclei scan"
else
    info "Running full nuclei scan (this will take a while)..."
    nuclei \
        -l "${SUB}/live-urls.txt" \
        -t exposures/ \
        -t misconfiguration/ \
        -t technologies/ \
        -t vulnerabilities/ \
        -t cves/ \
        -t default-logins/ \
        -t fuzzing/ \
        -severity low,medium,high,critical \
        -silent \
        -H "User-Agent: $USER_AGENT" \
        -c 25 \
        -rl 60 \
        -bulk-size 25 \
        -max-host-error 30 \
        -o "${VULN}/nuclei-full.txt" 2> >(log_fail "nuclei_full") || warn "nuclei full scan failed"

    CRITICAL=$(grep -c "\[critical\]" "${VULN}/nuclei-full.txt" 2> >(log_fail "critical_nuclei") || echo 0)
    HIGH=$(grep -c     "\[high\]"     "${VULN}/nuclei-full.txt" 2> >(log_fail "high_nuclei") || echo 0)
    MEDIUM=$(grep -c   "\[medium\]"   "${VULN}/nuclei-full.txt" 2> >(log_fail "medium_nuclei") || echo 0)
    LOW=$(grep -c      "\[low\]"      "${VULN}/nuclei-full.txt" 2> >(log_fail "low_nuclei") || echo 0)

    success "Nuclei → Critical: $CRITICAL | High: $HIGH | Medium: $MEDIUM | Low: $LOW"
fi

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 19 — CONSOLIDATE OUTPUT FILES
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 19 — CONSOLIDATING OUTPUT"

# All confirmed live targets
safe_cat "${SUB}/live-urls.txt" \
    | sort -u > "${FOLDER}/FINAL-LIVE-TARGETS.txt"

# Master endpoint list
safe_cat \
    "${ENDPOINTS}/all-endpoints.txt" \
    "${JS}/js-endpoints.txt" \
    | sort -u > "${FOLDER}/MASTER-ENDPOINTS.txt"

# Master params list
safe_cat "${PARAM}/all-params.txt" \
    | sort -u > "${FOLDER}/MASTER-PARAMS.txt"

# All secrets consolidated
safe_cat \
    "${JS}/potential-secrets.txt" \
    "${JS}/secrets-secretfinder.txt" \
    "${JS}/nuclei-js-secrets.txt" \
    | sort -u > "${FOLDER}/ALL-SECRETS.txt"

# All vuln findings consolidated
safe_cat \
    "${VULN}/nuclei-full.txt" \
    "${VULN}/nuclei-takeover.txt" \
    "${VULN}/nuclei-api.txt" \
    | sort -u > "${FOLDER}/ALL-VULNS.txt"

success "Output consolidated into ${FOLDER}"

# ─────────────────────────────────────────────────────────────────────────────
#  PHASE 20 — FINAL REPORT
# ─────────────────────────────────────────────────────────────────────────────
log_phase "PHASE 20 — GENERATING REPORT"

# Re-count nuclei severity for report (in case scan ran)
CRITICAL=$(grep -c "\[critical\]" "${VULN}/nuclei-full.txt" 2>/dev/null || echo 0)
HIGH=$(grep -c     "\[high\]"     "${VULN}/nuclei-full.txt" 2>/dev/null || echo 0)
MEDIUM=$(grep -c   "\[medium\]"   "${VULN}/nuclei-full.txt" 2>/dev/null || echo 0)
LOW=$(grep -c      "\[low\]"      "${VULN}/nuclei-full.txt" 2>/dev/null || echo 0)

REPORT="${FOLDER}/RECON-REPORT.txt"

cat > "$REPORT" << REPORT_EOF
╔═══════════════════════════════════════════════════════════════╗
║         ELITE RECON REPORT — ZERO API KEY EDITION            ║
╠═══════════════════════════════════════════════════════════════╣
  Target  : ${DOMAIN}
  Company : ${COMPANY:-N/A}
  Date    : $(date)
  Folder  : ${FOLDER}
╚═══════════════════════════════════════════════════════════════╝

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 SUBDOMAIN ENUMERATION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Passive (all sources combined)    : $(count_lines "${SUB}/passive-subs.txt")
   ↳ subfinder                     : $(count_lines "${SUB}/subfinder.txt")
   ↳ amass (passive)               : $(count_lines "${SUB}/amass.txt")
   ↳ findomain                     : $(count_lines "${SUB}/findomain.txt")
   ↳ assetfinder                   : $(count_lines "${SUB}/assetfinder.txt")
   ↳ crt.sh                        : $(count_lines "${SUB}/crtsh.txt")
   ↳ hackertarget                  : $(count_lines "${SUB}/hackertarget.txt")
   ↳ rapiddns                      : $(count_lines "${SUB}/rapiddns.txt")
   ↳ threatcrowd                   : $(count_lines "${SUB}/threatcrowd.txt")
   ↳ urlscan.io                    : $(count_lines "${SUB}/urlscan.txt")
   ↳ bufferover                    : $(count_lines "${SUB}/bufferover.txt")
 Resolved (passive)                : $(count_lines "${SUB}/resolved-passive.txt")
 Bruteforce                        : $(count_lines "${SUB}/brute.txt")
 Permutations                      : $(count_lines "${SUB}/resolved-permutations.txt")
 Wayback subdomains                : $(count_lines "${SUB}/resolved-wayback.txt")
 ASN/PTR subdomains                : (included in above)
 ────────────────────────────────────
 TOTAL ALL RESOLVED                : $(count_lines "${SUB}/all-resolved.txt")
 IN-SCOPE FINAL                    : $(count_lines "${SUB}/inscope.txt")

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 LIVE HOSTS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Live HTTP/S (standard)           : $(count_lines "${SUB}/live-urls.txt")
 Live HTTP/S (all ports)          : $(count_lines "${SUB}/live-all.txt")

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 ENDPOINTS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Total unique endpoints           : $(count_lines "${ENDPOINTS}/all-endpoints.txt")
 Sensitive paths                  : $(count_lines "${ENDPOINTS}/sensitive.txt")
 API endpoints (live)             : $(count_lines "${ENDPOINTS}/live-api.txt")
 Master endpoint list             : $(count_lines "${FOLDER}/MASTER-ENDPOINTS.txt")

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 PARAMETERS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Total param URLs (deduped)       : $(count_lines "${PARAM}/all-params.txt")
 Juicy param names                : $(count_lines "${PARAM}/juicy-params.txt")
 GF XSS                           : $(count_lines "${PARAM}/gf-xss.txt")
 GF SQLi                          : $(count_lines "${PARAM}/gf-sqli.txt")
 GF SSRF                          : $(count_lines "${PARAM}/gf-ssrf.txt")
 GF Open Redirect                 : $(count_lines "${PARAM}/gf-redirect.txt")
 GF RCE                           : $(count_lines "${PARAM}/gf-rce.txt")
 GF LFI                           : $(count_lines "${PARAM}/gf-lfi.txt")
 GF IDOR                          : $(count_lines "${PARAM}/gf-idor.txt")
 GF SSTI                          : $(count_lines "${PARAM}/gf-ssti.txt")
 GF CORS                          : $(count_lines "${PARAM}/gf-cors.txt")

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 JS ANALYSIS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 JS URLs collected                : $(count_lines "${JS}/js-urls-raw.txt")
 Live JS files                    : $(count_lines "${JS}/live-js.txt")
 JS endpoints (LinkFinder)        : $(count_lines "${JS}/js-endpoints.txt")
 Secrets (grep patterns)          : $(count_lines "${JS}/potential-secrets.txt")
 Secrets (SecretFinder)           : $(count_lines "${JS}/secrets-secretfinder.txt")
 Secrets (nuclei templates)       : $(count_lines "${JS}/nuclei-js-secrets.txt")
 ALL SECRETS combined             : $(count_lines "${FOLDER}/ALL-SECRETS.txt")

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 PORTS & SERVICES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Unique IPs scanned               : $(count_lines "${PORTS}/all-ips.txt")
 Open ports found                 : $(count_lines "${PORTS}/open-ports.txt")

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 VULNERABILITIES
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Subdomain takeovers              : $(count_lines "${VULN}/nuclei-takeover.txt")
 Nuclei CRITICAL                  : ${CRITICAL}
 Nuclei HIGH                      : ${HIGH}
 Nuclei MEDIUM                    : ${MEDIUM}
 Nuclei LOW                       : ${LOW}
 ALL VULNS combined               : $(count_lines "${FOLDER}/ALL-VULNS.txt")

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 KEY OUTPUT FILES (start here)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 🔴 ALL-VULNS.txt                 → all nuclei findings
 🔴 ALL-SECRETS.txt               → leaked keys/tokens/passwords
 🟠 endpoints/sensitive.txt      → exposed sensitive paths
 🟠 vuln/nuclei-takeover.txt     → subdomain takeover candidates
 🟡 param/gf-*.txt               → vuln-specific param lists
 🟡 endpoints/live-api.txt       → API attack surface
 🟡 param/juicy-params.txt       → high-value param URLs
 🟢 FINAL-LIVE-TARGETS.txt       → all confirmed live hosts
 🟢 MASTER-ENDPOINTS.txt         → full endpoint list
 🟢 screenshots/                 → visual overview

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 NEXT STEPS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 1.  cat ALL-SECRETS.txt               — leaked creds/tokens
 2.  cat vuln/nuclei-takeover.txt      — manual takeover verify
 3.  cat endpoints/sensitive.txt       — exposed .env/.git/.bak
 4.  dalfox file param/gf-xss.txt      — automated XSS
 5.  sqlmap -m param/gf-sqli.txt       — SQLi scan
 6.  cat param/gf-ssrf.txt             — test with interactsh
 7.  cat param/gf-lfi.txt              — path traversal payloads
 8.  cat param/gf-idor.txt             — manual IDOR testing
 9.  cat param/gf-redirect.txt         — open redirect payloads
 10. open screenshots/                 — spot admin panels, login pages
 11. cat endpoints/live-api.txt        — unauthenticated API access
 12. cat cloud/                        — misconfigured buckets

REPORT_EOF

echo ""
cat "$REPORT"

echo ""
success "════════════════════════════════════════"
success " Recon complete for: ${BOLD}${DOMAIN}${RESET}"
success " Output: ${FOLDER}"
success "════════════════════════════════════════"
echo -e "\n${BOLD}${GREEN}  Auto Recon Phase ! 🎯${RESET}\n"