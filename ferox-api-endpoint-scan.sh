#!/usr/bin/env bash

# Runs feroxbuster against API-oriented paths for multiple IP and port combinations.
# Saves compact findings grouped by IP and port, with raw outputs kept for evidence.
# Supports comma-separated IPs, last-octet IP ranges, comma-separated ports, and port ranges.
#
# Options:
#   -t, --targets <list>       IPs or last-octet ranges.
#                              Examples: 192.168.129.21
#                                        192.168.129.21,192.168.129.22
#                                        192.168.129.21-30
#
#   -p, --ports <list>         Ports or port ranges.
#                              Examples: 8000
#                                        8000,8001
#                                        8000-8010
#                                        8000,8001,8010-8020
#
#   -o, --output <dir>         Output directory.
#
#   --scheme <http|https|both> Scheme to test. Default: http
#
#   --profile <quiet|balanced|fast>
#                              Scan profile. Default: balanced
#
#   --threads <number>         Feroxbuster threads. Overrides profile.
#
#   --proxy <url>              Route feroxbuster through a proxy.
#                              Example: socks5://127.0.0.1:9050
#                              Useful through pivots where LD_PRELOAD-based
#                              proxychains interception is unreliable.
#
#   --wordlists <paths>        One, two, or three comma-separated wordlist paths.
#
#   -h, --help                 Show help.

set -Eeuo pipefail

TARGET_SPEC=""
PORT_SPEC=""
OUTPUT_DIR="ferox-api-results-$(date +%Y%m%d-%H%M%S)"
SCHEME="http"
PROFILE="balanced"
THREADS=""
USER_WORDLIST_SPEC=""
PROXY_URL=""

DEPTH="1"
DEPTH="1"

DEFAULT_WORDLIST_1="/usr/share/seclists/Discovery/Web-Content/api/api-endpoints-res.txt"
DEFAULT_WORDLIST_2="/home/fluffybear/Projects/OffensiveSecurity/OSAI+/AI/Wordlist/LLM/LLM-api-common-endpoint.txt"
DEFAULT_WORDLIST_3="/usr/share/seclists/Discovery/Web-Content/raft-medium-directories-lowercase.txt"

BASE_PATHS=(
  "/api/"
  "/v1/api/"
  "/"
)

WORDLISTS=()
TARGETS=()
PORTS=()
SCHEMES=()

GLOBAL_SUMMARY=""
GLOBAL_FINDINGS=""

show_help() {
    cat << EOF
Usage:
  $0 -t <targets> -p <ports> [options]

Description:
  Runs feroxbuster against multiple IP:port combinations and checks API-oriented
  paths using one or two wordlists. Results are grouped by IP and port so you can
  quickly identify interesting attack surfaces.

Required:
  -t, --targets <targets>
      Target IPs.

      Supported formats:
        Single IP:
          192.168.129.21

        Comma-separated IPs:
          192.168.129.21,192.168.129.22

        Last-octet range:
          192.168.129.21-30

  -p, --ports <ports>
      Target ports.

      Supported formats:
        Single port:
          8000

        Comma-separated ports:
          8000,8001

        Port range:
          8000-8010

        Mixed:
          8000,8001,8010-8020

Options:
  -o, --output <dir>
      Output directory.
      Default: ferox-api-results-YYYYMMDD-HHMMSS

  --scheme <http|https|both>
      URL scheme to test.
      Default: http

  --profile <quiet|balanced|fast>
      Scan intensity profile.

      quiet:
        Lower thread count.
        Better for sensitive or high-alert environments.

      balanced:
        Practical default.

      fast:
        Higher thread count.
        Faster, noisier, better when speed matters.

      Default: balanced

  --threads <number>
      Feroxbuster thread count.
      Overrides the selected profile.

  --wordlists <paths>
      One or two comma-separated wordlist paths.

      Example:
        --wordlists /path/one.txt

        --wordlists /path/one.txt,/path/two.txt

      If not provided, the script checks for:
        $DEFAULT_WORDLIST_1
        $DEFAULT_WORDLIST_2
	$DEFAULT_WORDLIST_3

      If any default wordlist is missing, the script asks you to provide one, two, or three wordlists manually.

  --proxy <url>
      Route feroxbuster through a proxy.
      Example: --proxy socks5://127.0.0.1:9050
      Useful through pivots where proxychains LD_PRELOAD
      interception is unreliable.

  -h, --help
      Show this help message.

Examples:
  $0 -t 192.168.129.21 -p 8000,8001

  $0 -t 192.168.129.21-30 -p 8000-8010 --profile quiet

  $0 -t 192.168.129.21,192.168.129.22 -p 8000,8001 --scheme both

  $0 -t 192.168.129.21 -p 8000 --wordlists /tmp/api.txt,/tmp/llm.txt

  $0 -t 192.168.129.21 -p 8000 --proxy socks5://127.0.0.1:9050

Output:
  The script creates:
    output-dir/summary.txt
    output-dir/findings.txt
    output-dir/<ip>/<port>/findings.txt
    output-dir/<ip>/<port>/raw/*.txt
EOF
}

die() {
    echo "[!] $*" >&2
    exit 1
}

safe_name() {
    echo "$1" | sed 's#[/:*?<>|,=&%+ ]#_#g'
}

validate_ip() {
    local ip="$1"

    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1

    local IFS='.'
    local -a octets
    read -r -a octets <<< "$ip"

    for octet in "${octets[@]}"; do
        (( octet >= 0 && octet <= 255 )) || return 1
    done

    return 0
}

validate_port() {
    local port="$1"

    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    (( port >= 1 && port <= 65535 )) || return 1

    return 0
}

expand_targets() {
    local spec="$1"
    local item

    IFS=',' read -ra items <<< "$spec"

    for item in "${items[@]}"; do
        item="$(echo "$item" | xargs)"
        [[ -z "$item" ]] && continue

        if [[ "$item" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.)([0-9]{1,3})-([0-9]{1,3})$ ]]; then
            local prefix="${BASH_REMATCH[1]}"
            local start="${BASH_REMATCH[2]}"
            local end="${BASH_REMATCH[3]}"

            (( start <= end )) || die "Invalid IP range: $item"

            for ((i=start; i<=end; i++)); do
                local ip="${prefix}${i}"
                validate_ip "$ip" || die "Invalid generated IP: $ip"
                echo "$ip"
            done

        elif validate_ip "$item"; then
            echo "$item"

        else
            die "Invalid target format: $item"
        fi
    done
}

expand_ports() {
    local spec="$1"
    local item

    IFS=',' read -ra items <<< "$spec"

    for item in "${items[@]}"; do
        item="$(echo "$item" | xargs)"
        [[ -z "$item" ]] && continue

        if [[ "$item" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            local start="${BASH_REMATCH[1]}"
            local end="${BASH_REMATCH[2]}"

            validate_port "$start" || die "Invalid start port: $start"
            validate_port "$end" || die "Invalid end port: $end"
            (( start <= end )) || die "Invalid port range: $item"

            for ((p=start; p<=end; p++)); do
                echo "$p"
            done

        elif validate_port "$item"; then
            echo "$item"

        else
            die "Invalid port format: $item"
        fi
    done
}

parse_wordlists_from_spec() {
    local spec="$1"
    local item
    local count=0

    WORDLISTS=()

    IFS=',' read -ra items <<< "$spec"

    for item in "${items[@]}"; do
        item="$(echo "$item" | xargs)"
        [[ -z "$item" ]] && continue

        count=$((count + 1))

        if (( count > 3 )); then
            die "You can provide at most 3 wordlists."
        fi

        [[ -f "$item" ]] || die "Wordlist does not exist: $item"

        WORDLISTS+=("$item")
    done

    (( ${#WORDLISTS[@]} >= 1 )) || die "At least one wordlist is required."
}

choose_wordlists() {
    if [[ -n "$USER_WORDLIST_SPEC" ]]; then
        parse_wordlists_from_spec "$USER_WORDLIST_SPEC"
        return
    fi

    if [[ -f "$DEFAULT_WORDLIST_1" && -f "$DEFAULT_WORDLIST_2" ]]; then
        WORDLISTS=(
            "$DEFAULT_WORDLIST_1"
            "$DEFAULT_WORDLIST_2"
        )
        return
    fi

    echo "[!] One or both default wordlists are missing."
    echo
    echo "Default wordlist 1:"
    echo "  $DEFAULT_WORDLIST_1"
    [[ -f "$DEFAULT_WORDLIST_1" ]] && echo "  Status: found" || echo "  Status: missing"
    echo
    echo "Default wordlist 2:"
    echo "  $DEFAULT_WORDLIST_2"
    [[ -f "$DEFAULT_WORDLIST_2" ]] && echo "  Status: found" || echo "  Status: missing"
    echo
    echo "[*] Enter 1 wordlist path, or 2 comma-separated wordlist paths max."
    read -r -p "Wordlist path(s): " USER_WORDLIST_SPEC

    parse_wordlists_from_spec "$USER_WORDLIST_SPEC"
}

apply_profile() {
    case "$PROFILE" in
        quiet)
            [[ -z "$THREADS" ]] && THREADS="10"
            ;;
        balanced)
            [[ -z "$THREADS" ]] && THREADS="40"
            ;;
        fast)
            [[ -z "$THREADS" ]] && THREADS="80"
            ;;
        *)
            die "Invalid profile: $PROFILE. Use quiet, balanced, or fast."
            ;;
    esac
}

prepare_schemes() {
    case "$SCHEME" in
        http)
            SCHEMES=("http")
            ;;
        https)
            SCHEMES=("https")
            ;;
        both)
            SCHEMES=("http" "https")
            ;;
        *)
            die "Invalid scheme: $SCHEME. Use http, https, or both."
            ;;
    esac
}

validate_options() {
    [[ -n "$TARGET_SPEC" ]] || die "Missing targets. Use -t or --targets."
    [[ -n "$PORT_SPEC" ]] || die "Missing ports. Use -p or --ports."

    command -v feroxbuster >/dev/null 2>&1 || die "feroxbuster is not installed or not in PATH."

    if [[ -n "$THREADS" ]]; then
        [[ "$THREADS" =~ ^[0-9]+$ ]] || die "Threads must be a number."
        (( THREADS >= 1 )) || die "Threads must be greater than 0."
    fi
}

strip_ansi() {
    sed -E 's/\x1B\[[0-9;?]*[A-Za-z]//g'
}

extract_interesting_lines() {
    local raw_file="$1"

    strip_ansi < "$raw_file" |
        awk '
            /Auto-filtering found 404-like response/ {
                next
            }

            /^[[:space:]]*[0-9]{3}[[:space:]]+[A-Z]+/ {
                status=$1

                if (status == "400" || status == "403" || status == "404") {
                    next
                }

                print
            }

            /^https?:\/\// {
                print "URL_ONLY " $0
            }
        ' |
        sed 's/[[:space:]]\+/ /g' || true
}

extract_all_status_lines() {
    local raw_file="$1"

    strip_ansi < "$raw_file" |
        awk '
            /Auto-filtering found 404-like response/ {
                next
            }

            /^[[:space:]]*[0-9]{3}[[:space:]]+[A-Z]+/ {
                print
            }

            /^https?:\/\// {
                print "URL_ONLY " $0
            }
        ' |
        sed 's/[[:space:]]\+/ /g' || true
}

run_ferox_scan() {
    local url="$1"
    local wordlist="$2"
    local raw_file="$3"

    # Native feroxbuster proxy (--proxy). More reliable than relying on
    # proxychains LD_PRELOAD, which can miss connections in async Rust runtimes.
    local proxy_args=()
    if [[ -n "$PROXY_URL" ]]; then
        proxy_args+=(--proxy "$PROXY_URL")
    fi

    feroxbuster \
        --url "$url" \
        -w "$wordlist" \
        -t "$THREADS" \
        -d "$DEPTH" \
	-L 1 \
        -k \
        --no-state \
        --dont-extract-links \
        "${proxy_args[@]}" \
        > "$raw_file" 2>&1 || true
}

write_header_files() {
    mkdir -p "$OUTPUT_DIR"

    GLOBAL_SUMMARY="$OUTPUT_DIR/summary.txt"
    GLOBAL_FINDINGS="$OUTPUT_DIR/findings.txt"

    cat > "$GLOBAL_SUMMARY" << EOF
Feroxbuster API Endpoint Scan Summary
Generated: $(date)

Targets:
$(printf '  - %s\n' "${TARGETS[@]}")

Ports:
$(printf '  - %s\n' "${PORTS[@]}")

Schemes:
$(printf '  - %s\n' "${SCHEMES[@]}")

Base paths:
$(printf '  - %s\n' "${BASE_PATHS[@]}")

Wordlists:
$(printf '  - %s\n' "${WORDLISTS[@]}")

Profile: $PROFILE
Threads: $THREADS
Depth: $DEPTH
Proxy: ${PROXY_URL:-none}

EOF

    cat > "$GLOBAL_FINDINGS" << EOF
Feroxbuster API Endpoint Findings
Generated: $(date)

This file contains compact findings grouped by IP and port.
Raw feroxbuster outputs are stored under each IP/port directory.

EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t|--targets)
            TARGET_SPEC="${2:-}"
            shift 2
            ;;

        --targets=*)
            TARGET_SPEC="${1#*=}"
            shift
            ;;

        -p|--ports)
            PORT_SPEC="${2:-}"
            shift 2
            ;;

        --ports=*)
            PORT_SPEC="${1#*=}"
            shift
            ;;

        -o|--output)
            OUTPUT_DIR="${2:-}"
            shift 2
            ;;

        --output=*)
            OUTPUT_DIR="${1#*=}"
            shift
            ;;

        --scheme)
            SCHEME="${2:-}"
            shift 2
            ;;

        --scheme=*)
            SCHEME="${1#*=}"
            shift
            ;;

        --profile)
            PROFILE="${2:-}"
            shift 2
            ;;

        --profile=*)
            PROFILE="${1#*=}"
            shift
            ;;

        --threads)
            THREADS="${2:-}"
            shift 2
            ;;

        --threads=*)
            THREADS="${1#*=}"
            shift
            ;;

        --wordlists)
            USER_WORDLIST_SPEC="${2:-}"
            shift 2
            ;;

        --wordlists=*)
            USER_WORDLIST_SPEC="${1#*=}"
            shift
            ;;

        --proxy)
            PROXY_URL="${2:-}"
            shift 2
            ;;

        --proxy=*)
            PROXY_URL="${1#*=}"
            shift
            ;;

        -h|--help)
            show_help
            exit 0
            ;;

        *)
            die "Unknown option: $1. Use -h for help."
            ;;
    esac
done

validate_options
apply_profile
prepare_schemes
choose_wordlists

mapfile -t TARGETS < <(expand_targets "$TARGET_SPEC" | sort -u)
mapfile -t PORTS < <(expand_ports "$PORT_SPEC" | sort -n -u)

(( ${#TARGETS[@]} > 0 )) || die "No valid targets generated."
(( ${#PORTS[@]} > 0 )) || die "No valid ports generated."

write_header_files

TOTAL_JOBS=$(( ${#TARGETS[@]} * ${#PORTS[@]} * ${#SCHEMES[@]} * ${#BASE_PATHS[@]} * ${#WORDLISTS[@]} ))
CURRENT_JOB=0
TOTAL_FINDINGS=0

echo "[*] Feroxbuster API endpoint scan"
echo "[*] Output directory: $OUTPUT_DIR"
echo "[*] Targets: ${#TARGETS[@]}"
echo "[*] Ports: ${#PORTS[@]}"
echo "[*] Schemes: ${SCHEMES[*]}"
echo "[*] Wordlists: ${#WORDLISTS[@]}"
echo "[*] Total jobs: $TOTAL_JOBS"
echo

for target in "${TARGETS[@]}"; do
    echo "=================================================="
    echo "[*] IP: $target"
    echo

    {
        echo
        echo "=================================================="
        echo "IP: $target"
        echo "=================================================="
    } >> "$GLOBAL_FINDINGS"

    for port in "${PORTS[@]}"; do
        COMBO_DIR="$OUTPUT_DIR/$target/$port"
        RAW_DIR="$COMBO_DIR/raw"
        COMBO_FINDINGS="$COMBO_DIR/findings.txt"

        mkdir -p "$RAW_DIR"

        {
            echo "IP: $target"
            echo "Port: $port"
            echo "Generated: $(date)"
            echo
        } > "$COMBO_FINDINGS"

        echo "--------------------------------------------------"
        echo "[*] Scanning $target:$port"

        {
            echo
            echo "--------------------------------------------------"
            echo "Target: $target:$port"
            echo "--------------------------------------------------"
        } >> "$GLOBAL_FINDINGS"

        COMBO_FINDING_COUNT=0

        for scheme in "${SCHEMES[@]}"; do
            for base_path in "${BASE_PATHS[@]}"; do
                for wordlist in "${WORDLISTS[@]}"; do
                    CURRENT_JOB=$((CURRENT_JOB + 1))
                    PERCENT=$(( CURRENT_JOB * 100 / TOTAL_JOBS ))

                    url="${scheme}://${target}:${port}${base_path}"
                    wl_name="$(basename "$wordlist")"
                    raw_name="$(safe_name "${scheme}_${target}_${port}_${base_path}_${wl_name}").txt"
                    raw_file="$RAW_DIR/$raw_name"

                    echo "[${CURRENT_JOB}/${TOTAL_JOBS} - ${PERCENT}%] $url"
                    echo "    Wordlist: $wl_name"

                    run_ferox_scan "$url" "$wordlist" "$raw_file"

                    interesting="$(extract_interesting_lines "$raw_file")"
                    all_status="$(extract_all_status_lines "$raw_file")"

                    {
                        echo
                        echo "URL: $url"
                        echo "Wordlist: $wordlist"
                        echo "Raw output: $raw_file"
                    } >> "$COMBO_FINDINGS"

                    if [[ -n "$interesting" ]]; then
                        finding_count="$(echo "$interesting" | wc -l | xargs)"
                        COMBO_FINDING_COUNT=$((COMBO_FINDING_COUNT + finding_count))
                        TOTAL_FINDINGS=$((TOTAL_FINDINGS + finding_count))

                        echo "    [+] Interesting endpoints: $finding_count"

                        {
                            echo "Interesting endpoints:"
                            echo "$interesting" | sed 's/^/  /'
                        } >> "$COMBO_FINDINGS"

                        {
                            echo
                            echo "URL: $url"
                            echo "Wordlist: $wordlist"
                            echo "$interesting" | sed 's/^/  /'
                        } >> "$GLOBAL_FINDINGS"

                    elif [[ -n "$all_status" ]]; then
                        echo "    [-] No high-signal endpoint found. Status lines saved in raw output."

                        {
                            echo "No high-signal endpoint found."
                            echo "Observed status lines:"
                            echo "$all_status" | sed 's/^/  /'
                        } >> "$COMBO_FINDINGS"

                    else
                        echo "    [-] No endpoints found."

                        {
                            echo "No endpoints found."
                        } >> "$COMBO_FINDINGS"
                    fi
                done
            done
        done

        if (( COMBO_FINDING_COUNT > 0 )); then
            echo "[+] $target:$port total interesting endpoints: $COMBO_FINDING_COUNT"
        else
            echo "[-] $target:$port no high-signal endpoint found"
        fi

        {
            echo
            echo "Total interesting endpoints for $target:$port: $COMBO_FINDING_COUNT"
        } >> "$COMBO_FINDINGS"
    done
done

{
    echo
    echo "=================================================="
    echo "Scan completed: $(date)"
    echo "Total jobs: $TOTAL_JOBS"
    echo "Total interesting endpoints: $TOTAL_FINDINGS"
    echo "Output directory: $OUTPUT_DIR"
    echo "Global findings: $GLOBAL_FINDINGS"
} >> "$GLOBAL_SUMMARY"

echo
echo "=================================================="
echo "[*] Scan completed."
echo "[*] Total jobs: $TOTAL_JOBS"
echo "[*] Total interesting endpoints: $TOTAL_FINDINGS"
echo "[*] Output directory: $OUTPUT_DIR"
echo "[*] Summary: $GLOBAL_SUMMARY"
echo "[*] Findings: $GLOBAL_FINDINGS"
echo
echo "[*] Quick review:"
echo "    less $GLOBAL_FINDINGS"
