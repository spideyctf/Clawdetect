#!/bin/bash
# ClawDetect - CLI Dashboard v2
# Better observability, stronger cross-platform fallbacks, and optional watch mode.

set -u

OPENCLAW_DIR="${OPENCLAW_HOME:-$HOME/.openclaw}"
SKILLS_DIR="$OPENCLAW_DIR/workspace/skills"
LOG_DIR="$OPENCLAW_DIR/logs"
SCAN_LOG="$LOG_DIR/security-scan.log"
AUDIT_LOG="$LOG_DIR/audit.log"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
SELF_DIR_NAME="$(basename "$PROJECT_DIR")"

WATCH_MODE=0
INTERVAL=10
JSON_MODE=0
NO_COLOR=0

export PATH="$HOME/.local/bin:/opt/homebrew/opt/node@22/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

has_cmd() { command -v "$1" >/dev/null 2>&1; }

perm_of() {
    local file="$1"
    stat -f "%Lp" "$file" 2>/dev/null || stat -c "%a" "$file" 2>/dev/null || echo "unknown"
}

size_of() {
    local file="$1"
    du -h "$file" 2>/dev/null | awk '{print $1}'
}

mtime_utc() {
    local file="$1"
    if stat -f "%Sm" -t "%Y-%m-%d %H:%M UTC" "$file" >/dev/null 2>&1; then
        stat -f "%Sm" -t "%Y-%m-%d %H:%M UTC" "$file"
    else
        date -u -r "$(stat -c "%Y" "$file" 2>/dev/null || echo 0)" +"%Y-%m-%d %H:%M UTC" 2>/dev/null || echo "unknown"
    fi
}

colorize() {
    local code="$1"
    local text="$2"
    if [ "$NO_COLOR" -eq 1 ] || [ -n "${NO_COLOR:-}" ] || [ ! -t 1 ]; then
        printf "%s" "$text"
    else
        printf "\033[%sm%s\033[0m" "$code" "$text"
    fi
}

tag_ok() { colorize "32" "OK"; }
tag_warn() { colorize "33" "WARN"; }
tag_bad() { colorize "31" "BAD"; }
tag_info() { colorize "36" "INFO"; }

section() {
    printf "\n%s\n" "--- $1 ---"
}

usage() {
    cat <<'EOF'
Usage: dashboard.sh [options]

Options:
  --watch                 Refresh continuously
  --interval <seconds>    Refresh interval for --watch (default: 10)
  --json                  Print compact JSON summary only
  --no-color              Disable ANSI colors
  --help                  Show this help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --watch)
            WATCH_MODE=1
            ;;
        --interval)
            shift
            INTERVAL="${1:-10}"
            ;;
        --json)
            JSON_MODE=1
            ;;
        --no-color)
            NO_COLOR=1
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            usage
            exit 2
            ;;
    esac
    shift
done

render_dashboard() {
    local now_utc
    now_utc="$(date -u +"%Y-%m-%d %H:%M UTC")"

    local skill_count="0"
    if [ -d "$SKILLS_DIR" ]; then
        skill_count="$(find "$SKILLS_DIR" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d ' ')"
    fi

    local last_scan="never"
    local last_status="unknown"
    local last_summary=""
    local criticals="0"
    local warnings="0"
    local cleans="0"

    if [ -f "$SCAN_LOG" ]; then
        last_scan="$(grep "OPENCLAW SECURITY SCAN" "$SCAN_LOG" 2>/dev/null | tail -1 | sed 's/^.*- //')"
        [ -z "$last_scan" ] && last_scan="$(mtime_utc "$SCAN_LOG")"
        last_status="$(grep '^STATUS:' "$SCAN_LOG" 2>/dev/null | tail -1 | sed 's/^STATUS:[[:space:]]*//')"
        [ -z "$last_status" ] && last_status="unknown"
        last_summary="$(grep '^SCAN COMPLETE:' "$SCAN_LOG" 2>/dev/null | tail -1 | sed 's/^SCAN COMPLETE:[[:space:]]*//')"
        criticals="$(grep -c '^CRITICAL:' "$SCAN_LOG" 2>/dev/null || echo 0)"
        warnings="$(grep -c '^WARNING:' "$SCAN_LOG" 2>/dev/null || echo 0)"
        cleans="$(grep -c '^CLEAN:' "$SCAN_LOG" 2>/dev/null || echo 0)"
    fi

    local openclaw_version="not-installed"
    local gateway_bind="unknown"
    local gateway_auth="unknown"
    local elevated_tools="unknown"
    local denied_tools="unknown"
    local gateway_running="no"

    if has_cmd openclaw; then
        openclaw_version="$(openclaw --version 2>/dev/null || echo unknown)"
        gateway_bind="$(openclaw config get gateway.bind 2>/dev/null || echo unknown)"
        gateway_auth="$(openclaw config get gateway.auth.mode 2>/dev/null || echo unknown)"
        elevated_tools="$(openclaw config get tools.elevated.enabled 2>/dev/null || echo unknown)"
        denied_tools="$(openclaw config get tools.deny 2>/dev/null || echo none)"
    fi

    local gw_pid=""
    gw_pid="$(pgrep -f 'openclaw.*gateway' 2>/dev/null | head -1 || true)"
    [ -n "$gw_pid" ] && gateway_running="yes"

    local perm_findings=0
    local perm_lines=""
    for f in "$OPENCLAW_DIR/openclaw.json" "$OPENCLAW_DIR/agents/main/agent/auth-profiles.json"; do
        if [ -f "$f" ]; then
            local p
            p="$(perm_of "$f")"
            if [ "$p" = "600" ]; then
                perm_lines="$perm_lines\n  [$((perm_findings + 1))] $(tag_ok)  $(basename "$f") ($p)"
            else
                perm_lines="$perm_lines\n  [$((perm_findings + 1))] $(tag_bad) $(basename "$f") ($p, expected 600)"
                perm_findings=$((perm_findings + 1))
            fi
        fi
    done

    local provider_summary="not-available"
    if has_cmd openclaw; then
        provider_summary="$(openclaw models status 2>/dev/null | awk '/^- /{print $0}' | head -5 | tr '\n' ';' | sed 's/;$//')"
        [ -z "$provider_summary" ] && provider_summary="unknown"
    fi

    local audit_size="none"
    local audit_mtime="n/a"
    if [ -f "$AUDIT_LOG" ]; then
        audit_size="$(size_of "$AUDIT_LOG")"
        audit_mtime="$(mtime_utc "$AUDIT_LOG")"
    fi

    local schedule_status="not-set"
    if crontab -l 2>/dev/null | grep -q "$SELF_DIR_NAME"; then
        schedule_status="cron"
    elif has_cmd launchctl && launchctl list 2>/dev/null | grep -q "security-dashboard"; then
        schedule_status="launchctl"
    elif has_cmd systemctl && systemctl list-timers --all 2>/dev/null | grep -qi "security"; then
        schedule_status="systemd-timer"
    fi

    local listening_count="0"
    if has_cmd lsof; then
        listening_count="$(lsof -iTCP -sTCP:LISTEN -n -P 2>/dev/null | awk 'NR>1' | wc -l | tr -d ' ')"
    elif has_cmd ss; then
        listening_count="$(ss -ltn 2>/dev/null | awk 'NR>1' | wc -l | tr -d ' ')"
    elif has_cmd netstat; then
        listening_count="$(netstat -an 2>/dev/null | grep -Ec 'LISTEN|LISTENING' || echo 0)"
    fi

    local risk_points=0
    [ "$gateway_auth" = "none" ] && risk_points=$((risk_points + 25))
    [ "$gateway_bind" != "127.0.0.1" ] && [ "$gateway_bind" != "localhost" ] && [ "$gateway_bind" != "::1" ] && [ "$gateway_bind" != "unknown" ] && risk_points=$((risk_points + 20))
    [ "$elevated_tools" = "true" ] && risk_points=$((risk_points + 15))
    [ "$gateway_running" = "no" ] && risk_points=$((risk_points + 5))
    [ "$perm_findings" -gt 0 ] && risk_points=$((risk_points + 20))
    [ "$last_status" = "COMPROMISED" ] && risk_points=$((risk_points + 30))
    [ "$last_status" = "WARNINGS" ] && risk_points=$((risk_points + 15))

    local risk_level="LOW"
    if [ "$risk_points" -ge 60 ]; then
        risk_level="HIGH"
    elif [ "$risk_points" -ge 30 ]; then
        risk_level="MEDIUM"
    fi

    if [ "$JSON_MODE" -eq 1 ]; then
        printf '{"timestamp":"%s","skills":%s,"risk_points":%s,"risk_level":"%s","gateway_running":"%s","gateway_auth":"%s","gateway_bind":"%s","last_scan_status":"%s","criticals":%s,"warnings":%s,"cleans":%s,"audit_log_size":"%s","schedule":"%s"}\n' \
            "$now_utc" "$skill_count" "$risk_points" "$risk_level" "$gateway_running" "$gateway_auth" "$gateway_bind" "$last_status" "$criticals" "$warnings" "$cleans" "$audit_size" "$schedule_status"
        return
    fi

    printf "============================================\n"
    printf "  OPENCLAW SECURITY DASHBOARD (ENHANCED)\n"
    printf "  %s\n" "$now_utc"
    printf "============================================\n"

    section "Security Posture"
    if [ "$risk_level" = "HIGH" ]; then
        printf "  [%s] Overall risk: %s (%s points)\n" "$(tag_bad)" "$risk_level" "$risk_points"
    elif [ "$risk_level" = "MEDIUM" ]; then
        printf "  [%s] Overall risk: %s (%s points)\n" "$(tag_warn)" "$risk_level" "$risk_points"
    else
        printf "  [%s] Overall risk: %s (%s points)\n" "$(tag_ok)" "$risk_level" "$risk_points"
    fi
    printf "  [%s] Skills installed: %s\n" "$(tag_info)" "$skill_count"

    section "Last Scan"
    if [ -f "$SCAN_LOG" ]; then
        printf "  [%s] Timestamp: %s\n" "$(tag_info)" "$last_scan"
        printf "  [%s] Status: %s\n" "$(tag_info)" "$last_status"
        printf "  [%s] Findings: critical=%s warning=%s clean=%s\n" "$(tag_info)" "$criticals" "$warnings" "$cleans"
        [ -n "$last_summary" ] && printf "  [%s] Summary: %s\n" "$(tag_info)" "$last_summary"
    else
        printf "  [%s] No scan history found (run /security-scan)\n" "$(tag_warn)"
    fi

    section "Sensitive File Permissions"
    if [ -n "$perm_lines" ]; then
        printf "%b\n" "$perm_lines"
    else
        printf "  [%s] No monitored files found yet\n" "$(tag_warn)"
    fi

    section "Gateway & Policy"
    printf "  [%s] OpenClaw version: %s\n" "$(tag_info)" "$openclaw_version"
    if [ "$gateway_running" = "yes" ]; then
        printf "  [%s] Gateway process: running (pid %s)\n" "$(tag_ok)" "$gw_pid"
    else
        printf "  [%s] Gateway process: not running\n" "$(tag_warn)"
    fi
    printf "  [%s] Bind: %s\n" "$(tag_info)" "$gateway_bind"
    printf "  [%s] Auth mode: %s\n" "$(tag_info)" "$gateway_auth"
    printf "  [%s] Elevated tools: %s\n" "$(tag_info)" "$elevated_tools"
    printf "  [%s] Denylist: %s\n" "$(tag_info)" "$denied_tools"

    section "Process & Network"
    printf "  [%s] Listening sockets: %s\n" "$(tag_info)" "$listening_count"
    if has_cmd witr && [ -n "$gw_pid" ]; then
        printf "  [%s] Gateway ancestry (witr):\n" "$(tag_info)"
        witr --pid "$gw_pid" --short --no-color 2>/dev/null | head -3 | sed 's/^/    /'
    elif ! has_cmd witr; then
        printf "  [%s] witr not installed (optional, improves process tracing)\n" "$(tag_warn)"
    fi

    section "Model Provider Status"
    printf "  [%s] %s\n" "$(tag_info)" "$provider_summary"

    section "Audit & Scheduling"
    printf "  [%s] Audit log size: %s\n" "$(tag_info)" "$audit_size"
    printf "  [%s] Audit log updated: %s\n" "$(tag_info)" "$audit_mtime"
    if [ "$schedule_status" = "not-set" ]; then
        printf "  [%s] Daily scan schedule: not configured\n" "$(tag_warn)"
    else
        printf "  [%s] Daily scan schedule: %s\n" "$(tag_ok)" "$schedule_status"
    fi

    printf "\n============================================\n"
}

if [ "$WATCH_MODE" -eq 1 ]; then
    while true; do
        if has_cmd clear; then
            clear
        else
            printf "\033c"
        fi
        render_dashboard
        sleep "$INTERVAL"
    done
else
    render_dashboard
fi



