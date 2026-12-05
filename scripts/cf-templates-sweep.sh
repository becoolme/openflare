#!/bin/bash
# Sweep the official cloudflare/templates repository against `of dev`
# and write a compatibility matrix.
#
#   scripts/cf-templates-sweep.sh [of-binary] [report-file]
#
# Clones (or reuses) a shallow checkout of cloudflare/templates at
# $CF_TEMPLATES_DIR (default: a mktemp dir), boots `of dev` per template,
# probes GET /, and classifies the outcome. Informational only — the
# matrix records ecosystem coverage, it is not a pass/fail gate, so the
# script exits 0 unless the harness itself is broken.
set -u

of_bin=${1:-of}
report=${2:-cf-templates-report.md}
clone_dir=${CF_TEMPLATES_DIR:-}
if [ -z "$clone_dir" ]; then
    clone_dir=$(mktemp -d)/cf-templates
fi

if [ ! -d "$clone_dir/.git" ]; then
    git clone --depth 1 -q https://github.com/cloudflare/templates.git "$clone_dir" || {
        echo "clone failed" >&2
        exit 1
    }
fi

of_version=$("$of_bin" --version 2>/dev/null | head -1)
{
    echo "# cloudflare/templates × \`of dev\` compatibility sweep"
    echo
    echo "- of: \`$of_version\`"
    echo "- templates: $(cd "$clone_dir" && git rev-parse --short HEAD) ($(cd "$clone_dir" && git log -1 --format=%cs))"
    echo "- date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo '| template | boot | GET / | detail |'
    echo '|---|---|---|---|'
} > "$report"

pass=0
bootfail=0
apperr=0
cd "$clone_dir"
for d in *-template; do
    [ -d "$d" ] || continue
    if [ ! -d "$d/node_modules" ]; then
        (cd "$d" && npm ci --silent --no-audit --no-fund >/dev/null 2>&1) ||
            (cd "$d" && npm install --silent --no-audit --no-fund >/dev/null 2>&1)
    fi
    rm -rf "$d/.of" "$d/.vrt"
    log=$(mktemp)
    (cd "$d" && "$of_bin" dev > "$log" 2>&1 &)
    port=""
    for _ in $(seq 1 20); do
        sleep 2
        port=$(grep -o 'url: *http://127.0.0.1:[0-9]*' "$log" 2>/dev/null | grep -o '[0-9]*$' | head -1)
        [ -n "$port" ] && break
        grep -q "exited before ready\|^of: " "$log" 2>/dev/null && break
    done
    if [ -n "$port" ]; then
        code=$(curl -s -o /dev/null -w "%{http_code}" -m 5 "http://127.0.0.1:$port/" 2>/dev/null)
        if [ "$code" = "200" ] || [ "$code" = "302" ] || [ "$code" = "301" ]; then
            verdict="pass"
            pass=$((pass + 1))
        else
            verdict="app-level"
            apperr=$((apperr + 1))
        fi
        detail=$(grep -i "uncaught\|no such module" "$log" 2>/dev/null | head -1 | head -c 80)
        echo "| $d | ready | $code | ${detail:-} |" >> "$report"
    else
        err=$(grep -i "^of: \|error" "$log" 2>/dev/null | head -1 | head -c 100 | tr '|' '/')
        echo "| $d | fail | — | ${err:-no output} |" >> "$report"
        bootfail=$((bootfail + 1))
    fi
    pkill -f "of dev" 2>/dev/null
    sleep 1
    rm -f "$log"
done

{
    echo
    echo "boot-pass: **$pass** · app-level (boots, runtime error/500): **$apperr** · boot-fail: **$bootfail**"
} >> "$report"
echo "report written to $report (pass=$pass app=$apperr bootfail=$bootfail)"
exit 0
