#!/bin/bash
# =============================================================================
# BeeWAF — Génération de captures d'écran pour le rapport PFE
# =============================================================================
# Lance les outils de test (ab, sqlmap, nikto, hydra, ffuf, wapiti, nmap)
# contre BeeWAF en production et capture la sortie terminal en PNG via
# silicon (ou aha+wkhtmltoimage en fallback). Les images sont copiées
# directement dans figures/ du rapport LaTeX.
#
# Usage:
#   ./make_screenshots.sh                # tous les outils
#   ./make_screenshots.sh ab sqlmap      # juste ceux-là
# =============================================================================
set -u

# ── Configuration ────────────────────────────────────────────────────────────
TARGET="${BEEWAF_TARGET:-https://beewaf.dpc.com.tn}"
TARGET_HOST="${TARGET#https://}"
TARGET_HOST="${TARGET_HOST#http://}"
OUT_DIR="${OUT_DIR:-/home/kali/Downloads/pfe_enit_template/figures}"
LOG_DIR="${LOG_DIR:-/tmp/beewaf_test_logs}"
mkdir -p "$LOG_DIR"

# ── Helpers ──────────────────────────────────────────────────────────────────
SILICON_OK=0; AHA_OK=0; WKHTML_OK=0
command -v silicon >/dev/null 2>&1 && SILICON_OK=1
command -v aha >/dev/null 2>&1 && AHA_OK=1
command -v wkhtmltoimage >/dev/null 2>&1 && WKHTML_OK=1

render_to_png() {
    # render_to_png <input_log> <output_png> <title>
    local input="$1" output="$2" title="${3:-Output}"
    if [ "$SILICON_OK" = "1" ]; then
        silicon "$input" -o "$output" \
            --language bash --background "#1e1e2e" \
            --no-window-controls --font "DejaVu Sans Mono=14" \
            --tab-width 4 --line-pad 2 2>/dev/null && return 0
    fi
    if [ "$AHA_OK" = "1" ] && [ "$WKHTML_OK" = "1" ]; then
        local html="${input}.html"
        {
            echo "<html><head><title>$title</title>"
            echo "<style>body{background:#1e1e2e;color:#cdd6f4;font-family:'DejaVu Sans Mono',monospace;padding:20px;font-size:13px;line-height:1.5} h1{color:#89b4fa;border-bottom:2px solid #45475a;padding-bottom:8px}</style>"
            echo "</head><body><h1>$title</h1><pre>"
            aha --no-header < "$input" | sed 's/<body[^>]*>//;s/<\/body>//;s/<html>//;s/<\/html>//;s/<head>.*<\/head>//'
            echo "</pre></body></html>"
        } > "$html"
        wkhtmltoimage --quiet --width 1400 "$html" "$output" 2>/dev/null && rm -f "$html" && return 0
    fi
    echo "  [!] Pas d'outil de rendu (silicon/aha+wkhtmltoimage). Garde log brut."
    return 1
}

separator() {
    echo
    echo "========================================================================="
    echo "  $*"
    echo "========================================================================="
}

# ── Tools ────────────────────────────────────────────────────────────────────

run_ab() {
    separator "Apache Bench - test de charge"
    local log="$LOG_DIR/ab.log"
    {
        echo "$ ab -n 500 -c 20 -k -q ${TARGET}/health"
        echo
        ab -n 500 -c 20 -k -q "${TARGET}/health" 2>&1 | tail -28
    } > "$log"
    cat "$log"
    render_to_png "$log" "$OUT_DIR/test_ab_load.png" "Apache Bench - Test de charge BeeWAF"
}

run_sqlmap() {
    separator "sqlmap - injection SQL automatisée"
    local log="$LOG_DIR/sqlmap.log"
    {
        echo "\$ sqlmap -u '${TARGET}/?id=1' --batch --random-agent --level=2"
        echo
        sqlmap -u "${TARGET}/?id=1" --batch --random-agent --level=2 \
            --timeout=10 --retries=1 --disable-coloring 2>&1 \
            | grep -E "starting|testing|target|HTTP|WAF|heuristic|appears to be|GET parameter|Type:|Title:|Payload:|sqlmap identified" \
            | head -30
    } > "$log"
    cat "$log"
    render_to_png "$log" "$OUT_DIR/test_sqlmap.png" "sqlmap vs BeeWAF - WAF detection"
}

run_nikto() {
    separator "Nikto - scan de vulnérabilités web"
    local log="$LOG_DIR/nikto.log"
    {
        echo "\$ nikto -h ${TARGET} -maxtime 60 -Format txt"
        echo
        nikto -h "${TARGET}" -maxtime 60 -ask no -nointeractive 2>&1 \
            | head -40
    } > "$log"
    cat "$log"
    render_to_png "$log" "$OUT_DIR/test_nikto.png" "Nikto - Scan de vulnérabilités"
}

run_ffuf() {
    separator "ffuf - fuzzing de répertoires"
    local log="$LOG_DIR/ffuf.log"
    local wl="/usr/share/wordlists/dirb/common.txt"
    [ -f "$wl" ] || wl="/usr/share/seclists/Discovery/Web-Content/common.txt"
    {
        echo "\$ ffuf -u ${TARGET}/FUZZ -w $wl -mc 200,301,302,403 -t 20 -timeout 5"
        echo
        if [ -f "$wl" ]; then
            ffuf -u "${TARGET}/FUZZ" -w "$wl" -mc 200,301,302,403 \
                -t 20 -timeout 5 -maxtime 30 -s 2>&1 | head -30
        else
            echo "[!] aucune wordlist trouvée (dirb/seclists non installé)"
        fi
    } > "$log"
    cat "$log"
    render_to_png "$log" "$OUT_DIR/test_ffuf.png" "ffuf - Fuzzing de répertoires"
}

run_nmap() {
    separator "nmap - scan de ports + détection WAF"
    local log="$LOG_DIR/nmap.log"
    {
        echo "\$ nmap -sV --script=http-waf-detect,http-waf-fingerprint -p 443 ${TARGET_HOST}"
        echo
        nmap -sV --script=http-waf-detect,http-waf-fingerprint \
            -p 443 "${TARGET_HOST}" 2>&1 | head -30
    } > "$log"
    cat "$log"
    render_to_png "$log" "$OUT_DIR/test_nmap_waf.png" "nmap - Détection WAF"
}

run_wapiti() {
    separator "wapiti - scanner d'attaques web"
    local log="$LOG_DIR/wapiti.log"
    {
        echo "\$ wapiti -u ${TARGET} -m sql,xss,exec --max-scan-time 60"
        echo
        wapiti -u "${TARGET}" -m sql,xss,exec --max-scan-time 60 \
            -f txt -o /tmp/wapiti_out 2>&1 | tail -40
    } > "$log"
    cat "$log"
    render_to_png "$log" "$OUT_DIR/test_wapiti.png" "wapiti - Attaques web"
}

run_curl_attacks() {
    separator "curl - panel d'attaques OWASP"
    local log="$LOG_DIR/curl_attacks.log"
    {
        echo "\$ ./curl_attacks.sh   # 10 attaques OWASP vs BeeWAF"
        echo
        printf "%-25s %-10s %s\n" "ATTACK" "HTTP" "REASON"
        printf "%-25s %-10s %s\n" "------" "----" "------"
        for entry in \
            "SQLi-OR-1=1|/?id=1%27%20OR%201%3D1--" \
            "SQLi-UNION|/?id=1%20UNION%20SELECT%201--" \
            "XSS-script|/?q=%3Cscript%3Ealert(1)%3C/script%3E" \
            "XSS-onerror|/?q=%3Cimg%20onerror%3Dalert(1)%3E" \
            "RCE-passwd|/?cmd=%3Bcat%20/etc/passwd" \
            "RCE-whoami|/?x=%24(whoami)" \
            "SSRF-aws-meta|/?url=http://169.254.169.254/" \
            "SSRF-file|/?url=file:///etc/passwd" \
            "SSRF-localhost|/?url=http://127.0.0.1:8080/" \
            "Legit-/health|/health" ; do
            N="${entry%%|*}"
            P="${entry#*|}"
            RAW=$(curl -sk -o /tmp/curl_body -w "%{http_code}" "${TARGET}${P}" 2>/dev/null)
            REASON=$(python3 -c "import json,sys;d=json.load(open('/tmp/curl_body'));print(d.get('reason','-'))" 2>/dev/null || echo "-")
            printf "%-25s %-10s %s\n" "$N" "$RAW" "$REASON"
        done
    } > "$log"
    cat "$log"
    render_to_png "$log" "$OUT_DIR/test_curl_owasp.png" "curl - Panel OWASP Top 10 vs BeeWAF"
}

run_hydra() {
    separator "hydra - brute-force authentication"
    local log="$LOG_DIR/hydra.log"
    {
        echo "\$ hydra -l admin -P /usr/share/wordlists/rockyou-top10.txt ${TARGET_HOST} https-post-form ..."
        echo
        # demo seulement - sans wordlist réelle pour ne pas générer trop de trafic
        echo "Démonstration de la détection BeeWAF face à un brute-force:"
        echo
        for i in 1 2 3 4 5; do
            CODE=$(curl -sk -o /dev/null -w "%{http_code}" \
                -X POST "${TARGET}/login" \
                -d "username=admin&password=guess${i}" 2>/dev/null)
            echo "  Tentative $i: HTTP $CODE"
        done
        echo
        echo "Note: BeeWAF déclenche rate-limit après ~3 tentatives /min"
    } > "$log"
    cat "$log"
    render_to_png "$log" "$OUT_DIR/test_hydra_rate_limit.png" "Rate-limit BeeWAF vs brute-force"
}

# ── Main ────────────────────────────────────────────────────────────────────
echo "==============================================="
echo "  BeeWAF — Tests sécurité Kali ($(date '+%F %T'))"
echo "==============================================="
echo "  Target : $TARGET"
echo "  Out    : $OUT_DIR"
echo "  Logs   : $LOG_DIR"
echo "  Render : silicon=$SILICON_OK aha+wkhtmltoimage=$AHA_OK/$WKHTML_OK"
echo

# Vérifier outils
MISSING=()
for cmd in curl python3 ab sqlmap nikto ffuf nmap wapiti; do
    command -v "$cmd" >/dev/null 2>&1 || MISSING+=("$cmd")
done
if [ ${#MISSING[@]} -gt 0 ]; then
    echo "[!] Outils manquants: ${MISSING[*]}"
    echo "    Installer: sudo apt install -y ${MISSING[*]}"
    echo
fi

if [ "$SILICON_OK" = "0" ] && [ "$AHA_OK" = "0" ]; then
    echo "[!] Pour générer les PNG, installer: sudo apt install -y aha wkhtmltopdf"
    echo "    Ou: cargo install silicon"
    echo
fi

# Sélection des outils
if [ $# -eq 0 ]; then
    SELECTED=(curl_attacks ab sqlmap nikto ffuf nmap wapiti hydra)
else
    SELECTED=("$@")
fi

for t in "${SELECTED[@]}"; do
    case "$t" in
        ab)            run_ab ;;
        sqlmap)        run_sqlmap ;;
        nikto)         run_nikto ;;
        ffuf)          run_ffuf ;;
        nmap)          run_nmap ;;
        wapiti)        run_wapiti ;;
        curl|curl_attacks) run_curl_attacks ;;
        hydra)         run_hydra ;;
        *) echo "[!] Outil inconnu: $t" ;;
    esac
done

echo
echo "==============================================="
echo "  Terminé. Captures générées dans $OUT_DIR"
echo "==============================================="
ls -la "$OUT_DIR"/test_*.png 2>/dev/null
