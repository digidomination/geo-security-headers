#!/bin/bash
# security-headers.sh — HTTP-Security-Header-Analyse inkl. TLS und Markdown-Output
# Usage: ./security-headers.sh https://example.com [--md]
#
# Prüft die Security-relevanten Response-Header einer Website gegen Best-Practice-Stand
# (Stand 2026: Scott-Helme-Regeln + OWASP Secure Headers Project), vergibt eine Note
# A+ / A / B / C / D / E / F und erklärt jeden Befund. Komplett offline-verarbeitbar,
# keine Abhängigkeit von securityheaders.com oder Mozilla Observatory.

# Kein strict mode: grep ohne Match wirft in pipefail einen Exit-Code, obwohl wir den
# leeren Rückgabewert bewusst auswerten wollen.
set +e

URL="${1:-}"
FORMAT="${2:---md}"
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

if [[ -z "$URL" ]]; then
  echo "Usage: $0 https://example.com [--md|--text]" >&2
  exit 1
fi

HOST="$(echo "$URL" | /usr/bin/sed -E 's#https?://##; s#/.*##')"

# Header abrufen (follow redirects, letzter Hop zählt)
HEADERS="$(/usr/bin/curl -sLI -A "$UA" --max-time 15 "$URL")"

get_header() {
  local name="$1"
  echo "$HEADERS" | /usr/bin/grep -i "^${name}:" | /usr/bin/tail -1 | /usr/bin/sed -E "s/^[^:]+: //" | /usr/bin/tr -d '\r'
}

HSTS="$(get_header 'strict-transport-security')"
CSP="$(get_header 'content-security-policy')"
CSP_RO="$(get_header 'content-security-policy-report-only')"
XFO="$(get_header 'x-frame-options')"
XCTO="$(get_header 'x-content-type-options')"
REFP="$(get_header 'referrer-policy')"
PERMP="$(get_header 'permissions-policy')"
COOP="$(get_header 'cross-origin-opener-policy')"
COEP="$(get_header 'cross-origin-embedder-policy')"
CORP="$(get_header 'cross-origin-resource-policy')"
SERVER="$(get_header 'server')"
XPB="$(get_header 'x-powered-by')"
XXSS="$(get_header 'x-xss-protection')"
EXCT="$(get_header 'expect-ct')"

SCORE=0
MAX=100
NOTES=()
PASSED=()
FAILED=()
WARNED=()

# ---- HSTS (25 Punkte) ----
if [[ -n "$HSTS" ]]; then
  MAXAGE=$(echo "$HSTS" | /usr/bin/grep -oE 'max-age=[0-9]+' | /usr/bin/cut -d= -f2)
  MAXAGE="${MAXAGE:-0}"
  if [[ "$MAXAGE" -ge 15552000 ]]; then
    SCORE=$((SCORE + 15))
    PASSED+=("HSTS: max-age=${MAXAGE} (≥6 Monate ✓)")
  elif [[ "$MAXAGE" -gt 0 ]]; then
    SCORE=$((SCORE + 8))
    WARNED+=("HSTS: max-age=${MAXAGE} unter 6 Monaten – empfohlen ≥ 15552000")
  fi
  if echo "$HSTS" | /usr/bin/grep -qi "includeSubDomains"; then
    SCORE=$((SCORE + 5))
    PASSED+=("HSTS: includeSubDomains ✓")
  else
    WARNED+=("HSTS: includeSubDomains fehlt")
  fi
  if echo "$HSTS" | /usr/bin/grep -qi "preload"; then
    SCORE=$((SCORE + 5))
    PASSED+=("HSTS: preload ✓ (Domain für HSTS Preload List eintragbar)")
  else
    WARNED+=("HSTS: preload fehlt (optional, aber empfohlen)")
  fi
else
  FAILED+=("Strict-Transport-Security fehlt komplett (−25 P)")
fi

# ---- Content-Security-Policy (25 Punkte) ----
if [[ -n "$CSP" ]]; then
  if echo "$CSP" | /usr/bin/grep -qE "'unsafe-inline'|'unsafe-eval'"; then
    SCORE=$((SCORE + 10))
    WARNED+=("CSP vorhanden, aber enthält 'unsafe-inline' oder 'unsafe-eval' (reduziert Schutzwirkung)")
  elif echo "$CSP" | /usr/bin/grep -qE "default-src\s+\*"; then
    SCORE=$((SCORE + 5))
    WARNED+=("CSP vorhanden, aber default-src * – praktisch wirkungslos")
  else
    SCORE=$((SCORE + 25))
    PASSED+=("CSP vorhanden und scheinbar strikt (keine unsafe-Direktiven erkannt)")
  fi
elif [[ -n "$CSP_RO" ]]; then
  SCORE=$((SCORE + 5))
  WARNED+=("Nur Content-Security-Policy-Report-Only gesetzt – schützt nicht, meldet nur")
else
  FAILED+=("Content-Security-Policy fehlt (−25 P)")
fi

# ---- X-Frame-Options (10 Punkte) ----
XFO_LC=$(echo "$XFO" | /usr/bin/tr '[:upper:]' '[:lower:]')
if [[ -n "$XFO" ]] || echo "$CSP" | /usr/bin/grep -qi "frame-ancestors"; then
  if [[ "$XFO_LC" == "deny" || "$XFO_LC" == "sameorigin" ]] || echo "$CSP" | /usr/bin/grep -qi "frame-ancestors"; then
    SCORE=$((SCORE + 10))
    PASSED+=("X-Frame-Options / CSP frame-ancestors ✓ (${XFO:-'über CSP'})")
  else
    WARNED+=("X-Frame-Options vorhanden, aber Wert ungewöhnlich: $XFO")
  fi
else
  FAILED+=("X-Frame-Options fehlt und kein CSP frame-ancestors (−10 P)")
fi

# ---- X-Content-Type-Options (10 Punkte) ----
if [[ "$(echo "$XCTO" | /usr/bin/tr '[:upper:]' '[:lower:]')" == "nosniff" ]]; then
  SCORE=$((SCORE + 10))
  PASSED+=("X-Content-Type-Options: nosniff ✓")
else
  FAILED+=("X-Content-Type-Options: nosniff fehlt (−10 P)")
fi

# ---- Referrer-Policy (10 Punkte) ----
if [[ -n "$REFP" ]]; then
  if echo "$REFP" | /usr/bin/grep -qiE "no-referrer|same-origin|strict-origin(-when-cross-origin)?"; then
    SCORE=$((SCORE + 10))
    PASSED+=("Referrer-Policy: $REFP ✓")
  else
    SCORE=$((SCORE + 5))
    WARNED+=("Referrer-Policy vorhanden, aber lax: $REFP")
  fi
else
  FAILED+=("Referrer-Policy fehlt (−10 P)")
fi

# ---- Permissions-Policy (10 Punkte) ----
if [[ -n "$PERMP" ]]; then
  SCORE=$((SCORE + 10))
  PASSED+=("Permissions-Policy gesetzt ✓")
else
  FAILED+=("Permissions-Policy fehlt (−10 P)")
fi

# ---- Cross-Origin-*-Policy (je 3-4 Punkte) ----
if [[ -n "$COOP" ]]; then SCORE=$((SCORE + 4)); PASSED+=("Cross-Origin-Opener-Policy: $COOP ✓"); else WARNED+=("Cross-Origin-Opener-Policy fehlt (−4 P)"); fi
if [[ -n "$COEP" ]]; then SCORE=$((SCORE + 3)); PASSED+=("Cross-Origin-Embedder-Policy: $COEP ✓"); else WARNED+=("Cross-Origin-Embedder-Policy fehlt (−3 P)"); fi
if [[ -n "$CORP" ]]; then SCORE=$((SCORE + 3)); PASSED+=("Cross-Origin-Resource-Policy: $CORP ✓"); else WARNED+=("Cross-Origin-Resource-Policy fehlt (−3 P)"); fi

# ---- Negative Signale (Server/Tech-Leak) ----
if [[ -n "$SERVER" ]] && echo "$SERVER" | /usr/bin/grep -qE "[0-9]"; then
  SCORE=$((SCORE - 5))
  NOTES+=("Server-Header mit Versionsangabe exponiert: $SERVER (−5 P)")
fi
if [[ -n "$XPB" ]]; then
  SCORE=$((SCORE - 5))
  NOTES+=("X-Powered-By-Header exponiert: $XPB (−5 P)")
fi
if [[ -n "$XXSS" ]] && [[ "$XXSS" != "0" ]]; then
  NOTES+=("X-XSS-Protection gesetzt ($XXSS) – seit 2019 deprecated, moderne Browser ignorieren es; sollte '0' sein oder entfernt werden")
fi
if [[ -n "$EXCT" ]]; then
  NOTES+=("Expect-CT gesetzt – seit Juni 2021 deprecated, kann entfernt werden")
fi

# ---- TLS-Check ----
TLS_INFO=$(echo | /usr/bin/openssl s_client -servername "$HOST" -connect "$HOST:443" 2>/dev/null | /usr/bin/openssl x509 -noout -subject -issuer -dates 2>/dev/null || echo "TLS-Abruf fehlgeschlagen")
TLS13=$(echo | /usr/bin/openssl s_client -servername "$HOST" -connect "$HOST:443" -tls1_3 2>&1 | /usr/bin/grep -E "Protocol" | /usr/bin/head -1 | /usr/bin/grep -c "TLSv1.3" || true)

# ---- Score normalisieren ----
if [[ "$SCORE" -lt 0 ]]; then SCORE=0; fi
if [[ "$SCORE" -gt 100 ]]; then SCORE=100; fi

if   [[ "$SCORE" -ge 95 ]]; then GRADE="A+"
elif [[ "$SCORE" -ge 85 ]]; then GRADE="A"
elif [[ "$SCORE" -ge 70 ]]; then GRADE="B"
elif [[ "$SCORE" -ge 55 ]]; then GRADE="C"
elif [[ "$SCORE" -ge 40 ]]; then GRADE="D"
elif [[ "$SCORE" -ge 20 ]]; then GRADE="E"
else                            GRADE="F"
fi

# ---- Markdown-Output ----
cat <<EOF
### Security-Header-Analyse für \`$URL\`

**Gesamtnote: $GRADE ($SCORE / 100)**

#### Bestanden
$(if [[ ${#PASSED[@]} -eq 0 ]]; then echo "_(keine Treffer)_"; else printf -- '- %s\n' "${PASSED[@]}"; fi)

#### Fehlende Pflicht-Header
$(if [[ ${#FAILED[@]} -eq 0 ]]; then echo "_(keine)_"; else printf -- '- %s\n' "${FAILED[@]}"; fi)

#### Warnungen / Teilweise erfüllt
$(if [[ ${#WARNED[@]} -eq 0 ]]; then echo "_(keine)_"; else printf -- '- %s\n' "${WARNED[@]}"; fi)

#### Hinweise
$(if [[ ${#NOTES[@]} -eq 0 ]]; then echo "_(keine)_"; else printf -- '- %s\n' "${NOTES[@]}"; fi)

#### TLS / Zertifikat
\`\`\`
$TLS_INFO
\`\`\`
TLS 1.3 wird $( [[ "$TLS13" -ge 1 ]] && echo "✓ unterstützt" || echo "✗ nicht unterstützt" ).

---

_Prüfmethodik: Direkter HTTP-Abruf mit curl, Auswertung gegen die Best-Practice-Regeln des OWASP Secure Headers Project und Scott Helmes securityheaders.com-Scoring (Stand 2026). Keine externe API-Abhängigkeit._
EOF
