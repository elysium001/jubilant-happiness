#!/usr/bin/env bash
#
# site-check.sh — quick, readable report on a website URL
#
#   Domain / WHOIS (registrar, dates, nameservers)
#   DNS records + IP / hosting owner
#   Timing (DNS, connect, TLS, TTFB, total) averaged over N runs
#   TLS certificate
#   CDN detection
#   Cache headers
#   Security headers
#   Raw response headers
#
# Usage: ./site-check.sh <url> [-n runs] [--no-color] [--no-raw]
# Needs: curl, dig, whois, openssl  (whois/dig/openssl sections are skipped if missing)

set -uo pipefail

# ---------- args ----------
RUNS=3
COLOR=1
SHOW_RAW=1
URL=""

usage() {
  echo "Usage: $0 <url> [-n runs] [--no-color] [--no-raw]"
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -n) RUNS="${2:-3}"; shift 2 ;;
    --no-color) COLOR=0; shift ;;
    --no-raw) SHOW_RAW=0; shift ;;
    -h|--help) usage ;;
    *) URL="$1"; shift ;;
  esac
done
[[ -z "$URL" ]] && usage
[[ "$URL" =~ ^https?:// ]] || URL="https://$URL"

# ---------- colors ----------
if [[ $COLOR -eq 1 && -t 1 ]]; then
  B=$'\e[1m'; D=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; M=$'\e[35m'; N=$'\e[0m'
else
  B=""; D=""; R=""; G=""; Y=""; C=""; M=""; N=""
fi

have() { command -v "$1" >/dev/null 2>&1; }
section() { printf "\n${B}${C}━━ %s ${N}${C}%s${N}\n" "$1" "$(printf '━%.0s' $(seq 1 $((60 - ${#1}))))"; }
row() { printf "  ${D}%-22s${N} %s\n" "$1" "${2:-${D}—${N}}"; }
ok()   { printf "${G}%s${N}" "$1"; }
warn() { printf "${Y}%s${N}" "$1"; }
bad()  { printf "${R}%s${N}" "$1"; }

have curl || { echo "curl is required"; exit 1; }

# ---------- parse URL ----------
HOST=$(echo "$URL" | sed -E 's#^https?://##; s#[/:?\#].*$##')
SCHEME=$(echo "$URL" | sed -E 's#://.*##')
# Registrable domain (naive, handles common 2-level TLDs like co.uk / com.au)
ROOT=$(echo "$HOST" | awk -F. '{
  n=NF
  if (n>=3 && $(n-1) ~ /^(co|com|net|org|gov|edu|ac)$/ && length($n)==2) print $(n-2)"."$(n-1)"."$n
  else if (n>=2) print $(n-1)"."$n
  else print $0 }')

printf "\n${B}${M}  Site report:${N} ${B}%s${N}\n" "$URL"
printf "  ${D}%s${N}\n" "$(date '+%Y-%m-%d %H:%M:%S %Z')"

# ---------- fetch headers once (follow redirects) ----------
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
UA="Mozilla/5.0 (site-check.sh)"

curl -sS -L --compressed -o /dev/null -D "$TMP/all_headers" -A "$UA" --max-time 20 \
  -w '%{http_code}|%{url_effective}|%{num_redirects}|%{http_version}|%{remote_ip}|%{size_download}|%{content_type}' \
  "$URL" > "$TMP/meta" 2>"$TMP/err"
if [[ ! -s "$TMP/meta" ]] || [[ "$(cut -d'|' -f1 "$TMP/meta")" == "000" ]]; then
  bad "  Request failed: $(cat "$TMP/err")"; echo; exit 1
fi
IFS='|' read -r CODE FINAL_URL REDIRS HTTPV REMOTE_IP SIZE CTYPE < "$TMP/meta"

# Final response headers only (last block)
awk 'BEGIN{RS="\r?\n\r?\n"} NF{last=$0} END{print last}' "$TMP/all_headers" | tr -d '\r' > "$TMP/headers"
hdr() { grep -i "^$1:" "$TMP/headers" | head -1 | cut -d: -f2- | sed 's/^ *//'; }
hdr_all() { grep -i "^$1:" "$TMP/headers" | cut -d: -f2- | sed 's/^ *//' | paste -sd ',' -; }

# ---------- Overview ----------
section "Overview"
case "$CODE" in
  2*) CODE_FMT=$(ok "$CODE") ;; 3*) CODE_FMT=$(warn "$CODE") ;; *) CODE_FMT=$(bad "$CODE") ;;
esac
row "Status" "$CODE_FMT"
row "Final URL" "$FINAL_URL"
row "Redirects" "$REDIRS"
if [[ "$REDIRS" -gt 0 ]]; then
  grep -i '^location:' "$TMP/all_headers" | tr -d '\r' | sed 's/^[Ll]ocation: */→ /' | while read -r l; do row "" "$l"; done
fi
row "HTTP version" "HTTP/$HTTPV"
row "Server" "$(hdr server)"
row "Content-Type" "$CTYPE"
row "Download size" "$(numfmt --to=iec "$SIZE" 2>/dev/null || echo "$SIZE") bytes"
row "Remote IP" "$REMOTE_IP"

# ---------- Domain / WHOIS ----------
section "Domain / WHOIS ($ROOT)"
if have whois; then
  timeout 15 whois "$ROOT" 2>/dev/null > "$TMP/whois"
  w() { grep -iE "^\s*($1)\s*:" "$TMP/whois" | head -1 | cut -d: -f2- | sed 's/^ *//; s/\r//'; }
  row "Registrar" "$(w 'Registrar|Sponsoring Registrar|registrar name')"
  row "Registrar URL" "$(w 'Registrar URL')"
  row "Created" "$(w 'Creation Date|Created On|created|Registered on')"
  row "Updated" "$(w 'Updated Date|Last Modified|changed|last-update')"
  EXP=$(w 'Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date|paid-till|expires')
  if [[ -n "$EXP" ]]; then
    EXP_TS=$(date -d "$EXP" +%s 2>/dev/null || true)
    if [[ -n "$EXP_TS" ]]; then
      DAYS=$(( (EXP_TS - $(date +%s)) / 86400 ))
      if   (( DAYS < 30 ));  then EXP="$EXP  ($(bad "$DAYS days left"))"
      elif (( DAYS < 90 ));  then EXP="$EXP  ($(warn "$DAYS days left"))"
      else EXP="$EXP  ($(ok "$DAYS days left"))"; fi
    fi
  fi
  row "Expires" "$EXP"
  row "Registrant org" "$(w 'Registrant Organization|org')"
  STATUS=$(grep -iE '^\s*(Domain )?Status\s*:' "$TMP/whois" | awk '{print $NF=="" ? $0 : $0}' \
           | cut -d: -f2- | awk '{print $1}' | sort -fu | paste -sd ' ' -)
  row "Status" "$STATUS"
  NS=$(grep -iE '^\s*(Name Server|nserver)\s*:' "$TMP/whois" | cut -d: -f2- | awk '{print tolower($1)}' | sort -u | paste -sd ' ' -)
  row "Name servers" "$NS"
  [[ ! -s "$TMP/whois" ]] && row "" "$(warn 'whois returned nothing (rate-limited or unsupported TLD)')"
else
  row "" "$(warn 'whois not installed — sudo apt install whois')"
fi

# ---------- DNS ----------
section "DNS ($HOST)"
if have dig; then
  d() { dig +short "$@" 2>/dev/null | paste -sd ' ' -; }
  CNAME_CHAIN=$(dig +short "$HOST" CNAME 2>/dev/null; dig +noall +answer "$HOST" A 2>/dev/null | awk '$4=="CNAME"{print $5}')
  CNAME_CHAIN=$(echo "$CNAME_CHAIN" | sed '/^$/d' | sort -u | paste -sd ' ' -)
  row "CNAME" "$CNAME_CHAIN"
  row "A" "$(dig +short "$HOST" A | grep -E '^[0-9.]+$' | paste -sd ' ' -)"
  row "AAAA" "$(dig +short "$HOST" AAAA | grep ':' | paste -sd ' ' -)"
  row "NS ($ROOT)" "$(d "$ROOT" NS)"
  row "MX ($ROOT)" "$(dig +short "$ROOT" MX | sort -n | awk '{print $2}' | paste -sd ' ' -)"
  CAA=$(d "$ROOT" CAA); row "CAA" "$CAA"
  row "Reverse DNS" "$(d -x "$REMOTE_IP")"
else
  CNAME_CHAIN=""
  row "" "$(warn 'dig not installed — sudo apt install dnsutils')"
fi

# IP owner / ASN
if [[ -n "$REMOTE_IP" ]]; then
  ASN_INFO=""
  if have dig && [[ "$REMOTE_IP" =~ ^[0-9.]+$ ]]; then
    REV=$(echo "$REMOTE_IP" | awk -F. '{print $4"."$3"."$2"."$1}')
    ORIGIN=$(dig +short "$REV.origin.asn.cymru.com" TXT | tr -d '"' | head -1)
    ASN=$(echo "$ORIGIN" | awk -F' \\| ' '{print $1}' | awk '{print $1}')
    if [[ -n "$ASN" ]]; then
      ASNAME=$(dig +short "AS$ASN.asn.cymru.com" TXT | tr -d '"' | awk -F' \\| ' '{print $NF}')
      ASN_INFO="AS$ASN  $ASNAME"
      row "Prefix / Country" "$(echo "$ORIGIN" | awk -F' \\| ' '{print $2"  "$3}')"
    fi
  fi
  if [[ -z "$ASN_INFO" ]] && have whois; then
    ASN_INFO=$(timeout 10 whois "$REMOTE_IP" 2>/dev/null | grep -iE '^(OrgName|org-name|netname|descr)\s*:' | head -1 | cut -d: -f2- | sed 's/^ *//')
  fi
  row "IP owner (ASN)" "$ASN_INFO"
fi

# ---------- Timing ----------
section "Timing (avg of $RUNS runs, $FINAL_URL)"
FMT='%{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}\n'
for ((i=1; i<=RUNS; i++)); do
  curl -s -o /dev/null -A "$UA" --max-time 20 -w "$FMT" "$FINAL_URL" >> "$TMP/times"
done
awk -v G="$G" -v Y="$Y" -v R="$R" -v N="$N" -v D="$D" '
  { dns+=$1; con+=$2; tls+=$3; ttfb+=$4; tot+=$5;
    if (NR==1 || $4<mn) mn=$4; if ($4>mx) mx=$4; n++ }
  function ms(x){ return sprintf("%7.1f ms", x*1000) }
  function col(x, a, b){ return (x*1000<a ? G : (x*1000<b ? Y : R)) ms(x) N }
  END {
    dns/=n; con/=n; tls/=n; ttfb/=n; tot/=n
    printf "  %s%-22s%s %s\n", D, "DNS lookup", N, ms(dns)
    printf "  %s%-22s%s %s   %s(+%.1f ms)%s\n", D, "TCP connect", N, ms(con), D, (con-dns)*1000, N
    if (tls>0) printf "  %s%-22s%s %s   %s(+%.1f ms)%s\n", D, "TLS handshake", N, ms(tls), D, (tls-con)*1000, N
    printf "  %s%-22s%s %s   %s(server think: %.1f ms)%s\n", D, "TTFB", N, col(ttfb,200,600), D, (ttfb-(tls>0?tls:con))*1000, N
    printf "  %s%-22s%s %s\n", D, "Total", N, col(tot,500,1500)
    printf "  %s%-22s%s %s%.1f / %.1f ms%s\n", D, "TTFB min / max", N, D, mn*1000, mx*1000, N
  }' "$TMP/times"

# ---------- TLS ----------
TLS_HOST=$(echo "$FINAL_URL" | sed -E 's#^https?://##; s#[/:?\#].*$##')
if [[ "$FINAL_URL" =~ ^https:// ]] && have openssl; then
  section "TLS certificate ($TLS_HOST)"
  CERT=$(echo | timeout 10 openssl s_client -servername "$TLS_HOST" -connect "$TLS_HOST:443" 2>/dev/null)
  if [[ -n "$CERT" ]]; then
    INFO=$(echo "$CERT" | openssl x509 -noout -subject -issuer -enddate -ext subjectAltName 2>/dev/null)
    row "Subject" "$(echo "$INFO" | grep '^subject=' | sed 's/^subject= *//')"
    row "Issuer" "$(echo "$INFO" | grep '^issuer=' | sed 's/^issuer= *//')"
    END=$(echo "$INFO" | grep '^notAfter=' | cut -d= -f2)
    if [[ -n "$END" ]]; then
      DAYS=$(( ($(date -d "$END" +%s) - $(date +%s)) / 86400 ))
      if (( DAYS < 14 )); then DL=$(bad "$DAYS days left"); elif (( DAYS < 30 )); then DL=$(warn "$DAYS days left"); else DL=$(ok "$DAYS days left"); fi
      row "Expires" "$END  ($DL)"
    fi
    SAN=$(echo "$INFO" | grep -A1 'Subject Alternative Name' | tail -1 | sed 's/DNS://g; s/^ *//')
    [[ ${#SAN} -gt 90 ]] && SAN="${SAN:0:90}…"
    row "SANs" "$SAN"
    row "Protocol / cipher" "$(echo "$CERT" | grep -m1 '^New,' | sed 's/^New, //; s/, Cipher is / · /')"
  else
    row "" "$(warn 'could not retrieve certificate')"
  fi
fi

# ---------- CDN ----------
section "CDN / Edge"
H=$(tr 'A-Z' 'a-z' < "$TMP/headers")
CDNS=()
chk() { echo "$H" | grep -qE "$2" && CDNS+=("$1"); }
chk "Cloudflare"      '^cf-ray:|^server: cloudflare'
chk "AWS CloudFront"  '^x-amz-cf-id:|^x-amz-cf-pop:|via:.*cloudfront'
chk "Fastly"          '^x-fastly|^fastly-|x-served-by:.*cache-|^x-timer:'
chk "Akamai"          '^x-akamai|^akamai-|server: akamai|^x-check-cacheable:'
chk "Vercel"          '^x-vercel-id:|server: vercel'
chk "Netlify"         '^x-nf-request-id:|server: netlify'
chk "Google Cloud CDN" 'via:.*google|server: gse|server: gws|^x-goog-'
chk "Azure Front Door" '^x-azure-ref:|^x-msedge-ref:'
chk "Bunny CDN"       'server: bunnycdn|^cdn-pullzone:'
chk "KeyCDN"          'server: keycdn'
chk "StackPath"       '^x-hw:|server: stackpath'
chk "Sucuri"          '^x-sucuri-id:|server: sucuri'
chk "Imperva/Incapsula" '^x-iinfo:|incap_ses|^x-cdn: imperva'
chk "Varnish"         '^x-varnish:|via:.*varnish'
echo "$H" | grep -q '^server: github.com' && echo "$H" | grep -q '^x-github-request-id:' \
  && ! echo "$H" | grep -q '^x-github-edge-region:' && CDNS+=("GitHub Pages")
chk "Shopify"         '^x-shopid:|^x-shopify'
# CNAME-based hints
CN=$(echo "${CNAME_CHAIN:-}" | tr 'A-Z' 'a-z')
[[ "$CN" =~ cloudfront\.net ]]   && CDNS+=("AWS CloudFront (CNAME)")
[[ "$CN" =~ akamai|edgekey|edgesuite ]] && CDNS+=("Akamai (CNAME)")
[[ "$CN" =~ fastly ]]            && CDNS+=("Fastly (CNAME)")
[[ "$CN" =~ azureedge|azurefd ]] && CDNS+=("Azure (CNAME)")
[[ "$CN" =~ cdn\.cloudflare|cloudflare ]] && CDNS+=("Cloudflare (CNAME)")
[[ "$CN" =~ vercel ]]            && CDNS+=("Vercel (CNAME)")
[[ "$CN" =~ netlify ]]           && CDNS+=("Netlify (CNAME)")
# ASN-based hint
[[ "${ASN_INFO:-}" =~ CLOUDFLARE ]] && CDNS+=("Cloudflare (ASN)")
[[ "${ASN_INFO:-}" =~ AKAMAI ]]     && CDNS+=("Akamai (ASN)")
[[ "${ASN_INFO:-}" =~ FASTLY ]]     && CDNS+=("Fastly (ASN)")

if [[ ${#CDNS[@]} -gt 0 ]]; then
  row "Detected" "$(ok "$(printf '%s\n' "${CDNS[@]}" | awk '{k=$0; sub(/ \(.*/,"",k)} !s[k]++' | paste -sd ',' - | sed 's/,/, /g')")"
else
  row "Detected" "$(warn 'none detected (origin server or unknown CDN)')"
fi
POP=$(printf '%s ' "$(hdr cf-ray | sed 's/.*-//')" "$(hdr x-amz-cf-pop)" "$(hdr x-served-by | grep -i cache)" "$(hdr x-vercel-id | cut -d: -f1)" | xargs)
row "POP / edge" "$POP"
row "Via" "$(hdr_all via)"

# ---------- Cache ----------
section "Cache"
CS=""
for h in cf-cache-status x-cache x-vercel-cache x-nf-cache-status x-cache-status x-proxy-cache x-drupal-cache x-litespeed-cache; do
  v=$(hdr "$h"); [[ -n "$v" ]] && CS+="$h=$v  "
done
if [[ -n "$CS" ]]; then
  if echo "$CS" | grep -qi 'hit'; then CS=$(ok "$CS"); elif echo "$CS" | grep -qi 'miss\|dynamic\|bypass'; then CS=$(warn "$CS"); fi
fi
row "Cache status" "$CS"
row "Cache-Control" "$(hdr_all cache-control)"
row "Age" "$(hdr age)"
row "Expires" "$(hdr expires)"
row "ETag" "$(hdr etag)"
row "Last-Modified" "$(hdr last-modified)"
row "Vary" "$(hdr_all vary)"
row "Pragma" "$(hdr pragma)"
row "Content-Encoding" "$(hdr content-encoding)"
CC=$(hdr_all cache-control | tr 'A-Z' 'a-z')
if [[ -n "$CC" ]]; then
  MAXAGE=$(echo "$CC" | grep -oE 's-maxage=[0-9]+|max-age=[0-9]+' | head -1 | cut -d= -f2)
  if   [[ "$CC" =~ no-store ]];      then V=$(warn "not cacheable (no-store)")
  elif [[ "$CC" =~ private ]];       then V=$(warn "browser-only (private)")
  elif [[ "$CC" =~ no-cache ]];      then V=$(warn "must revalidate every request (no-cache)")
  elif [[ -n "$MAXAGE" && "$MAXAGE" -gt 0 ]]; then (( MAXAGE >= 3600 )) && H_="~$((MAXAGE/3600)) h" || { (( MAXAGE >= 60 )) && H_="~$((MAXAGE/60)) min" || H_=""; }
    V=$(ok "cacheable for ${MAXAGE}s${H_:+ ($H_)}")
  else V="unclear"; fi
  row "Verdict" "$V"
fi

# ---------- Security headers ----------
section "Security headers"
for h in strict-transport-security content-security-policy x-frame-options x-content-type-options referrer-policy permissions-policy cross-origin-opener-policy; do
  v=$(hdr "$h")
  if [[ -n "$v" ]]; then
    [[ ${#v} -gt 70 ]] && v="${v:0:70}…"
    printf "  ${G}✔${N} ${D}%-28s${N} %s\n" "$h" "$v"
  else
    printf "  ${R}✘${N} ${D}%-28s${N} ${D}missing${N}\n" "$h"
  fi
done
row "X-Powered-By" "$(hdr x-powered-by)"

# ---------- Raw headers ----------
if [[ $SHOW_RAW -eq 1 ]]; then
  section "Raw headers (all hops)"
  tr -d '\r' < "$TMP/all_headers" | while IFS= read -r line; do
    if [[ "$line" =~ ^HTTP/ ]]; then
      printf "  ${B}${Y}%s${N}\n" "$line"
    elif [[ "$line" =~ ^([^:]+):[[:space:]]?(.*)$ ]]; then
      printf "  ${C}%s${N}: %s\n" "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    else
      echo
    fi
  done
fi
echo
