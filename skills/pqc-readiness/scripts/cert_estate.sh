#!/usr/bin/env bash
# Enumerate an organisation's publicly trusted certificates from Certificate
# Transparency, then grade each chain on both clocks.
#
# Why this exists: a key-exchange probe answers "is this hop harvestable".
# It cannot answer "which of our certificates break, and when" — and that is
# now the question with the nearest date on it. Two things come out of here
# that nothing else in this skill finds:
#
#   * chains through an ECDSA P-256 CA, which Chrome and Edge stop trusting on
#     2027-03-15 with a full-page interstitial;
#   * certificates valid past 2030, which will still be in service when
#     NIST IR 8547's deprecation lands.
#
# CT is a public log, so this enumerates hostnames you may not have known
# about — including internal-sounding names leaked by a public certificate.
# That is a finding in its own right and the reason to run it before an
# auditor does.
#
# Usage:
#   cert_estate.sh DOMAIN [--limit N] [--probe] [--json]
#   cert_estate.sh --hosts FILE [--limit N] [--probe] [--json]
#
#   --hosts F   read hostnames from a file, one per line, instead of querying
#               CT. crt.sh has no SLA and 502s often; this is how you use an
#               account-backed source (SSLMate ct-search, Censys) or an
#               internal list without losing the chain grading below. It is
#               also the only way to inspect a private-PKI estate, which never
#               appears in CT at all.
#   --limit N   stop after N distinct hostnames (default 40; CT answers can be
#               thousands of rows on a large estate)
#   --probe     also run pq_tls_probe.sh against each reachable host
#   --json      emit one JSON object per host instead of the table
#
# Exit: 0 nothing dated found · 1 at least one dated finding · 2 could not query
set -uo pipefail

OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DOMAIN=""; LIMIT=40; PROBE=0; JSON=0; HOSTFILE=""

die() { printf 'ERROR %s\n' "$1" >&2; exit 2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hosts) [[ $# -ge 2 ]] || die "--hosts needs a file"; HOSTFILE="$2"; shift; shift ;;
    --limit) [[ $# -ge 2 ]] || die "--limit needs a value"; LIMIT="$2"; shift; shift ;;
    --probe) PROBE=1; shift ;;
    --json)  JSON=1; shift ;;
    -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) [[ -z "$DOMAIN" ]] || die "give one domain"; DOMAIN="$1"; shift ;;
  esac
done
if [[ -n "$HOSTFILE" ]]; then
  [[ -z "$DOMAIN" ]] || die "give either a DOMAIN or --hosts, not both"
  [[ -r "$HOSTFILE" ]] || die "cannot read $HOSTFILE"
else
  [[ -n "$DOMAIN" ]] || die "usage: cert_estate.sh DOMAIN|--hosts FILE [--limit N] [--probe] [--json]"
  case "$DOMAIN" in */*|*:*) die "give a bare domain, not a URL" ;; esac
  command -v curl >/dev/null 2>&1 || die "curl not found"
fi
command -v python3 >/dev/null 2>&1 || die "python3 not found"

# crt.sh is free and needs no key. It is also frequently slow or 502, so retry
# rather than reporting an empty estate as a clean one — an empty answer here
# must never be mistaken for "no certificates".
HOSTS=""
SOURCE="crt.sh (Certificate Transparency)"
if [[ -n "$HOSTFILE" ]]; then
  SOURCE="$HOSTFILE (supplied list, not CT)"
  HOSTS="$(sed 's/#.*//' "$HOSTFILE" | tr -d '\r' | awk 'NF' | tr 'A-Z' 'a-z' | sed 's/^\*\.//' | sort -u)"
  [[ -n "$HOSTS" ]] || die "$HOSTFILE contained no hostnames"
fi
[[ -n "$HOSTS" ]] || for attempt in 1 2 3; do
  RAW="$(curl -sS --max-time 90 \
    -H 'Accept: application/json' \
    "https://crt.sh/?q=%25.${DOMAIN}&output=json" 2>/dev/null)"
  [[ -n "$RAW" ]] && HOSTS="$(printf '%s' "$RAW" | python3 -c '
import json, sys
try:
    rows = json.load(sys.stdin)
except Exception:
    sys.exit(1)
seen = set()
for r in rows:
    for n in (r.get("name_value") or "").split("\n"):
        n = n.strip().lower().lstrip("*.")
        if n and "*" not in n and n not in seen:
            seen.add(n); print(n)
' 2>/dev/null)"
  [[ -n "$HOSTS" ]] && break
  sleep $((attempt * 5))
done

if [[ -z "$HOSTS" && -z "$HOSTFILE" ]]; then
  die "crt.sh returned nothing for ${DOMAIN} after 3 attempts. This is NOT
      evidence that no certificates exist — it is an unqueried source. Retry
      later, or use an account-backed CT API (SSLMate's ct-search, Censys) and
      record the row as unmeasured in the meantime."
fi

TOTAL="$(printf '%s\n' "$HOSTS" | wc -l | tr -d ' ')"
HOSTS="$(printf '%s\n' "$HOSTS" | head -n "$LIMIT")"
SHOWN="$(printf '%s\n' "$HOSTS" | wc -l | tr -d ' ')"

[[ $JSON -eq 0 ]] && {
  printf '== certificate estate for %s\n' "${DOMAIN:-$HOSTFILE}"
  printf '   source: %s, queried %s\n' "$SOURCE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '   %s distinct hostnames; inspecting %s (--limit %s)\n\n' "$TOTAL" "$SHOWN" "$LIMIT"
  printf '   %-44s %-10s %-11s %s\n' "host" "leaf key" "expires" "chain"
  printf '   %-44s %-10s %-11s %s\n' "----" "--------" "-------" "-----"
}

FINDINGS=0
while IFS= read -r h; do
  [[ -n "$h" ]] || continue
  dir="$(mktemp -d 2>/dev/null)" || continue
  echo | timeout 15 "$OPENSSL_BIN" s_client -connect "$h:443" -servername "$h" -showcerts \
      </dev/null 2>/dev/null \
    | awk -v d="$dir" '/-----BEGIN CERTIFICATE-----/{n++} n{print > (d "/c" n ".pem")}'

  if ! ls "$dir"/c*.pem >/dev/null 2>&1; then
    [[ $JSON -eq 0 ]] && printf '   %-44s %-10s %-11s %s\n' "$h" "-" "-" "no handshake (not tested)"
    [[ $JSON -eq 1 ]] && printf '{"host":"%s","reachable":false}\n' "$h"
    rm -rf "$dir"; continue
  fi

  leaf="$dir/c1.pem"
  lkey="$("$OPENSSL_BIN" x509 -in "$leaf" -noout -text 2>/dev/null \
          | awk '/Public Key Algorithm/{a=$NF} /Public-Key:/{gsub(/[()]/,"",$2); b=$2} /NIST CURVE/{c=$NF} END{
              if (c != "") print (a ~ /ecPublicKey/ ? c : a); else print b "bit"
            }')"
  exp="$("$OPENSSL_BIN" x509 -in "$leaf" -noout -enddate 2>/dev/null | sed 's/notAfter=//')"
  expiso="$(python3 - "$exp" <<'PY' 2>/dev/null
import sys, datetime
try:
    print(datetime.datetime.strptime(sys.argv[1].strip(), "%b %d %H:%M:%S %Y %Z").date().isoformat())
except Exception:
    print("?")
PY
)"

  p256ca=""; past2030=""
  for c in "$dir"/c*.pem; do
    bc="$("$OPENSSL_BIN" x509 -in "$c" -noout -ext basicConstraints 2>/dev/null)"
    case "$bc" in *CA:TRUE*) ;; *) continue ;; esac
    if "$OPENSSL_BIN" x509 -in "$c" -noout -text 2>/dev/null | grep -q 'NIST CURVE: P-256'; then
      p256ca="$p256ca $("$OPENSSL_BIN" x509 -in "$c" -noout -subject 2>/dev/null | sed 's/.*CN *= *//')"
    fi
  done
  case "$expiso" in 203[0-9]-*|20[4-9][0-9]-*|2[1-9][0-9][0-9]-*) past2030="yes" ;; esac

  note=""
  [[ -n "$p256ca" ]] && { note="P-256 CA:$p256ca — BREAKS 2027-03-15"; FINDINGS=1; }
  [[ -n "$past2030" ]] && { note="${note:+$note; }valid past 2030"; FINDINGS=1; }
  [[ -z "$note" ]] && note="ok"

  if [[ $JSON -eq 1 ]]; then
    printf '{"host":"%s","reachable":true,"leaf_key":"%s","expires":"%s","p256_ca":"%s","past_2030":%s}\n' \
      "$h" "$lkey" "$expiso" "$(printf '%s' "$p256ca" | sed 's/^ //')" \
      "$([[ -n "$past2030" ]] && echo true || echo false)"
  else
    printf '   %-44s %-10s %-11s %s\n' "$h" "$lkey" "$expiso" "$note"
  fi

  if [[ $PROBE -eq 1 && -x "$HERE/pq_tls_probe.sh" ]]; then
    "$HERE/pq_tls_probe.sh" -q "$h" 2>/dev/null | sed 's/^/      /'
  fi
  rm -rf "$dir"
done <<< "$HOSTS"

[[ $JSON -eq 0 ]] && cat <<NOTE

What this did and did not establish:
  * Source was: $SOURCE. A supplied list is only as complete as its source;
    CT is complete for publicly trusted certificates and blind to everything
    else.
  * CT lists certificates that were *issued*, not certificates in service. A
    host here that does not answer is not necessarily gone — it may be
    internal, decommissioned, or behind an allowlist. Record it as unmeasured.
  * It covers publicly trusted certificates only. An internal CA issues
    nothing to CT, so your private PKI is entirely absent from this table and
    has to be inventoried from the CA itself.
  * $TOTAL hostnames came from that source and $SHOWN were inspected. Raise
    --limit before treating this as complete.
  * "valid past 2030" is an agility finding, not a break: shortening issuance
    lifetimes now is the cheap half of the PKI work.
NOTE

exit $FINDINGS
