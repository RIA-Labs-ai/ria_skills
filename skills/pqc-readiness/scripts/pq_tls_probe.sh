#!/usr/bin/env bash
# Probe a TLS endpoint for post-quantum key exchange, and report the
# certificate's signature algorithm so both clocks are visible at once.
#
#   pq_tls_probe.sh example.com
#   pq_tls_probe.sh example.com:8443
#   pq_tls_probe.sh --sni origin.example.com 203.0.113.10:443
#   pq_tls_probe.sh '[2606:4700::1111]:443'
#   pq_tls_probe.sh --starttls postgres db.example.com:5432
#   pq_tls_probe.sh --quiet example.com    # verdict line only
#
# Exit: 0 a post-quantum group was negotiated · 1 the endpoint answered and
#       negotiated a classical group · 2 could not test (bad arguments, old
#       OpenSSL, or the endpoint never completed a TLS handshake).
#
# The 1-vs-2 distinction is the point: an unreachable host is not a finding
# about cryptography, and reporting one as "classical" puts a false row in
# someone's register.
#
# Needs OpenSSL 3.5 or newer. A system `openssl` is often older (LibreSSL on
# macOS has no PQ groups at all); install a current OpenSSL and point
# OPENSSL_BIN at it, because an old client makes every server look classical.

set -uo pipefail

OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
# Hybrids first, then pure ML-KEM: CNSA 2.0-style and internal deployments
# configure pure ML-KEM, and a probe that only knows the hybrids reports those
# as classical.
PQ_GROUPS=(X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 MLKEM768 MLKEM1024 MLKEM512)
CLASSICAL_GROUPS=(X25519 P-256 P-384)
STARTTLS_PORTS="25 587 110 143 993 995 389 5432 3306 5222"
QUIET=0
SNI=""
STARTTLS=""
TARGET=""

die() { printf 'error: %s\n' "$*" >&2; exit 2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --quiet|-q) QUIET=1; shift ;;
    --sni) [[ $# -ge 2 ]] || die "--sni needs a value"; SNI="$2"; shift; shift ;;
    --starttls) [[ $# -ge 2 ]] || die "--starttls needs a protocol (smtp, pop3, imap, ftp, xmpp, postgres, mysql, …)"; STARTTLS="$2"; shift; shift ;;
    -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option: $1" ;;
    *) [[ -z "$TARGET" ]] || die "give one target, not two ('$TARGET' and '$1')"; TARGET="$1"; shift ;;
  esac
done

[[ -n "$TARGET" ]] || die "usage: pq_tls_probe.sh [--sni NAME] [--starttls PROTO] [--quiet] HOST[:PORT]"
case "$TARGET" in
  */*) die "give HOST[:PORT], not a URL — try '${TARGET#*//}' with any path removed" ;;
esac

# Parse HOST:PORT, including bracketed IPv6 and bare IPv6 (which has colons of
# its own and so cannot be split on the last one).
case "$TARGET" in
  \[*\]:*) HOST="${TARGET%%]*}"; HOST="${HOST#[}"; PORT="${TARGET##*]:}" ;;
  \[*\])   HOST="${TARGET#[}"; HOST="${HOST%]}"; PORT=443 ;;
  *:*:*)   HOST="$TARGET"; PORT=443 ;;                      # bare IPv6
  *:*)     HOST="${TARGET%:*}"; PORT="${TARGET##*:}" ;;
  *)       HOST="$TARGET"; PORT=443 ;;
esac
[[ -n "$HOST" ]] || die "could not parse a host from '$TARGET'"
# openssl needs a literal IPv6 address bracketed in -connect.
case "$HOST" in *:*) CONNECT="[$HOST]:$PORT"; SHOWN="[$HOST]:$PORT" ;; *) CONNECT="$HOST:$PORT"; SHOWN="$HOST:$PORT" ;; esac
case "$PORT" in ''|*[!0-9]*) die "port '$PORT' is not a number (from '$TARGET')" ;; esac

# An SNI name must be a name. Sending a literal IP is a protocol error that some
# servers reject outright, so only default SNI from a hostname.
if [[ -z "$SNI" ]]; then
  case "$HOST" in
    *[a-zA-Z]*) case "$HOST" in *:*) ;; *) SNI="$HOST" ;; esac ;;
  esac
fi

command -v "$OPENSSL_BIN" >/dev/null 2>&1 || die "no openssl binary found (set OPENSSL_BIN)"

VERSION_LINE="$("$OPENSSL_BIN" version 2>/dev/null)"
case "$VERSION_LINE" in
  LibreSSL*) die "$VERSION_LINE has no post-quantum groups. Install OpenSSL 3.5+ and set OPENSSL_BIN." ;;
esac
# Ask the binary whether it knows ML-KEM at all, so "the client cannot" is never
# reported as "the server will not".
if ! "$OPENSSL_BIN" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM'; then
  die "$VERSION_LINE does not implement ML-KEM. Install OpenSSL 3.5+ and set OPENSSL_BIN."
fi

TIMEOUT=""
for t in timeout gtimeout; do
  command -v "$t" >/dev/null 2>&1 && { TIMEOUT="$t 10"; break; }
done
[[ -n "$TIMEOUT" ]] || printf 'warning: neither timeout(1) nor gtimeout found; a blackholed host will hang this probe\n' >&2

if [[ -z "$STARTTLS" ]]; then
  for p in $STARTTLS_PORTS; do
    [[ "$PORT" == "$p" ]] && printf 'warning: port %s normally speaks STARTTLS; without --starttls this will look like a failed handshake\n' "$PORT" >&2
  done
fi

handshake() {   # $1 = group list -> s_client transcript
  set -- "-groups" "$1"
  local args=(s_client -connect "$CONNECT" -tls1_3 -brief "$@")
  [[ -n "$SNI" ]] && args+=(-servername "$SNI")
  [[ -n "$STARTTLS" ]] && args+=(-starttls "$STARTTLS")
  # shellcheck disable=SC2086
  $TIMEOUT "$OPENSSL_BIN" "${args[@]}" </dev/null 2>&1
}

negotiated_group() {
  # OpenSSL reports a KEM group as "Negotiated TLS1.3 group" and a classical
  # ECDHE group as "Peer Temp Key". Reading only the first would make every
  # classical handshake look like no handshake at all.
  local g
  g="$(grep -i -m1 'negotiated tls1.3 group' <<<"$1" | sed 's/.*: *//')"
  # "Peer Temp Key: ECDH, P-256, 256 bits" or "Peer Temp Key: X25519, 253 bits":
  # keep the curve, drop the bit count.
  [[ -n "$g" ]] || g="$(grep -i -m1 'peer temp key' <<<"$1" | sed 's/.*: *//; s/, *[0-9]* bits *$//')"
  printf '%s' "$g"
}

is_pq() { case "$1" in *MLKEM*|*ML-KEM*|*mlkem*) return 0 ;; *) return 1 ;; esac; }

join_groups() { local IFS=:; printf '%s' "$*"; }

[[ $QUIET -eq 1 ]] || {
  printf '== %s%s\n' "$SHOWN" "${SNI:+ (SNI $SNI)}"
  printf '   client: %s\n\n' "$VERSION_LINE"
}

REACHED=0
FOUND=""

# One handshake offering every PQ group: what the server picks is what it
# prefers, which is the question. The per-group detail below is diagnosis.
out="$(handshake "$(join_groups "${PQ_GROUPS[@]}")")"
ng="$(negotiated_group "$out")"
[[ -n "$ng" ]] && REACHED=1
is_pq "$ng" && FOUND="$ng"

if [[ -z "$FOUND" ]]; then
  for g in "${CLASSICAL_GROUPS[@]}"; do
    cg="$(negotiated_group "$(handshake "$g")")"
    [[ -n "$cg" ]] && { REACHED=1; CLASSICAL_SEEN="$cg"; break; }
  done
fi

# Chrome (announced 2026-12-03) and Edge (2026-12-04) both stop trusting
# certificate chains containing a CA whose key is ECDSA P-256 on 2027-03-15:
# full-page interstitial in Chrome, full-page warning in Edge. It applies to
# CA keys, not leaf keys, and excludes privately-trusted roots. That is a
# dated, enforced break with nothing to do with when a CRQC arrives, and it is
# invisible to a key-exchange probe — so look for it here, where we already
# have the chain.
#
# Sets P256_CA_LIST to the subjects of any offending CA certificates.
P256_CA_LIST=""
p256_ca_check() {
  local dir cert bc alg
  dir="$(mktemp -d 2>/dev/null)" || return 0
  $TIMEOUT "$OPENSSL_BIN" s_client -connect "$CONNECT" ${SNI:+-servername "$SNI"} \
      ${STARTTLS:+-starttls "$STARTTLS"} -showcerts </dev/null 2>/dev/null \
    | awk -v d="$dir" '/-----BEGIN CERTIFICATE-----/{n++} n{print > (d "/c" n ".pem")}'
  for cert in "$dir"/c*.pem; do
    [[ -f "$cert" ]] || continue
    bc="$("$OPENSSL_BIN" x509 -in "$cert" -noout -ext basicConstraints 2>/dev/null)"
    case "$bc" in *CA:TRUE*) ;; *) continue ;; esac
    alg="$("$OPENSSL_BIN" x509 -in "$cert" -noout -text 2>/dev/null \
           | grep -m1 'NIST CURVE')"
    case "$alg" in
      *P-256*)
        P256_CA_LIST="$P256_CA_LIST$("$OPENSSL_BIN" x509 -in "$cert" -noout -subject 2>/dev/null \
                       | sed 's/^subject= *//')
" ;;
    esac
  done
  rm -rf "$dir"
}
[[ $REACHED -eq 1 ]] && p256_ca_check

if [[ $QUIET -eq 0 ]]; then
  for g in "${PQ_GROUPS[@]}"; do
    gg="$(negotiated_group "$(handshake "$g")")"
    if [[ -n "$gg" ]]; then
      printf '   %-22s negotiated: %s\n' "$g" "$gg"
    else
      printf '   %-22s not offered or refused\n' "$g"
    fi
  done
  [[ -n "${CLASSICAL_SEEN:-}" ]] && printf '   %-22s %s\n' "(classical fallback)" "$CLASSICAL_SEEN"

  if [[ $REACHED -eq 1 ]]; then
    cert="$($TIMEOUT "$OPENSSL_BIN" s_client -connect "$CONNECT" ${SNI:+-servername "$SNI"} \
              ${STARTTLS:+-starttls "$STARTTLS"} </dev/null 2>/dev/null \
            | "$OPENSSL_BIN" x509 -noout -text 2>/dev/null)"
    if [[ -n "$cert" ]]; then
      printf '\n   certificate (authentication clock):\n'
      grep -m1 'Signature Algorithm' <<<"$cert" | sed 's/^ */     /'
      grep -m1 'Public-Key' <<<"$cert" | sed 's/^ */     /'
      grep -m1 'Not After' <<<"$cert" | sed 's/^ */     /'
    fi
    if [[ -n "$P256_CA_LIST" ]]; then
      printf '\n   chain (browser deprecation, 2027-03-15):\n'
      printf '%s' "$P256_CA_LIST" | while IFS= read -r l; do
        [[ -n "$l" ]] && printf '     ECDSA P-256 CA: %s\n' "$l"
      done
    fi
  fi
fi


# Printed after the verdict, and in quiet mode too: this is a dated break that
# a reader scanning only the verdict line would otherwise miss. It does not
# change the exit code — 0/1/2 stay the key-exchange answer, because callers
# and the skill's own documentation depend on that.
p256_warn() {
  [[ -n "$P256_CA_LIST" ]] || return 0
  printf 'WARN  %s chains through an ECDSA P-256 CA. Chrome and Edge stop trusting\n' "$SHOWN"
  printf '      this chain on 2027-03-15 (full-page interstitial). Re-issue from a CA\n'
  printf '      whose key is not ECDSA P-256. This is unrelated to quantum timelines.\n'
  printf '%s' "$P256_CA_LIST" | while IFS= read -r l; do
    [[ -n "$l" ]] && printf '      offending CA: %s\n' "$l"
  done
}

if [[ $REACHED -eq 0 ]]; then
  printf 'ERROR %s never completed a TLS 1.3 handshake — not tested.\n' "$SHOWN"
  [[ $QUIET -eq 0 ]] && cat <<'NOTE'
      This is not a finding about cryptography. Check the hostname and port,
      whether the service is reachable from here (VPN, firewall, split DNS),
      whether it speaks TLS 1.3 at all, and whether it needs --starttls.
NOTE
  exit 2
fi

if [[ -n "$FOUND" ]]; then
  [[ $QUIET -eq 0 ]] && printf '\n'
  printf 'PASS  %s negotiates %s — key exchange is post-quantum.\n' "$SHOWN" "$FOUND"
  [[ $QUIET -eq 0 ]] && cat <<'NOTE'
      Scope of this result: one endpoint, from this vantage point, at this
      moment. It says nothing about the hops behind it — edge-to-origin,
      service-to-service, database and backup paths are where classical key
      exchange usually survives. Probe those separately.
      The certificate is a separate question on the other clock. Public TLS
      certificates were still classical at this skill's last snapshot; check
      references/standards-and-deadlines.md and re-verify before stating it.
NOTE
  p256_warn
  exit 0
fi

[[ $QUIET -eq 0 ]] && printf '\n'
printf 'FAIL  %s answered and negotiated %s — key exchange is classical.\n' \
  "$SHOWN" "${CLASSICAL_SEEN:-a classical group}"
[[ $QUIET -eq 0 ]] && cat <<'NOTE'
      Traffic on this path can be recorded now and decrypted once a CRQC
      exists. Whether that matters here depends on how long this data must
      stay secret and on who is positioned to record it — rank it with X,
      do not assume it is urgent because a tool printed it.
      Usual causes: the TLS library predates PQ support; the group list is
      pinned in configuration; a proxy or inspection device in front of the
      server downgrades the handshake; or the endpoint is terminated by a
      managed service whose default is still classical.
NOTE
p256_warn
exit 1
