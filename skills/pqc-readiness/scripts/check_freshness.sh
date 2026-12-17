#!/usr/bin/env bash
# Report how old this skill's reference snapshots are, and what to distrust at
# that age. Read-only; no network.
#
#   check_freshness.sh            # all reference files
#   check_freshness.sh --quiet    # one verdict line
#
# Exit: 0 fresh · 1 a volatile reference is stale or its marker is unreadable
#       · 2 could not check (no references, bad arguments).
#
# Anything it cannot parse is reported as UNKNOWN and counted as stale: a
# reference whose age cannot be established is not a reference you should quote.

set -uo pipefail

die() { printf 'error: %s\n' "$*" >&2; exit 2; }

QUIET=0
case "${1:-}" in
  --quiet|-q) QUIET=1 ;;
  -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  "") ;;
  *) die "unknown argument: $1 (use --quiet or --help)" ;;
esac

REF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../references" 2>/dev/null && pwd)" \
  || die "cannot locate references/ beside this script"

# Thresholds in days, by how fast the content rots.
STALE_HIGH=45
STALE_MIXED=120
STALE_LOW=365

# Normalise both ends to midnight: BSD `date -j -f %Y-%m-%d` fills the missing
# time fields from the current clock, which disagrees with the GNU branch by up
# to a day across a DST boundary.
to_epoch() {
  date -j -f "%Y-%m-%d %H:%M:%S" "$1 00:00:00" +%s 2>/dev/null \
    || date -d "$1 00:00:00" +%s 2>/dev/null
}
today_epoch="$(to_epoch "$(date +%Y-%m-%d)")"
[[ -n "$today_epoch" ]] || die "cannot compute today's date"

stale_any=0
parsed=0
rows=()

for f in "$REF_DIR"/*.md; do
  [[ -e "$f" ]] || continue
  base="$(basename "$f")"
  marker="$(head -1 "$f" 2>/dev/null)"
  snap="$(sed -n 's/.*snapshot: *\([0-9][0-9-]*\).*/\1/p' <<<"$marker")"
  vol="$(sed -n 's/.*volatility: *\([a-z]*\).*/\1/p' <<<"$marker")"

  if [[ -z "$snap" ]]; then
    case "$marker" in
      *snapshot:*) why="snapshot: present but its value is not a YYYY-MM-DD date" ;;
      *)           why="no snapshot marker on line 1" ;;
    esac
    rows+=("$(printf '%-34s %-7s %6s  UNKNOWN (%s)' "$base" "${vol:-?}" "-" "$why")")
    stale_any=1
    continue
  fi
  snap_epoch="$(to_epoch "$snap")"
  if [[ -z "$snap_epoch" ]]; then
    rows+=("$(printf '%-34s %-7s %6s  UNKNOWN (snapshot date %s is not a date)' "$base" "${vol:-?}" "-" "$snap")")
    stale_any=1
    continue
  fi

  parsed=$((parsed + 1))
  age=$(( (today_epoch - snap_epoch) / 86400 ))

  case "$vol" in
    high)  limit=$STALE_HIGH ;;
    mixed) limit=$STALE_MIXED ;;
    low)   limit=$STALE_LOW ;;
    *)     printf 'warning: %s has unrecognised volatility "%s" — treating it as high\n' "$base" "${vol:-<none>}" >&2
           vol="${vol:-?}"; limit=$STALE_HIGH ;;
  esac

  if (( age < 0 )); then
    rows+=("$(printf '%-34s %-7s %5dd  UNKNOWN (snapshot is in the future)' "$base" "$vol" "$age")")
    stale_any=1
  elif (( age > limit )); then
    rows+=("$(printf '%-34s %-7s %5dd  STALE' "$base" "$vol" "$age")")
    [[ "$vol" == "low" ]] || stale_any=1
  else
    rows+=("$(printf '%-34s %-7s %5dd  ok' "$base" "$vol" "$age")")
  fi
done

if (( parsed == 0 )); then
  printf 'ERROR no parseable reference snapshots in %s — nothing was checked.\n' "$REF_DIR" >&2
  exit 2
fi

if (( QUIET == 0 )); then
  printf 'Reference snapshots (today %s)\n\n' "$(date +%Y-%m-%d)"
  printf '   %-34s %-7s %6s\n' "file" "rots" "age"
  for r in ${rows[@]+"${rows[@]}"}; do printf '   %s\n' "$r"; done
  cat <<'NOTE'

What this does and does not mean:

  Durable regardless of age — the method, the two clocks, algorithm names and
  sizes, and NIST IR 8547's deprecation dates. Final text does not rot.

  Distrust at any age — which library version ships PQ support and whether it
  is on by default, cloud and vendor support, adoption percentages, the
  CA/Browser Forum's position on ML-DSA certificates, and anything still in
  development (FIPS 206, HQC) or still being written into a mandate.

  Measure rather than refresh where you can. pq_tls_probe.sh against the real
  endpoint, `openssl version`, `ssh -Q kex`, and the lockfile in front of you
  are current by construction and are about the system you are assessing.

  references/REFRESH.md has the primary sources and the questions to re-ask.
NOTE
fi

if (( stale_any )); then
  (( QUIET == 1 )) && printf 'STALE  a volatile reference needs refreshing before it is quoted — see references/REFRESH.md\n'
  exit 1
fi
(( QUIET == 1 )) && printf 'OK  reference snapshots are within their useful age\n'
exit 0
