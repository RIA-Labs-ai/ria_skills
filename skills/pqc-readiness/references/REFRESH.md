<!-- snapshot: 2026-12-17 volatility: low -->

# Refreshing the snapshot

Run this when `check_freshness.sh` says the references are old and the work in
front of you depends on a volatile fact. It is a bounded job — an hour, not a
research project — because the questions are already written.

Update the `<!-- snapshot: YYYY-MM-DD -->` marker at the top of each file you
touch. Leaving a stale date on a freshly-edited file is worse than leaving the
file alone, because the next reader trusts the marker.

## A snapshot date is not evidence the snapshot is current

This file's own 8 December 2026 snapshot was taken **after** the NSA advisory
of 2 December and the Chrome and Edge announcements of 3–4 December, and
contained none of them. The marker said nine days old; the content was already
wrong about the most consequential week in the field that year.

So the date tells you when someone last ran this procedure, not what they
found. Two habits follow:

- **When a refresh turns up nothing, say so explicitly in the commit or the
  note** — "checked, no change" is a different claim from "not checked", and
  only one of them is reassuring.
- **Check the browser root programmes, not only the CA/Browser Forum.** The
  Forum moves by ballot; Chrome and Edge move by blog post with a date on it,
  and in December 2026 they set a deprecation deadline the Forum had not
  balloted. The Chrome Root Program announcements list and the Edge dev blog
  belong in the primary-source list below for that reason.

## What counts as a primary source

In descending order, and never skip down a level silently:

1. **The standards body or vendor's own publication** — a NIST SP or IR, a FIPS,
   an NSA advisory, an IETF RFC, a project's release notes or changelog, a CA/
   Browser Forum ballot. This is the only thing that settles a date.
2. **A measurement you took** — a handshake, an installed version, a scan. This
   settles "does it work here", which is usually the real question.
3. **A reputable implementer writing about their own deployment** — Cloudflare,
   Google, AWS, Mozilla, OpenSSL on their own blogs. Good for adoption reality,
   not for other people's dates.
4. **Aggregators, trackers and vendor marketing.** Useful only to find the
   primary source. Never cite one for a date. During this skill's own research,
   secondary sources disagreed with each other on FIPS 206, on IR 8547's status,
   and on the CNSA 2.0 networking deadline — three for three.

## The questions, by file

### standards-and-deadlines.md

- **NIST IR 8547** — any revision since the 27 October 2026 final? The tables are
  the thing; re-read them rather than trusting a summary.
  <https://csrc.nist.gov/pubs/ir/8547/final>
- **FIPS 206 (FN-DSA)** and **HQC** — still in development, or published? Both
  were pending at the last snapshot, and both would add a row to the algorithm
  table. <https://csrc.nist.gov/projects/post-quantum-cryptography>
- **SP 800-131A, SP 800-52, SP 800-227** — IR 8547 promises revisions to all
  three. A new SP 800-52 revision is the one that changes TLS advice.
- **EO 14412 and OMB M-26-15** — read the primary texts; this skill's entries are
  secondary. Any FAR rule finalised? That is what reaches contractors.
- **CNSA 2.0** — NSA's own FAQ, not a summary of it.
  <https://www.nsa.gov/cybersecurity/post-quantum-cryptography/>
- **CA/Browser Forum — ask about both working groups.** (a) Has a ballot
  allowing ML-DSA in publicly trusted **TLS** certificates passed? This is the
  single fact most likely to have changed, and the one that flips "you cannot
  have a PQ certificate" to "you can". Check the Server working group's ballots
  and the current Baseline Requirements version. (b) Has anything changed for
  **S/MIME** since ballot SMC013 (adopted 22 August 2025, ML-DSA and ML-KEM
  permitted)? Asking only about TLS is how this skill missed S/MIME for a year.
  <https://cabforum.org/>
- **UK NCSC, EU, BSI, ANSSI** — any timeline revisions.

### ecosystem-support.md

Assume every row is wrong until checked. Fastest path, in order:

1. `openssl version`, `openssl list -kem-algorithms`, `ssh -Q kex` on a current
   machine — this settles the two that matter most, locally and instantly.
2. Release notes, not blog posts, for: OpenSSL, OpenSSH, Go, the JDK, Node.js,
   `cryptography` (Python), rustls, .NET.
3. Cloud and CDN documentation for TLS policy names and defaults. Check the
   **origin-facing** leg separately from the edge — they move at different
   speeds and the gap is the finding.
4. Adoption numbers: Cloudflare Radar and Censys publish measurements. These are
   colour, not evidence; do not let a percentage carry an argument.

### migration-patterns.md and discovery-recipes.md

Mostly durable. The sizes are fixed by FIPS 203/204/205 and will not change.
Revisit only if: a new signature standard lands (add rows), the composite
signature picture moves from "standardised but not adopted" to adopted, or the
CBOM tooling section names a project that has died.

### effort-and-cost.md, estate-scale.md, assets/

Durable by construction — they are method, not facts. The one thing worth
updating is the effort table, and the right source is your own first
measurement, not anyone's published figure. Replace a row the moment you have
a real number for it.

## Rewriting, not appending

When a fact changes, replace it and say what it replaced if the old belief was
load-bearing — "public TLS certificates are still classical" becoming false is
the kind of change that invalidates advice elsewhere in the skill. Grep the
whole skill directory for the old claim before you declare the update done:

```bash
grep -rn "publicly trusted\|CA/Browser\|still classical" .
```
