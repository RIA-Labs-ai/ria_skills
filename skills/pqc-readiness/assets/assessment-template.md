# Post-quantum readiness assessment — <system / product / estate>

**Assessed:** <date> · **By:** <name> · **Next review:** <date>
**Scope:** <what was in scope, and explicitly what was not>

## Summary

Three to five sentences. What the exposure is, which clock dominates, the single
most valuable action, and roughly what the first phase costs. No algorithm
tutorial — the reader wants the decision.

## Data classes and secrecy lifetime (X)

| Data class | Must stay secret until | Source | Where it is encrypted in transit / at rest |
|---|---|---|---|
| | | stated by owner / assumed | |

Mark every assumed lifetime. The assumed ones are the questions to take back to
the business, and they drive the whole ranking.

## Register

The centre of the document. One row per asset, ordered by priority.

| # | Asset | Where | Algorithm today | Clock | Risk | Action | Effort | Owner | Target | Evidence |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | | | | confidentiality / authentication | H/M/L | enable hybrid / upgrade / re-key / re-architect / vendor / accept | S/M/L/XL | | | measured / read / inferred |

Conventions that keep this honest:

- **Clock** — confidentiality (HNDL, already running) or authentication (starts
  at a CRQC, but set by replacement lead time). Both, where the asset has both.
- **Risk** — consequence first. A one-line config change can still be the
  highest-risk row; note that it is cheap in **Effort**, not by demoting it.
- **Evidence** — *measured* (you ran the handshake or read the certificate),
  *read* (you opened the source or config), *inferred* (version numbers,
  defaults, vendor claims). Reviewers treat these differently, and should.
- **Effort** — S ≤ 2 days, M ≤ 2 weeks, L ≤ 1 quarter, XL beyond that or gated
  on a hardware revision. Ranges per action are in
  `references/effort-and-cost.md`. A flat column that does not separate an
  afternoon from two quarters is what makes a register unplannable.
- **Owner** — where unknown, write the question ("who owns the ALB config?")
  rather than leaving it blank. A blank reads as nobody's problem.

## Not assessed

List what you could not reach: vendor internals, systems outside scope,
environments you had no access to, binaries you did not scan. An unexamined
dependency is a finding with an owner, not a blank space.

## Plan

**Phase 1 — now, cheap, useful regardless of timelines.**
Typically: enable hybrid key exchange on the paths carrying long-lived data,
upgrade the libraries and runtimes that gate it, stand up the inventory in CI,
add the test that fails if the configuration reverts, and send the vendor
questions — because their answers take weeks and the clock on that is calendar,
not effort.

> **Phase 1 is the cheap work, not all of the urgent work.** Say so explicitly
> here. The ranking in the register puts every confidentiality asset where
> X + Y > Z at the top, and for most organisations that set also contains
> backups, replication, data-key wrapping and vendor-held data — none of which
> Phase 1 touches. A team that completes Phase 1 has done four genuinely
> valuable things and is not finished with the urgent half. Name the top-ranked
> items that Phase 1 does *not* address, right here, so nobody infers otherwise.

**Phase 2 — this year.**
The urgent-but-not-cheap remainder: data-key wrapping and backup paths,
internal PKI and code signing; vendor answers chased and recorded;
fixed-size assumptions removed; algorithm identifiers moved into configuration.

**Phase 3 — scheduled, with triggers.**
Hardware and device roots of trust; public certificates once the CA ecosystem
allows; the eventual second transition from hybrid to PQ-only. Each with a
trigger condition, not only a date — "when the CA/Browser Forum permits ML-DSA",
"at the next hardware revision".

## Assumptions and open questions

Numbered, each with who can answer it.

## References used

Standards and dates with their primary links and the date you checked them.
