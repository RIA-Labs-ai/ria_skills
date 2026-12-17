<!-- snapshot: 2026-12-08 volatility: low -->

# When the unit is an organisation

The method in SKILL.md assumes you can run a scan and a probe against the thing
being assessed. At 1,200 repositories and tens of thousands of internal
endpoints that is not a procedure, and pretending otherwise produces a plan
nobody executes. What changes at estate scale is the unit of work, not the two
clocks.

## Assess platforms, not assets

Most of an estate's cryptography is decided in a handful of places: the ingress
tier, the service mesh, the standard base images, the shared client libraries,
the CI signing service, the KMS, the internal CA. Ten platform decisions
usually determine the posture of a thousand services.

So invert the inventory: find the platforms first, assess each one once, and
treat a service as inheriting its platform's posture unless it opts out.
Then sample to test that assumption — a dozen services across tiers and ages,
scanned and probed properly. What the sample finds that the platform model did
not predict is your real finding, because it tells you how much opt-out exists.

This also fixes the arithmetic on effort: a platform change is one piece of
work with N consumers to coordinate, and coordination is the cost. Budget it as
a rollout programme, not as N migrations.

## Two registers, not one

- **The central register** holds platforms, shared services, vendors, PKI and
  anything crossing a trust boundary. It is owned by whoever owns the
  programme, and it is what the auditor sees.
- **Team backlogs** hold the opt-outs: the service with its own TLS config, the
  legacy integration, the hardcoded algorithm. Each is a ticket with a named
  owner, generated from the central register rather than discovered
  independently by sixty teams.

The failure mode is a central team that tries to own every row. The second
failure mode is a central team that publishes a policy and owns nothing. What
works is owning the platforms and the register, and delegating the opt-outs
with a deadline and a reporting line.

## Internal PKI is a programme

The insight that matters: **a verifier you cannot update is the binding
constraint, not the CA.** Sequence accordingly.

1. Inventory the verifiers first — every client, device, appliance, library and
   partner integration that validates a chain. Anything that cannot be updated
   sets the floor for how long the classical hierarchy must live.
2. Stand up the PQ or dual-algorithm hierarchy alongside the classical one.
   Both run in parallel for years; plan for that rather than for a cutover.
3. Distribute the new trust anchor well before issuing anything under it. This
   is the long pole and it is pure logistics.
4. Only then begin issuing, starting with short-lived leaf certificates where a
   mistake expires by itself.
5. Watch issuance lifetimes: a five-year certificate issued today is in service
   past the 2030 deprecation. Shortening lifetimes now is cheap agility.

## HSMs and key stores

Ask the vendor four things, dated: which firmware supports ML-DSA/ML-KEM and
when; whether existing key slots can hold the larger keys or whether capacity
planning is needed; the FIPS 140-3 validation status of the PQ firmware, which
typically lags the feature by a long way; and whether stateful hash-based
signing (LMS/XMSS) is supported, including state management across a cluster —
that last one decides whether firmware signing is even possible in your HSM.

## Vendors and software you cannot change

Usually the largest exposure class and the one with no engineering answer. The
procedure is in `assets/vendor-questions.md`: send the questions, score the
replies, record the answer with a date, and attach the requirement to the next
renewal. A vendor who cannot name an algorithm and a parameter set has not done
the work, whatever the brochure says.

For software that will never move — mainframe subsystems, an appliance out of
support, an acquired platform — the honest register row is "cannot migrate;
compensating control X; replacement scheduled Y" with an owner. That is a real
finding, not a failure of the assessment.

## For the auditor

An auditor rarely wants the migration plan. They want to know that you have an
inventory, that it is current, that risk was ranked on a stated basis, that
decisions have owners and dates, and that exceptions are recorded rather than
absent. The register plus the "Not assessed" section is most of an answer.

Map the register onto whichever framework applies rather than inventing a
parallel artefact. Several regimes already carry crypto-agility or inventory
language that this work satisfies directly — check which ones bind you, and
note that the regulatory picture outside the US is thinner in this skill than
the US one (`standards-and-deadlines.md`), so source your own jurisdiction's
text rather than relying on what is summarised here.
