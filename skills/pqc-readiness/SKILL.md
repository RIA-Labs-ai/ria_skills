---
name: pqc-readiness
description: Assess and plan a software team's migration to post-quantum cryptography (PQC) — inventory where the system depends on RSA/ECC, rank it by harvest-now-decrypt-later risk versus authentication risk, and produce a prioritised, evidence-backed migration plan. Use this when the words post-quantum, PQC, quantum-safe, quantum-resistant, crypto-agility, harvest now decrypt later, Q-day, ML-KEM (Kyber), ML-DSA (Dilithium), QKD, Grover, CBOM or cryptographic inventory appear; when a customer questionnaire, auditor, RFP, insurer or regulator asks about quantum readiness; when someone asks "are we affected by quantum?", "do we need to replace RSA?", "is our TLS post-quantum?", "what's our PQC migration plan?", or asks whether an endpoint, library, protocol or dependency is quantum-safe. Use it even when the request sounds like a quick yes/no — the answer is never one algorithm, and a wrong confident answer here is expensive.
---

# Post-quantum readiness

## What this is actually for

Almost no software team will implement a post-quantum algorithm. They consume
cryptography — from TLS terminators, SSH, cloud KMS, language runtimes, package
dependencies, HSMs and vendors. So "migrating to PQC" is overwhelmingly an
inventory, configuration, upgrade and procurement problem, with a small amount
of real engineering where key and signature sizes break assumptions.

That reframing is the single most useful thing you can give a team, because it
converts an intimidating cryptography question into ordinary engineering work
they already know how to schedule.

The deliverable is **a ranked register of concrete assets with an owner, an
action and a date** — not an essay about Shor's algorithm. Name specific
hostnames, repositories, libraries, certificates and vendors; an assessment
without them has not reached anything a team can act on.

If the question is about quantum computing itself rather than a system's
exposure — how Shor's algorithm works, when a CRQC might exist, what Grover
does — answer it directly. The procedure below is for assessing a system.

## Sizing the response

One gear does not fit every request. Match the work to what was asked:

- **One endpoint, one library, one yes/no.** Measure it, answer it, and add the
  one caveat that makes the answer honest (usually: key exchange and
  certificate are different questions, and this result does not generalise to
  their other hops). Do not open a seven-step engagement.
- **One service or repository.** Steps 1–8, lightly. The register may be ten
  rows.
- **An estate.** Steps 1–8, plus `references/estate-scale.md`, which is about
  sampling and aggregation rather than per-asset work.

## The two clocks

Nearly every bad PQC plan comes from treating this as one deadline. There are
two, and they behave differently:

**The confidentiality clock is already running.** An adversary who records
encrypted traffic today can decrypt it when a cryptanalytically relevant quantum
computer (CRQC) exists. This is "harvest now, decrypt later" (HNDL). The damage
is done at capture time, so for anything whose secrecy must outlive the CRQC,
the deadline has already passed. This clock governs key establishment: TLS and
SSH handshakes, VPNs, encrypted backups, message encryption, anything whose
plaintext still matters in 10–20 years.

Mosca's inequality makes it concrete: if **X** is how long the data must stay
secret, **Y** is how long your migration takes, and **Z** is how long until a
CRQC exists, you are already late when **X + Y > Z**. Ask the team for X per
data class — they can answer that, and it is the input nobody collects. **Z is
genuinely unknown**; expert estimates spread across decades and no one should
pretend otherwise. The useful move is not to argue Z but to notice that for
large X the inequality holds under almost any Z, and that the first actions are
worth doing regardless.

X is also not the whole story. Ask **who would be positioned to record this
traffic, and would they store it for a decade?** A nation-state adversary on a
backbone is a different proposition from an internal service-to-service hop
inside one VPC. Asking this correctly de-prioritises work that the secrecy
lifetime alone would have ranked high.

**The authentication clock starts later but needs more lead time.** A signature
being verified today is not retroactively broken; a forgery only helps an
attacker who has the CRQC when the verification happens. So live authentication
is not an HNDL problem. But two things on this clock are urgent anyway. Roots of
trust burned into devices, firmware signing keys and long-lived certificates
take years to replace and some can never be replaced in the field. And an
artefact signed today but *verified after* a CRQC exists can be replaced by a
forgery minted then, which the verifier cannot distinguish without a trusted
timestamp or a transparency log — so for firmware, long-lived documents and
anything with an immutable signature history, what you sign today does create
exposure later.

Keep these separate in the report. A team that spends its first year replacing
RSA signatures while its TLS key exchange stays classical has optimised the
wrong clock — and a team that ignores a 15-year device's root of trust because
"signatures aren't urgent" has made the opposite mistake.

**Symmetric cryptography is mostly out of scope.** NIST does not expect to
transition away from its symmetric standards. Grover's quadratic speedup is not
believed to be practically realisable — the algorithm is inherently sequential,
needing ~2⁶⁴ iterations of circuit depth against AES-128, and parallelising it
recovers only a square root. That is an engineering expectation about machines
nobody has built, not a theorem, which is why conservative policies (CNSA 2.0
among them) still mandate AES-256 and SHA-384. If someone proposes doubling
every AES key as their PQC project, that effort is better spent elsewhere. The
genuine exceptions are 112-bit-strength hashes (SHA-224, SHA-512/224, SHA3-224),
disallowed in 2030, and SHA-1, disallowed after 2030 on collision grounds. 3DES
is not a deadline item — it was disallowed at the end of 2023 and SP 800-67 was
withdrawn; if you find it, that is a present-tense finding.

## Bundled tools

`<skill-dir>` below is the directory this file is in. Call them by full path —
the working directory is the user's project, not this skill — and through the
interpreter, because an executable bit does not survive packaging:

- `python3 <skill-dir>/scripts/crypto_inventory.py PATH [--format md|json]` —
  scans a source tree for candidate cryptography. Pattern matching, so read the
  output critically: it reports candidates, with a named list of what it could
  not read. **Each finding carries an origin — source, prose/docs, or
  vendored — and only the source column is a finding about the system.** Two
  classes otherwise dominate the counts and invert their meaning: AI agent
  instruction files whose checklists *forbid* MD5/SHA-1/DES/RC4, and vendored
  third-party trees (a bundled OpenSSL 3.5 reports hundreds of ML-KEM hits,
  which is capability shipped, not cryptography used). Quote the source count.
- `bash <skill-dir>/scripts/pq_tls_probe.sh HOST[:PORT]` — handshakes against a
  TLS endpoint and reports the negotiated group plus the certificate's
  signature algorithm. Exit 0 post-quantum, 1 classical, 2 could not test. It
  refuses rather than guessing when the local OpenSSL is too old, because an
  old client makes every server look classical. It also prints a **WARN** if
  any CA in the chain uses an ECDSA P-256 key — see `cert_estate.sh`. The warn
  does not change the exit code, which stays the key-exchange answer.
- `bash <skill-dir>/scripts/cert_estate.sh DOMAIN [--limit N] [--probe]`, or
  `--hosts FILE` when Certificate Transparency is unavailable or the estate is
  private — enumerates publicly trusted certificates from CT and grades each
  chain on both clocks: **ECDSA P-256 CA keys, which Chrome and Edge stop
  trusting on 2027-03-15**, and certificates valid past 2030. Exit 1 means at
  least one dated finding. A key-exchange probe cannot see either of these, and
  the first has the nearest deadline in this whole skill.
- `bash <skill-dir>/scripts/check_freshness.sh` — how old the bundled
  references are and what to distrust at that age.

## Procedure

Skipping step 1 is the usual failure: a plan gets written for the crypto that
comes to mind rather than the crypto that runs.

### 1. Scope, get X, and ask who is listening

Establish what is being assessed, then ask for the data classes with their
required secrecy lifetime and who would plausibly be collecting. If the team
cannot answer, propose defaults and mark them as assumptions — session tokens:
days; customer PII: 7–10 years; health, financial, legal or identity records:
20+ years; source code and signing keys: effectively permanent. Do not block on
this; an assumed X with a flag is far more useful than no X.

### 2. Inventory

Find the cryptography, not the recollection of it. Most of it arrives through
dependencies, platform defaults and vendors rather than first-party source,
which is why all four of these are needed:

- **Source and dependencies.** Run `crypto_inventory.py`. Confirm anything you
  intend to report by opening the file.
- **Live endpoints.** Run `pq_tls_probe.sh` against the public endpoints, the
  internal ones, and the hops *behind* the CDN or load balancer. A measured
  handshake beats any compatibility table, including the one in this skill.
  Where you cannot reach a hop — and in a chat session you usually cannot —
  write the exact command for the team to run and record the row as unmeasured.
  That is a deliverable; a silent omission is not.
- **Certificates.** Run `cert_estate.sh` on each public domain. It answers a
  question the probe cannot — *which of our certificates break, and when* —
  and it routinely surfaces hostnames nobody knew were published. Internal PKI
  is invisible to CT and has to be inventoried from the CA itself.
- **Infrastructure and platform.** TLS terminators, service mesh / mTLS, SSH
  and bastions, VPNs, database and queue connections, object-storage and backup
  encryption, KMS/HSM, PKI and internal CAs, secrets managers, code signing and
  release pipelines, device or firmware update paths.
- **Vendors and third parties.** You cannot fix these; you can ask, record the
  answer with a date, and make it a renewal condition. The questions to send are
  in `assets/vendor-questions.md` — draft the actual email, do not just
  recommend asking.

`references/discovery-recipes.md` has the commands for certificates, configs,
packet capture and CBOM tooling, and the measured/read/inferred discipline that
every row should carry.

Record each finding as an asset: what it is, where it is, which algorithm, which
clock, who owns it. Where the owner is unknown, write it as a named question
rather than leaving it blank.

### 3. Classify each asset by clock

Does it protect **confidentiality** (→ rank by X) or
**authentication/integrity** (→ rank by replacement lead time, plus the
verified-after-Q-day case above)? Many assets are both.

TLS is the trap: the key exchange is confidentiality and the certificate is
authentication. "Our TLS isn't post-quantum" usually means the key exchange,
which is the half you can fix today. At this skill's last snapshot, publicly
trusted ML-DSA certificates for TLS were not yet permitted — verify before
repeating it (`references/standards-and-deadlines.md`), and note that S/MIME
went the other way.

### 4. Rank

1. Confidentiality assets where X + Y > Z and someone plausible is positioned
   to collect.
2. Authentication assets with multi-year lead times or no field updatability.
3. Everything else on the confidentiality clock.
4. Remaining signatures and certificates, which largely follow the ecosystem.

Where an item is cheap, say so: a hybrid key exchange that is one configuration
line ranks high on consequence *and* costs an afternoon. High-risk-and-cheap is
the point of ranking.

### 5. Choose an action per asset

- **Enable hybrid key establishment** — usually configuration plus a version bump.
- **Upgrade the library or runtime** so the option exists at all.
- **Re-key or re-issue** — internal PKI, code signing, firmware.
- **Re-architect for agility** where the algorithm is baked into a format, a
  fixed-size field, or a protocol with no negotiation. This is the expensive one.
- **Press the vendor**, with the question drafted and the answer dated.
- **Accept, with a review date and a named owner.** A legitimate outcome.

Give every row an effort estimate from `references/effort-and-cost.md` rather
than leaving the menu flat; "an afternoon" and "two quarters" are both on it.

**Prefer hybrid** (classical + PQ combined) for key establishment during the
transition: it stays secure if either component holds, and it is what the
deployed ecosystem negotiates. Two exceptions. **NSA's CNSA 2.0 requires PQ-only**, not hybrid — if the
system is a US National Security System or sells into one, hybrid is the wrong
answer there and you should say so. And **Australia's ASD neither recommends
nor prohibits hybrid** while setting a 2030 deadline and preferring the
Category 5 parameter sets (ML-KEM-1024, ML-DSA-87), so "we support
X25519MLKEM768" does not by itself satisfy an Australian government buyer past
2030. Check the jurisdiction table in `references/standards-and-deadlines.md`
before asserting hybrid is the answer.
Elsewhere, expect a second transition to PQ-only later, and book it, because a
team that thinks hybrid is the destination will be surprised twice.

### 6. Fix agility, and test it

The durable deliverable is that the *next* algorithm change is routine:
algorithm identifiers in configuration rather than scattered through code;
versioned envelopes on stored ciphertext and tokens so re-encryption can run
incrementally; no fixed-size assumptions about keys, ciphertexts or signatures;
an inventory that regenerates in CI; and a test that fails if the PQ
configuration silently reverts, because a base-image bump or a new proxy will
otherwise undo the work with the site still loading.

The size work is the real engineering. `references/migration-patterns.md` has
the numbers and what they break — database columns, protocol fields, smartcard
slots, MTU-sensitive paths, OTA payloads — plus per-domain notes for TLS, SSH,
PKI, code signing, firmware, tokens and data at rest.

### 7. Roll out so it can be rolled back

Enabling a hybrid group is additive and usually invisible, but when it does
break it breaks as an intermittent connection hang rather than a crypto error,
which is hard to attribute. So: measure the client population first; enable on
one listener or one canary; watch handshake failure rate broken down by client;
decide the rollback trigger in advance. Rollback is a configuration revert.

Clients you cannot update are the constraint — embedded fleets, mobile app
versions still in the wild, partner integrations, pinned certificates. They are
all the same problem and they decide the pace.

### 8. Report

Use `assets/assessment-template.md`. Keep the register central. State what you
measured versus what you inferred, and name what you could not check — an
unexamined vendor is a finding, not a blank. For a questionnaire, RFP or
auditor, `assets/questionnaire-answers.md` has what you can truthfully claim
and what you cannot.

## Costly mistakes to check for

- **"We're on TLS 1.3, so we're fine."** TLS 1.3 with X25519 is fully
  harvestable. The version is not the question; the negotiated group is.
- **Checking your own leaf certificate and stopping there.** The 15 March 2027
  browser change is about **CA keys in the chain**, so a perfectly ordinary RSA
  server certificate can still be about to show a full-page interstitial. It is
  also entirely separate from the quantum timeline, which is why a PQC
  assessment that only asks "are we using RSA/ECC" misses it. Pull the chain.
- **Reading a scanner's raw totals as findings.** Ask what fraction is in
  first-party source. On a real estate scan the largest single source of
  "weak algorithm" hits was documentation banning those algorithms.
- **Stopping at the CDN.** Edge-to-origin, service-to-service, database, cache
  and backup paths are usually still classical.
- **Inventorying only first-party source.**
- **PQ-only too early** outside CNSA 2.0 scope, breaking interoperability for a
  threat that is not yet live.
- **Implementing primitives in-house.** Lattice implementations are
  side-channel-sensitive; use a vetted library.
- **Treating signature deadlines as HNDL-urgent** and burning the first year on
  the clock that is not running — or the reverse, ignoring a device root of
  trust whose lead time is a hardware revision.
- **Accepting "quantum-proof" without three answers:** which algorithm, which
  parameter set, hybrid or pure. See `assets/vendor-questions.md`.
- **Quoting a compatibility table instead of testing.** Defaults differ by
  distribution, build flags, FIPS mode and whether the runtime links its own
  crypto library.
- **Reporting "we are quantum-safe".** Report which assets moved, which did
  not, and when the rest are scheduled.

## Freshness

Half of this material is durable and half rots, and the difference decides
whether a cached fact is useful or confidently wrong.

**Durable:** the method, the two clocks, algorithm names and sizes, and NIST IR
8547's deprecation dates — final text does not rot.

**Volatile, never assert from memory or from the reference file:** which library
version ships PQ support and whether it is on by default; cloud, CDN and vendor
support; adoption percentages; the CA/Browser Forum's position; anything still
in development (FIPS 206, HQC) or still being written into a mandate.

So: **refresh the specific volatile fact your answer turns on, and prefer
measuring it over reading about it.** `pq_tls_probe.sh`, `openssl version`,
`ssh -Q kex` and the lockfile in front of you are current by construction and
are about *their* system. Search only when measurement is impossible — a
vendor's roadmap, a standards body's position, a date going to an auditor — and
then cite the primary source with the date you checked. Say which you did:
"measured on your host today" and "reported by a vendor blog in October" are
different claims.

Run `check_freshness.sh` before producing a written assessment.
`references/REFRESH.md` is the procedure for bringing the snapshot current.

## Reference material

- `references/standards-and-deadlines.md` — NIST standards, the IR 8547
  deprecation table, US mandates, other jurisdictions, the certificate picture.
- `references/effort-and-cost.md` — effort ranges per action, and the honest
  performance answer.
- `references/migration-patterns.md` — sizes and what they break, hybrid
  constructions, agility patterns, per-domain notes including embedded.
- `references/discovery-recipes.md` — finding crypto in code, on the wire, in
  certificates and in configuration; CBOM tooling; evidence grading.
- `references/estate-scale.md` — sampling, aggregation and programme shape when
  the unit is an organisation rather than a repository.
- `references/ecosystem-support.md` — where PQ support ships. **Entirely
  volatile**; a starting point for verification, not evidence.
- `references/REFRESH.md` — how to bring the snapshot current.

## Tone

Teams arrive dismissive, panicked, or — most often — informed and correctly
ranking this below six other things. All three are answered the same way: stop
arguing about Z, ask for X and who is listening, and show that the first actions
are cheap and useful regardless of when a CRQC arrives. Hybrid key exchange, a
current TLS library and a cryptographic inventory are good engineering on their
own terms.

Where the honest answer is that a case needs a specialist — a device root of
trust that cannot be changed after fabrication, a PKI hierarchy serving 200,000
certificates — say that rather than implying the register has handled it.
