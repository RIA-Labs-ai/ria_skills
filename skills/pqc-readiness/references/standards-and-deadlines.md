<!-- snapshot: 2026-12-17 volatility: mixed -->

# Standards and deadlines

**Snapshot date: 8 December 2026.** Dates move and secondary sources get them
wrong. Everything below is marked with how it was sourced. Before you put a date
in front of an auditor, a regulator or a customer, open the primary link.

## December 2026, and what is actually confirmed

This section exists because the first week of December 2026 moved two things at
once, and they are constantly conflated. One is a dated, enforced browser
change you can act on. The other is an unresolved cryptanalysis question you
cannot. Keep them apart.

### Confirmed, dated, and actionable

**Chrome and Edge stop trusting ECDSA P-256 CA keys on 15 March 2027.**

- Google, 3 December 2026 (updated 11 December): *"As of March 15, 2027, Chrome
  intends to stop trusting Certification Authority (CA) keys using ECDSA P-256
  (secp256r1) in certificate chains that lead to a root included in the Chrome
  Root Store."* Affected sites get **a full-page interstitial**.
- Microsoft Edge, 4 December 2026, matched the date: *"By March 15, 2027, Edge
  will stop trusting any site certificate that chains to a CA with an ECDSA
  P-256 key"*, with a full-page warning.

Three things decide whether this hits a given team, and all three are commonly
got wrong:

- It is about **CA keys, not leaf keys**. An RSA server certificate is still
  affected if any CA in its chain has a P-256 key. Checking your own leaf tells
  you nothing.
- **Privately trusted PKI is excluded.** Google's 11 December update: *"Chrome
  will not block P-256 root or intermediate CAs in locally trusted private
  PKIs as a part of this change."*
- Moving the **server's** key off P-256 is a recommendation in both posts, not
  the trigger.

Both posts also recommend adopting **X25519MLKEM768** now, and both say
**Merkle Tree Certificates** are coming — Chrome "very early next year", Edge
"in early 2027". That matters for the certificate section below: the browsers
are routing around the CA/Browser Forum rather than waiting for it.

**Run `scripts/cert_estate.sh` for this.** It enumerates an estate from
Certificate Transparency and flags P-256 CAs in each chain. `pq_tls_probe.sh`
also warns on a single host. A key-exchange probe alone will never surface it,
because the key exchange can be perfectly post-quantum on a chain that is about
to stop being trusted.

### Not confirmed — do not build a plan on it

On **2 December 2026** NSA issued advisory **PP-26-4956**, *Immediate Actions to
Push Toward Post-Quantum*, with a same-day joint ONCD/NSA/CISA statement. NSA
attributes it to frontier AI companies responsibly disclosing *"recent
discoveries that impact the security of some cryptographic systems currently in
use"*. The joint statement says the advances **do not present an immediate and
widespread threat**.

**No agency or company has named the affected algorithms.** A prominent
cryptographer has publicly read the advisory as implying 256-bit curves are
weaker than believed, on conventional hardware. That reading is **unconfirmed by
any agency or laboratory**, and several tool maintainers have published explicit
"remains publicly unverified" notes.

How to handle this in an assessment: say the advisory exists, say what it does
and does not claim, and do not repeat the speculation as fact. The useful point
is that **it changes no ranking** — every Phase 1 action was already worth doing
on HNDL grounds alone, and would be worth doing whether or not the speculation
is eventually borne out. A team that is told "P-256 is broken" and later learns
it was not will discount the next warning too, which is a real cost.

(These two were missed by this file's own 8 December snapshot, which was taken
*after* they happened. If you are reading a snapshot, check its date against
`REFRESH.md` rather than trusting the marker alone.)

## What NIST has standardised

| Standard | Algorithm | Purpose | Status |
|---|---|---|---|
| FIPS 203 | ML-KEM (from CRYSTALS-Kyber) | Key encapsulation | Final, Aug 2024 |
| FIPS 204 | ML-DSA (from CRYSTALS-Dilithium) | Digital signatures | Final, Aug 2024 |
| FIPS 205 | SLH-DSA (from SPHINCS+) | Digital signatures, hash-based | Final, Aug 2024 |
| FIPS 206 | FN-DSA (from FALCON) | Digital signatures | In development |
| (FIPS 207 expected; unconfirmed) | HQC-KEM | Key encapsulation, backup to ML-KEM | Selected Mar 2025; FIPS in development |
| SP 800-208 | LMS/HSS, XMSS/XMSS^MT | Stateful hash-based signatures | Final, 2020 |

**NIST's own parameter guidance** is for key establishment only: **ML-KEM-768
is the recommended default** — "it provides a large security margin at a
reasonable performance cost". One caveat in IR 8547's footnotes that bites
anyone picking the smallest set: ML-DSA-44's security category drops to 1 if an
approved RBG with less than 192 bits of security is used.

**IR 8547 names no recommended default signature algorithm.** The following is
this skill's judgement, not NIST's, and should not be quoted as NIST's: ML-DSA
is the reasonable general-purpose choice; SLH-DSA is the conservative
hash-based alternative at a large signature cost. Stateful LMS/XMSS are
explicitly *not* for general use — the signer must guarantee no one-time key is
ever reused, which needs strict operational control — but they are appropriate
for software and firmware signing, and they have been available since 2020.

## NIST IR 8547 — the deprecation dates

*Primary source, read directly:* "Transition to Post-Quantum Cryptography
Standards", final, published 27 October 2026.
<https://csrc.nist.gov/pubs/ir/8547/final> · DOI 10.6028/NIST.IR.8547

| Family | Parameters | Transition |
|---|---|---|
| ECDSA (FIPS 186) | ≥ 112 bits classical strength | Deprecated after 2030, disallowed after 2035 |
| EdDSA (FIPS 186) | ≥ 128 bits classical strength | Deprecated after 2030, disallowed after 2035 |
| RSA signatures (FIPS 186) | ≥ 112 bits classical strength | Deprecated after 2030, disallowed after 2035 |
| Finite-field DH and MQV (SP 800-56A) | ≥ 112 bits | Deprecated after 2030, disallowed after 2035 |
| Elliptic-curve DH and MQV (SP 800-56A) | ≥ 112 bits | Deprecated after 2030, disallowed after 2035 |
| RSA key establishment (SP 800-56B) | ≥ 112 bits | Deprecated after 2030, disallowed after 2035 |

Read the vocabulary precisely, because people misreport it. In NIST's SP
800-131A terms, *deprecated* means "may be used, but there is some security
risk… the data owner must examine this risk potential and decide whether to
continue"; *disallowed* means no longer allowed for the stated purpose. So RSA
is not banned in 2030. It is on notice in 2030 and out in 2035 — under NIST
standards, for US federal use. These are not global law.

Two different changes get conflated in secondary writing; keep them apart.

- **Against SP 800-57 Part 1**, which had projected disallowing 112-bit
  public-key schemes on 1 January 2031: IR 8547 supersedes that, and the 2024
  initial public draft already did.
- **Against IR 8547's own 2024 draft**: the draft gave parameter sets at 128-bit
  strength and above (P-256, Ed25519, RSA-3072+) disallowance after 2035 with
  *no* deprecation step. The final adds deprecation-after-2030 at every strength
  above the floors. If you find a source claiming 128-bit-and-above algorithms
  are untouched until 2035, it is reading the draft.

"At every strength" means at or above each family's floor — the table keeps
them (≥112 bits for ECDSA, RSA and all key establishment; ≥128 for EdDSA).
Parameter sets below those floors are already disallowed, not
deprecated-after-2030.

Also from IR 8547, worth quoting to teams:

- **Symmetric is out of scope.** "NIST does not expect to need to transition
  away from these standards as part of the PQC migration." The exception: a few
  112-bit-strength symmetric standards (and SHA-1) are disallowed in 2030 on
  their own schedule.
- **Hybrid is permitted and FIPS-validatable.** A composite key-establishment
  technique can be FIPS 140-validated "as long as at least one of the inputs…
  comes from an approved key-establishment scheme" — the other input may come
  from an unapproved or even disallowed source. Same principle for dual
  signatures. Guidance on key combiners is in SP 800-227.
- **Hybrid is expected to be temporary.** "Hybrid solutions are typically
  expected to be temporary measures that lead to a second transition to
  cryptographic tools that use only PQC algorithms."
- **TLS is the named early priority**, because it "protects data in transit for
  nearly every federal system and service, making it a primary target for
  'harvest now, decrypt later' collection". Guidance will land in the next
  revision of SP 800-52.
- **Authentication can wait, but not forever.** "Authentication systems may
  continue to use quantum-vulnerable algorithms until quantum computers that are
  capable of breaking current, quantum-vulnerable algorithms become available,
  at which point authentication using these algorithms will need to immediately
  transition" — which is only survivable if the agility work is done first.
- **Hardware vendors are told to start now**, because of "the extensive lead
  times for hardware research, design, and fabrication".

## US federal mandates

IR 8547 states the two headline dates outright, so they are primary, not
hearsay: "These systems must adopt post-quantum cryptography for key
establishment by December 31, 2030, and for digital signatures by December 31,
2031." Everything else in this section is secondary — verify before relying.

- **Executive Order 14412**, "Securing the Nation Against Advanced Cryptographic
  Attacks", 22 June 2026 (DCPD-202600417, cited in IR 8547's reference list).
  Federal high-value assets and high-impact systems migrate to post-quantum
  **key establishment by 31 December 2030** and **post-quantum digital
  signatures by 31 December 2031**. It also directs a FAR rule extending
  obligations to contractors — that part is secondary here and unverified.
- **OMB Memorandum M-26-15**, June 2026. Cited directly in IR 8547 as requiring
  "high value assets, high impact systems, and other systems with highly
  sensitive data to transition to quantum-resistant key establishment by
  December 31, 2030", directing prioritisation of systems whose data stays
  mission-sensitive in 2030, naming FICAM modernisation, and — per IR 8547 —
  requiring, **together with Executive Order 14306** (DCPD-202500669, 6 June
  2025), that agencies support **TLS 1.3 no later than 2 January 2030**. IR
  8547 attributes that requirement to both documents, not to M-26-15 alone.
- **NSM-10** (2022) set the broader 2035 federal target.
- **CNSA 2.0** (NSA) covers National Security Systems, which EO 14412 is
  reported to exclude (unverified — I could not read the EO). It is a separate
  and generally earlier schedule, with software and firmware signing first and
  full compliance for new NSS acquisitions expected from January 2027.

  **CNSA 2.0 diverges from the mainstream advice in two ways that matter**, so
  check scope before repeating either: it requires **PQ-only, not hybrid** — NSA
  has not expected to approve hybrid solutions except where a protocol mandates
  them — and it requires **AES-256 and SHA-384**, which is the live
  counterexample to "symmetric cryptography needs no attention". Parameter sets
  are the large ones: ML-KEM-1024, ML-DSA-87, LMS/XMSS for firmware.
  If your customer is NSS or defence, read NSA's own CNSA 2.0 FAQ rather than
  any summary, including this one.

The private-sector read: these are not binding on most companies, but they set
procurement language, customer questionnaires and insurer expectations. If you
sell to the US government or its contractors, 2030/2031 are your dates in
practice well before they are your dates in law.

## Other jurisdictions

Broadly convergent — inventory now, high-priority systems around 2030–2031,
everything by 2035 — with **two real outliers and one common error**.

**The common error is calling any of this a mandate.** Outside a handful of
cases almost every instrument below is a supervisory expectation, a
consultation, or a roadmap. The defensible claim is "regulators have put dates
on paper", not "regulators have mandated deadlines". Say which one you mean.

| Jurisdiction | Dates | Binding? |
|---|---|---|
| **UK NCSC** | discovery by 2028 · high-priority by 2031 · complete by 2035 | guidance |
| **EU** (NIS CG roadmap, 23 June 2025) | start by end-2026 · high-risk by 2030 · remainder by 2035 | member-state roadmap |
| **Germany (BSI)** | TR-02102-1 accepts the three hybrid groups; **recommends against Classic McEliece for new work** after 2026 cryptanalysis (ML-KEM and FrodoKEM unaffected) | technical guideline |
| **France (ANSSI)** | hybrid strongly recommended | **not a regulatory obligation** — ANSSI's own FAQ: *"n'ont pas à ce jour de caractère d'obligation réglementaire"* |
| **Australia (ASD)** | **RSA, DH, ECDH and ECDSA not approved beyond 2030** · plan by end-2026 · commenced by 2028 · complete by end-2030 | binding for Australian government systems |
| **Canada (CCCS, ITSM.40.001)** | plan April 2026 · high-priority end-2031 · remainder end-2035 | binding on **federal non-classified** systems only |
| **Singapore (MAS P019-2026)** | plan 31 Dec 2027 · critical 31 Dec 2030 · all 31 Dec 2034 | consultation; explicitly not legally binding |
| **Saudi Arabia (SAMA 482021280)** | cryptographic inventory **end Q4 2026** · risk assessment end Q1 2027 | **in force** |
| **Hong Kong (HKMA)** | Quantum Preparedness Index 10/10 by 2030 | supervisory expectation |
| **South Korea** | national 2035; critical systems pulled forward to **2031** (Nov 2026 draft) | draft |
| **Japan** | government target ~2035; CRYPTREC has listed ML-KEM, signatures pending | target, no binding deadline |
| **China** | own NGCC competition; **no standard selected, no deadline** | n/a |
| **India** | CERT-In advisory; RBI Q-SAFE consultation | advisory |

**Outlier 1 — Australia is the earliest, and it diverges on parameters.** ASD's
bar is 2030, not 2035. It also deprecates the *post-quantum* parameter sets most
of the world is standardising on: *"ML-KEM-768 will not be approved beyond
2030"* and the same for ML-DSA-65, for interoperability reasons. `ISM-1995` and
`ISM-1991` prefer **ML-KEM-1024 and ML-DSA-87**, and `ISM-1917` requires new
procurement to support that Category 5 tier by 2030. So "we support
X25519MLKEM768" does **not** satisfy an Australian government buyer past 2030.
ASD also **neither recommends nor prohibits hybrid**, which cuts against a
blanket "prefer hybrid" — see SKILL.md step 5.

**Outlier 2 — financial regulators are moving first and they ask for the
register.** SAMA's inventory deadline is already in force. None of these bind a
software vendor directly, but a regulated customer passes the obligation down
as a vendor questionnaire, which is what the register answers.

**Scope caveat worth repeating in any report:** several of these bind
*government* or *federal* systems only. Quoting Canada's 2031 at a private
company, or Australia's 2030 at a non-government buyer, overstates it. Name the
scope with the date.

## Certificates: TLS is shut, S/MIME is open

These are two different answers and conflating them misleads anyone doing email
or document signing.

**Public TLS: closed.** As of this snapshot there are **no publicly trusted
ML-DSA TLS certificates**. The CA/Browser Forum has not adopted a ballot
allowing them — the TLS Baseline Requirements v2.3.2 (3 December 2026) still
permit only RSA and ECDSA — and the pure-ML-DSA proposal SC-106 was closed in
October 2026 without becoming a ballot. Competing designs (pure ML-DSA chains,
composite certificates, Merkle Tree Certificates) are still being argued, with
first issuance generally expected in 2027 at the earliest.

**But the browsers are no longer waiting for the Forum.** Chrome and Edge both
announced in December 2026 that they will support **Merkle Tree Certificates**
in early 2027, alongside the 15 March 2027 P-256 CA deprecation above. So the
trigger condition for "public certificates can go post-quantum" is now *two*
things to watch, not one, and the browser track is currently the faster of
them. Do not write "wait for the CA/Browser Forum" as the only trigger.

**S/MIME: open since 2025.** Ballot **SMC013, "Enable PQC Algorithms for
S/MIME", was adopted on 22 August 2025** and shipped in S/MIME BR v1.0.11,
introducing single-key (non-hybrid) ML-DSA and ML-KEM. So publicly trusted
post-quantum *email* certificates are permitted today while TLS ones are not.
IR 8547 treats S/MIME as a migration use case in its own right, and email
encryption is squarely an HNDL problem.

This matters for how you write the plan. A team cannot make its public TLS
certificates post-quantum today, and should not be told to. What it *can* do
today is post-quantum key exchange — which is the half that HNDL attacks, and
which needs no CA cooperation. Private and internal PKI is a different story:
there you control the trust anchors and can issue PQ or hybrid certificates on
your own schedule, which is exactly why internal PKI, code signing and firmware
are where signature migration starts.

## Primary links worth keeping

- NIST PQC project: <https://csrc.nist.gov/projects/post-quantum-cryptography>
- NIST IR 8547 (final): <https://csrc.nist.gov/pubs/ir/8547/final>
- NCCoE "Migration to PQC" (SP 1800-38):
  <https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc>
- FIPS 203/204/205: <https://csrc.nist.gov/pubs/fips/203/final> (and /204/, /205/)
- CA/Browser Forum ballots: <https://cabforum.org/> (check the **Server** and
  **S/MIME** working groups separately — they have moved at different speeds)
