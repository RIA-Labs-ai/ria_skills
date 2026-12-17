<!-- snapshot: 2026-12-08 volatility: low -->

# Migration patterns

The engineering detail behind the plan: what the new algorithms cost, what that
breaks, how hybrid is built, and what to do per domain.

## Sizes — the part that actually breaks things

The algorithms are fast. It is the *sizes* that cause the work.

| | Public key | Ciphertext / signature |
|---|---|---|
| X25519 | 32 B | 32 B |
| ECDSA P-256 | 65 B | ~64–72 B |
| Ed25519 | 32 B | 64 B |
| RSA-2048 | 256 B | 256 B |
| **ML-KEM-512** | 800 B | 768 B |
| **ML-KEM-768** | 1184 B | 1088 B |
| **ML-KEM-1024** | 1568 B | 1568 B |
| **ML-DSA-44** | 1312 B | 2420 B |
| **ML-DSA-65** | 1952 B | 3309 B |
| **ML-DSA-87** | 2592 B | 4627 B |
| **SLH-DSA-128s** | 32 B | 7856 B |
| **SLH-DSA-128f** | 32 B | 17 088 B |

(ML-KEM shared secret is 32 B — unchanged. SLH-DSA `s` variants mean small
signatures and slow signing; `f` means fast signing and much larger signatures.)

What those numbers break, in roughly the order teams discover it:

- **The first TLS flight no longer fits in one packet.** A ~1.2 kB key share
  plus the rest of a ClientHello crosses typical MTU. Mostly it just works; on
  lossy links, odd middleboxes, or paths with a low MTU it does not, and the
  failure looks like an intermittent connection hang rather than a crypto error.
- **Certificate chains grow several-fold** once signatures and public keys are
  both PQ — a typical classical chain of a few kB becomes something like 9–14 kB
  with ML-DSA-44, so roughly 3–5×, not the order of magnitude often claimed.
  That is still the real reason PQ certificates are moving slowly and the reason
  designs like Merkle Tree Certificates exist; the true number makes the
  argument just as well and survives being checked.
- **Fixed-size storage.** `CHAR(64)` signature columns, 256-byte key fields,
  protobuf/thrift fields with declared limits, smartcard and TPM key slots, and
  anything with a hand-written buffer size.
- **Things with a hard size ceiling** — QR codes, NFC exchanges, SMS or
  push-notification payloads, DNS responses (DNSSEC is a genuinely hard case),
  constrained-radio IoT frames.
- **Embedded flash and RAM.** SLH-DSA's tiny public key (32 bytes) against its
  very large signature can be the right trade when the key must live in ROM —
  but the signature still has to be received, buffered to the extent the
  verifier needs, and verified at real CPU cost on a small MCU. See the
  firmware section below, which has the actual decision rule.

Audit for fixed sizes *before* enabling anything. It is far cheaper than
diagnosing it from a production incident.

## Hybrid: what it is and what it is not

A hybrid key exchange runs a classical exchange and a PQ KEM, then combines both
shared secrets through a KDF so the result is secure if **either** component is
secure. That is the point: it hedges against both a quantum computer and an
implementation or cryptanalysis flaw in the young PQ algorithm.

In TLS 1.3 this is a named group — `X25519MLKEM768` — so for most teams
"adopting hybrid" means offering that group, not writing a combiner. If you ever
find yourself writing a key combiner by hand, stop and use the construction your
protocol specifies; NIST SP 800-227 covers combiners for KEMs, and SP 800-56C's
generic composite (`Z' = Z || T`) is what makes a hybrid FIPS-validatable as
long as one input is approved.

Hybrid **signatures** (dual signatures: sign with both, verify both) are a
different story, but no longer an unstandardised one. Composite ML-DSA has been
published — **RFC 10073** for X.509 and **RFC 10082** for CMS, both Proposed
Standard, November 2026, alongside the pure-ML-DSA identifiers in RFC 9881 —
and implementations exist. What remains unsettled is **adoption and root-program
policy**, not the format. They still double verification work and inflate
certificates, so unless a specific requirement forces it, prefer a clean
algorithm switch for signatures in infrastructure you own, and follow the
ecosystem elsewhere.

Say explicitly in the plan that hybrid is a waypoint. NIST expects "a second
transition to cryptographic tools that use only PQC algorithms", and a team that
books only one migration will be surprised.

## Crypto-agility patterns

Agility is what you are really buying. Concretely:

- **Name algorithms in configuration or policy, not in code.** A string literal
  `"RS256"` scattered across twenty files is a migration; one policy object is a
  deploy.
- **Version every stored artefact.** Ciphertext, tokens, signed envelopes and
  key records carry an explicit algorithm/version tag so old and new coexist and
  a re-encryption campaign can run incrementally. Retrofitting a version byte
  onto an unversioned format is the expensive version of this lesson.
- **Negotiate, do not assume.** Where a protocol supports algorithm negotiation,
  use it, and log what was actually negotiated so you can see drift.
- **Size-agnostic handling.** Length-prefixed fields, dynamic allocation,
  generous column widths; no constant derived from today's key length.
- **One place that knows how to sign and verify.** Teams with a single signing
  service migrate in weeks; teams with signing logic in every service migrate in
  quarters.
- **Keep the inventory executable.** Regenerate it in CI so it is current on the
  day someone asks, rather than accurate on the day it was written.
- **Test that the configuration holds.** A CI or monitoring check that fails
  when a negotiated group drops back to classical. Silent reversion through a
  base-image bump or a new proxy is the most likely way this work is undone.

## Per-domain notes

**TLS.** Enable the hybrid group; keep classical groups for compatibility. Fix
the internal hops as well as the edge. Public certificates stay classical for
now. Where you terminate TLS more than once, every segment is its own question.

**SSH.** Modern OpenSSH negotiates a PQ hybrid KEX by default; older servers
need `KexAlgorithms` updated or the daemon upgraded. Host keys and user keys are
authentication — the later clock — but long-lived CA-signed SSH certificates are
worth noting now.

**VPN / IPsec.** IKEv2 supports additional key exchanges (RFC 9370) so a PQ KEM
can be layered on. Vendor support is uneven; this is usually a procurement
question, with a dated answer recorded against the vendor.

**Internal PKI.** This is where signature migration genuinely starts, because
you own the trust anchors. Plan the root and intermediate hierarchy for PQ or
dual-algorithm issuance, and check that every verifier can be updated — a
verifier you cannot update is the binding constraint, not the CA.

**Code and artefact signing.** High priority, because the signature outlives the
release and because verification often happens in places that cannot be patched.
LMS/XMSS (SP 800-208) have been standardised since 2020 and are well suited
here, at the cost of strict state management; SLH-DSA avoids the state problem.

**Firmware and devices.** The hardest case, the longest lead time, and the one
where a design-time decision is permanent. Four things to decide, rather than
one thing to worry about:

1. **Do the one thing that preserves optionality now: provision a
   post-quantum trust anchor in new hardware even while you still sign
   classically.** A second trust anchor in ROM, or a key-policy hash that can
   authorise one later, is what makes a 15-year device survivable. It costs
   almost nothing at design time and cannot be added afterwards.
2. **Choose the secure-boot algorithm deliberately.** LMS/XMSS (SP 800-208)
   where you control a disciplined signer and can size the tree — this is what
   CNSA 2.0 mandates for firmware, and IR 8547 names software and firmware
   signing as the stateful schemes' intended niche. SLH-DSA where you cannot
   guarantee signer state discipline and can afford the signature size and
   verification cost. ML-DSA where the verifier can be updated and you want
   small signatures with fast verification.
3. **If you choose LMS/XMSS, size the tree against a lifetime signature
   budget.** The classic failure is exhausting the one-time keys, and the
   second is reusing one across a distributed signing setup — which breaks the
   scheme outright, not gracefully. Both are decided at design time, and your
   HSM must support stateful signing with cluster-safe state.
4. **Check the OTA path against the signature size.** A 17 kB SLH-DSA-128f
   signature over a constrained radio is a protocol problem, not a detail.

The binding constraint is often not yours: on many SoCs the first-stage
verifier is in vendor ROM and cannot be changed, which makes this a procurement
question — ask the silicon vendor what their ROM will verify, and when.

For fielded hardware the honest finding is frequently "cannot migrate —
accepted, compensating control, replacement scheduled", with an owner. That is
a legitimate register row. This is also a case where a specialist is cheaper
than the mistake, and saying so is better than implying a register row has
handled it.

**Tokens and JOSE/COSE.** JWTs signed RS256/ES256 are authentication with short
lifetimes, so they are low urgency — but they are often the easiest place to
*prove* agility, because rotation machinery already exists. Encrypted JWTs (JWE)
carrying long-lived data are a confidentiality-clock item.

**Data at rest.** The symmetric encryption is fine. What matters is **how the
data key was wrapped**: an AES key wrapped with RSA, or delivered over a
classical key exchange, inherits the HNDL exposure. Follow the key hierarchy up
to where the asymmetric step happens — that is the asset, not the blob.

**Messaging and end-to-end encryption.** Two layers, and most writing only
covers the first. PQXDH adds a PQ KEM to the *initial* handshake; the ongoing
ratchet that provides post-compromise security stayed ECDH-based, and therefore
Shor-breakable, until Signal added the Sparse Post Quantum Ratchet (SPQR),
announced October 2025 and run alongside the Double Ratchet as the Triple
Ratchet. If you build an E2EE product, a PQ initial handshake is half the work;
long-lived message history is squarely HNDL.

**Blockchain and anything with immutable signature history.** Signatures that
must verify decades from now, in a format that cannot be changed retroactively,
are their own category. If this applies, it deserves a dedicated analysis rather
than a line in the register.

## What not to do

- Do not implement ML-KEM, ML-DSA or SLH-DSA yourself. Side-channel-resistant
  lattice implementation is specialist work with a long history of subtle
  failures.
- Do not drop classical algorithms while the ecosystem still needs them.
- Do not accept QKD as a substitute for PQC. It needs dedicated physical links,
  solves only key distribution, and does nothing for signatures, software,
  storage or the systems you already run.
- Do not buy "quantum-proof" without three answers: which algorithm, which
  parameter set, hybrid or pure. A vendor who cannot answer has not done it.
- Do not report "we are quantum-safe". Report which assets moved, which did not,
  and when the rest are scheduled.
