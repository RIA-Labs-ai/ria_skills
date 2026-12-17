<!-- snapshot: 2026-12-08 volatility: low -->

# Effort and cost

A register whose Effort column says "hours–weeks" cannot be planned from. These
are **planning starting points**, not measurements: they assume a team that
owns the component and has a working deploy pipeline. Calibrate against your
first one and replace these numbers with yours — a team's own first data point
beats anyone's table.

## Per action

| Action | Typical effort | What moves it |
|---|---|---|
| Enable hybrid KEX on a TLS terminator you control | 0.5–2 days | Config change, canary, watch one metric. Add days for each distinct terminator type. |
| Enable hybrid KEX on SSH / bastions | 0.5–2 days | Usually a daemon upgrade plus `KexAlgorithms`. Old jump hosts are the drag. |
| Upgrade a library or runtime to a PQ-capable version | 1–10 days | One minor version: a day. A major version behind: it is a platform upgrade wearing a PQC hat, and should be budgeted as one. |
| Cryptographic inventory, first pass | 2–4 days | Running the scan is an hour; confirming candidates and chasing owners is the rest. |
| Inventory regenerating in CI | 1–3 days | |
| Drift test (fails when PQ config reverts) | 0.5–1 day | |
| Vendor question round | 1 day to send, 4–12 weeks to answer | Not your effort; your calendar. Start early for this reason alone. |
| Versioned envelope added to a stored format | 1–3 weeks | Cheap if the format already has a header; a migration if not. |
| Re-encrypt / re-wrap data keys under a PQ-protected hierarchy | 2–6 weeks | Dominated by volume and by whether re-encryption can run incrementally. |
| Agility refactor of a signing path | 2–8 weeks | One signing service: weeks. Signing logic in every service: multiply by services, and fix that first. |
| Internal PKI, dual-algorithm hierarchy | 1–2 quarters | Issuance, distribution, revocation, and every verifier. See `estate-scale.md`. |
| Firmware trust anchor | next silicon revision | Not a sprint item. The lead time is the finding. |

Two numbers worth knowing when someone asks why this cannot just be done:
the vendor round and the firmware revision are both calendar, not effort. They
are the reason "start now" is advice about ordering rather than urgency.

## Performance, honestly

The usual fear is that post-quantum cryptography is slow. For key
establishment that is not what the measurements show.

- **CPU is not the problem.** ML-KEM's keygen, encapsulation and decapsulation
  are fast — competitive with or faster than X25519 on the same hardware. A
  hybrid handshake does both, and the combined cost is still small next to the
  signature verification and certificate parsing already in the handshake.
- **Bytes are the problem, and they are modest.** X25519MLKEM768 adds roughly
  1.2 kB of key share each way versus 32 bytes. At typical request volumes that
  is lost in the noise of ordinary payloads; at CDN scale it is a real but
  small egress line.
- **Where bytes bite is the first flight.** A larger ClientHello can cross a
  path MTU or an amplification limit. The failure is an intermittent hang, not
  an error — see the rollout step in SKILL.md.
- **Session resumption blunts all of it**, because the expensive handshake
  happens once per session rather than per request.
- **Signatures are the expensive half**, and they are the half you mostly
  cannot change yet. ML-DSA signatures and public keys inflate certificate
  chains several-fold; SLH-DSA's are far larger again. That is a size and
  bandwidth question, not a CPU one, and it is why PQ certificates are moving
  more slowly than PQ key exchange.

For most teams the honest answer to "what will this cost us in latency?" is
**measure it, and expect to find nothing**. Saying that plainly retires an
objection that would otherwise stall the work. If you do measure, measure
handshake rate and p99 connection setup, not CPU in aggregate.

## What not to promise

Do not quote these numbers as a quote. They are the shape of the work, and
their purpose is to stop a register where an afternoon and two quarters sit in
the same undifferentiated list.
