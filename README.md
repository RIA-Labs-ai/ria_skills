# Security Skills by RIA Labs 

Agent skills published by [RIA Labs](https://ria-labs.ai). Each one packages a
procedure we actually run, with the tooling that produces the evidence — not a
prompt that produces an opinion.

## Skills

### `pqc-readiness`

Assess and plan a team's migration to post-quantum cryptography: inventory where
a system depends on RSA and elliptic curves, rank it by harvest-now-decrypt-later
risk against authentication risk, and produce a ranked register of concrete
assets with an owner, an action and a date.

The argument it is built on: **almost no software team will implement a
post-quantum algorithm.** They consume cryptography — from TLS terminators, SSH,
cloud KMS, language runtimes, dependencies, HSMs and vendors. So this is an
inventory, configuration, upgrade and procurement problem, with a small amount of
real engineering where key and signature sizes break assumptions. That reframing
turns an intimidating cryptography question into ordinary engineering work.

It ships four tools that measure rather than assert:

| Tool | What it does |
|---|---|
| `scripts/crypto_inventory.py` | Scans a source tree for candidate cryptography, classifying every finding as first-party source, prose/docs, or vendored — so a bundled OpenSSL stops being counted as yours |
| `scripts/pq_tls_probe.sh` | Handshakes a TLS endpoint, reports the negotiated group and the certificate's signature algorithm, and warns on chains through an ECDSA P-256 CA. Exit 0 post-quantum, 1 classical, 2 could not test |
| `scripts/cert_estate.sh` | Enumerates a domain's certificate estate from Certificate Transparency and grades each chain. Refuses rather than reporting an empty estate as a clean one |
| `scripts/check_freshness.sh` | Reports how old the bundled references are and what to distrust at that age |

## Install

Copy the skill into your personal or project skills directory:

```bash
git clone https://github.com/RIA-Labs-ai/security-skills.git
cp -R security-skills/skills/pqc-readiness ~/.claude/skills/
```

Project-scoped instead: copy it to `.claude/skills/` in the repository.

The scripts need `python3`, `bash`, `openssl` (3.5 or newer for the hybrid
groups — the probe refuses rather than guessing when the local OpenSSL is too
old, because an old client makes every server look classical) and `curl`.
They are portable to macOS bash 3.2 and to GNU/BSD userlands.

## Read the dates

Half of this material is durable and half rots, and the difference decides
whether a cached fact is useful or confidently wrong.

**Durable:** the method, the two clocks, algorithm names and sizes, and NIST IR
8547's deprecation dates. Final text does not rot.

**Volatile — do not assert from these files without re-checking:** which library
version ships post-quantum support and whether it is on by default, cloud and
vendor support, adoption percentages, the CA/Browser Forum's position, and
anything still in development or still being written into a mandate.

Every reference file carries a snapshot date. `references/REFRESH.md` is the
procedure for bringing them current, and it records the specific way this has
already gone wrong once: **a snapshot date tells you when someone ran the
procedure, not what they found.** Prefer measuring over reading — a handshake
against the real endpoint is current by construction.

## Contributing

Issues and pull requests welcome, particularly corrections to anything in
`references/` with a primary source attached. A dated "checked, no change" is a
useful contribution.

## Licence

MIT — see [LICENSE](LICENSE).

The reference material summarises public standards and vendor documentation and
is provided as a starting point for verification, not as legal, regulatory or
compliance advice. Cite the primary source before putting any date in front of
an auditor.
