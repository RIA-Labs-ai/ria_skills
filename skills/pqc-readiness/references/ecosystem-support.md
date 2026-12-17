<!-- snapshot: 2026-12-08 volatility: high -->

# Where post-quantum support actually ships

**Snapshot date: 8 December 2026, assembled largely from secondary sources.**
**This file is the volatile one.** Run `scripts/check_freshness.sh` for its age,
and `references/REFRESH.md` for how to bring it current. Every row here was true
of some build on some day; none of it is evidence about the system in front of
you.

Use this to know *where to look*, never as the evidence itself. Defaults here
differ by distribution, build flags, FIPS mode, and whether a runtime links its
own crypto library or the system's — so the same version number can behave two
ways on two hosts. `scripts/pq_tls_probe.sh` and the recipes in
`discovery-recipes.md` settle it in seconds; a table cannot.

## The names you will see

**Key exchange (TLS 1.3).** `X25519MLKEM768` is the hybrid group the internet
settled on — X25519 and ML-KEM-768 combined, standardised as RFC 10024 (2026).
`SecP256r1MLKEM768` exists for stacks that need a NIST curve
(<https://www.rfc-editor.org/info/rfc10024>, which defines both and
`SecP384r1MLKEM1024`). A group named `x25519_kyber768` is the pre-standard
draft; it interoperates with nothing current and should be replaced, not relied
on. Pure `MLKEM512/768/1024` are also real TLS groups — CNSA 2.0-style and
internal deployments use them, and a probe that only knows the hybrids will
call them classical.

**SSH.** `mlkem768x25519-sha256` is the current hybrid key exchange.
`sntrup761x25519-sha512@openssh.com` is the older PQ hybrid — genuinely
post-quantum, but NTRU Prime rather than ML-KEM, so it satisfies the HNDL
concern while not satisfying a FIPS-flavoured policy.

**Signatures.** ML-DSA-44/65/87 (FIPS 204); SLH-DSA-SHA2/SHAKE-128/192/256 in
`s` (small signature, slow signing) and `f` (fast signing, larger signature)
variants; LMS/HSS and XMSS for firmware.

## Protocol and platform

- **Browsers** — Chrome, Edge and Firefox negotiate `X25519MLKEM768` by default;
  Apple platforms and recent Windows builds support it system-wide. Treat
  "most human web traffic to major CDNs is already hybrid" as true and
  "therefore we are covered" as false: that statistic is about the edge.
- **CDNs and clouds** — Cloudflare, AWS, Google Cloud and Azure support hybrid
  key exchange at their edges, with varying defaults, and far thinner support on
  the **origin-facing** leg. Published measurements have put origin-side support
  far below edge-side; treat any specific percentage as uncited unless you have
  the source in front of you. The internal hops are where your exposure
  actually is — and that is a claim to settle by probing, not by citing.
- **Certificates** — public TLS certificates are still classical, and will be
  until the CA/Browser Forum acts. Do not promise a customer a post-quantum
  certificate chain for a public site.

## Libraries and runtimes

Verify every row before using it. Where a runtime bundles OpenSSL, the bundled
version decides, and distribution builds that link the system OpenSSL do not.

| Stack | Where PQ support comes from | What to check |
|---|---|---|
| OpenSSL | 3.5+ has ML-KEM, ML-DSA, SLH-DSA in the default provider and prefers hybrid groups | `openssl version`; `openssl list -kem-algorithms` |
| BoringSSL / Chromium | hybrid key exchange long since default | build flags |
| Node.js | bundled OpenSSL (3.5+ from Node 24.5 / 22.20); ML-KEM and ML-DSA exposed in `node:crypto` in later 24.x | `node -p "process.versions.openssl"` |
| Go | `crypto/mlkem`; TLS stack offers `X25519MLKEM768` by default from Go 1.24 | Go version; `GODEBUG` tls settings |
| Java | ML-KEM and ML-DSA via JEP 496/497 from JDK 24 | JDK version, security providers, TLS group list |
| Python | `cryptography` 47.0.0 added ML-KEM/ML-DSA for AWS-LC and BoringSSL only; **48.0.0 added them with OpenSSL 3.5+**, which is what PyPI wheels link. TLS inherits the linked OpenSSL | `python -c "import ssl; print(ssl.OPENSSL_VERSION)"`; `pip show cryptography` |
| Rust | rustls with the `aws-lc-rs` provider prefers the hybrid group; the `ring` provider does not | which provider is wired up |
| .NET | thinner and later than the others; check Microsoft's current docs | runtime version, platform crypto |
| OpenSSH | default hybrid ML-KEM in 10.x; **9.9 already shipped `mlkem768x25519-sha256` non-default**; earlier 9.x shipped `sntrup761x25519` | `ssh -Q kex` (ask the binary, not the version table) |
| HSMs / KMS | vendor firmware; cloud KMS PQ support is partial and service-specific | vendor statement, dated |

Two traps worth naming: a **FIPS mode** build may *restrict* you to the older
validated algorithm set and switch PQ support off, and **a proxy, load balancer
or TLS-inspecting middlebox in front of a PQ-capable server will downgrade the
handshake** without anyone noticing. Probe from outside, not from the host.

## Checking in one line

```bash
# TLS: does this endpoint negotiate the hybrid group?
openssl s_client -connect example.com:443 -servername example.com \
  -groups X25519MLKEM768 </dev/null 2>&1 | grep -i "Negotiated TLS1.3 group"

# SSH: which key exchanges does this server offer?
ssh -Q kex                      # what your client can do
nmap --script ssh2-enum-algos -p 22 host    # what the server offers
```

`scripts/pq_tls_probe.sh` wraps the first of these, handles the
OpenSSL-too-old case, and also reports the certificate's signature algorithm so
you can see both clocks at once.
