<!-- snapshot: 2026-12-17 volatility: low -->

# Discovery recipes

How to find the cryptography. Four surfaces: source, the wire, certificates and
keys, and configuration. The bundled scripts cover the first two quickly; these
recipes are for going deeper and for the cases the scripts miss.

## Source and dependencies

Start with the bundled scanner, which already knows the patterns below and
reports file and line:

```bash
# <skill-dir> is this skill's directory; the working directory is the project.
python3 <skill-dir>/scripts/crypto_inventory.py /path/to/repo --format md
python3 <skill-dir>/scripts/crypto_inventory.py /path/to/repo --format json -o cbom-draft.json
```

It names what it could not read — oversized files, symlinks pointing outside
the tree, skipped directories — in a "What this scan did not read" section.
That list is part of the finding, not boilerplate.

What it looks for, so you can extend it by hand when a codebase is unusual:

- **Quantum-vulnerable primitives** — `RSA`, `ECDSA`, `ECDH`, `DH`, `DSA`,
  `Ed25519`/`EdDSA`, `X25519`, `secp256r1`/`prime256v1`/`P-256`, `curve25519`.
- **Post-quantum primitives** — `ML-KEM`/`mlkem`/`Kyber`, `ML-DSA`/`Dilithium`,
  `SLH-DSA`/`SPHINCS`, `FN-DSA`/`Falcon`, `HQC`, `LMS`/`XMSS`, `sntrup761`.
- **Token and envelope algorithms** — `RS256`, `PS256`, `ES256`, `EdDSA` in JWT
  and JOSE headers, `jwks`, COSE algorithm identifiers. These hide in config and
  in test fixtures as much as in code.
- **Legacy that is going anyway** — `MD5`, `SHA-1`, `3DES`/`DES-EDE`, `RC4`,
  112-bit-strength anything.
- **Crypto dependencies in manifests** — openssl, libsodium, BouncyCastle, node-
  forge, jose/jsonwebtoken, pyjwt, cryptography, golang.org/x/crypto, rustls,
  ring, aws-lc, wolfSSL, mbedTLS. Version is the whole story for these.
- **Key and certificate material in the tree** — `*.pem`, `*.key`, `*.crt`,
  `*.cer`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa`, `jwks.json`.

Three things grep will not find, so ask about them explicitly:

1. **Crypto reached through an abstraction** — a `Signer` interface, a KMS
   client, a framework's "encrypt this field" helper. The algorithm is chosen
   somewhere else, often in infrastructure code or a cloud console.
2. **Crypto inside binaries and base images** — a vendored static library, a
   JRE, a container's system OpenSSL. Scan images, not just repositories.
3. **Protocol defaults you never wrote down.** Absence of configuration means
   the default applies, and the default is version-dependent. Measure it.

## On the wire

```bash
# Does the endpoint support the hybrid group, and what is its cert signed with?
bash <skill-dir>/scripts/pq_tls_probe.sh example.com:443

# What groups does it accept, one at a time (a server picks from what you offer)
for g in X25519MLKEM768 SecP256r1MLKEM768 X25519 P-256; do
  printf '%-20s ' "$g"
  openssl s_client -connect example.com:443 -servername example.com \
    -groups "$g" </dev/null 2>&1 | grep -m1 -i "negotiated tls1.3 group" || echo "no"
done

# SSH — prefer a tool that classifies over one that echoes strings.
# ssh-audit already labels each kex WARN_NOT_PQ_SAFE / WARN_PQ_NOT_HYBRID /
# INFO_HYBRID_PQ_X25519_KEX and gives NIST PQC levels, which is the judgement
# you actually want; `-j` is machine-readable.
ssh-audit -j host.example.com
ssh -Q kex                      # what YOUR client can do, which bounds the test
# Fallback only if ssh-audit is unavailable — this lists names, it does not
# classify them, so you still have to know which are hybrid:
nmap --script ssh2-enum-algos -p 22 host.example.com

# What is actually negotiated in production, from packet capture
tshark -r capture.pcap -Y 'tls.handshake.type == 2' \
  -T fields -e tls.handshake.extensions_key_share_group
```

**What cannot be probed, and saying so is a deliverable.** These are category
errors rather than gaps, and reporting an empty scan for them is worse than
reporting nothing:

- **WireGuard** has no cipher negotiation at all. There is nothing to scan; its
  crypto is fixed by the protocol version.
- **Kerberos** encryption types are a domain-controller and directory question
  (event logs, `msDS-SupportedEncryptionTypes`), not a network scan.
- **S/MIME** cannot be network-probed. It is certificate-estate work.
- **IPsec/IKEv2** needs a tool that understands transforms; `cryptolyze` is the
  maintained open-source option and also covers STARTTLS for MySQL, PostgreSQL,
  LDAP and RDP.

Probe the paths, not just the front door: edge→origin, service→service, app→
database, app→queue, replication, backup upload, webhook egress, and anything
crossing a cloud region or a VPN. The front door is usually the one place
already fixed.

## Certificates and keys

Start with the estate, not a host. `cert_estate.sh` enumerates publicly trusted
certificates from Certificate Transparency and grades every chain:

```bash
bash <skill-dir>/scripts/cert_estate.sh example.com --limit 60
bash <skill-dir>/scripts/cert_estate.sh --hosts hosts.txt --json   # CT down, or private estate
```

It flags two things, and the first is the nearest deadline in this skill:

- **An ECDSA P-256 key in any CA in the chain.** Chrome and Edge both stop
  trusting such chains on **2027-03-15** with a full-page interstitial. It is
  about CA keys, not your leaf, so inspecting your own certificate proves
  nothing. Privately trusted roots are excluded.
- **Validity past 2030**, which is a scheduling fact rather than a break.

Two limits to carry into the report: CT lists certificates that were *issued*,
not ones in service, and **an internal CA issues nothing to CT**, so a private
PKI is entirely absent and must be inventoried from the CA itself. crt.sh is
free, has no SLA and 502s often — the script retries and then refuses rather
than reporting an empty estate as a clean one, which is the failure mode that
matters.

Per-host, by hand:

```bash
# The whole chain, which is where the P-256 CA finding lives
openssl s_client -connect host:443 -servername host -showcerts </dev/null 2>/dev/null

# Signature algorithm and key type of a served certificate
openssl s_client -connect host:443 -servername host </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep -E "Signature Algorithm|Public-Key"

# Every cert in a directory, with expiry — find the long-lived ones
for f in certs/*.pem; do
  echo "== $f"; openssl x509 -in "$f" -noout -subject -enddate -text \
    | grep -E "subject=|notAfter|Signature Algorithm|Public-Key"
done
```

Pay attention to **validity period**, not only algorithm. A certificate or trust
anchor valid past 2030 is a scheduling fact: it will still be in service when
the deprecation lands, and whatever verifies it may not be updatable.

## Configuration

Places teams forget, worth grepping as a checklist: nginx (`ssl_ecdh_curve`,
`ssl_protocols`, `ssl_ciphers`), Apache (`SSLOpenSSLConfCmd Curves`), HAProxy
(`curves`), Envoy / Istio TLS contexts, `sshd_config` (`KexAlgorithms`,
`HostKeyAlgorithms`), Java `java.security` and `jdk.tls.*`, .NET crypto policy,
OS-wide policy (`update-crypto-policies` on RHEL-likes), cloud TLS policies
(ALB/NLB security policies, CloudFront, API Gateway), Kubernetes ingress
annotations, and service-mesh mTLS settings.

## CBOM and tooling

A Cryptographic Bill of Materials is a machine-readable inventory —
**CycloneDX 1.6+** is the format (also published as ECMA-424). It is useful
exactly when the inventory must be regenerated per release rather than written
once; a CBOM nobody rebuilds is a spreadsheet with angle brackets.

Open tools worth knowing: **cdxgen** (OWASP; `cbom` command), **CBOMkit** (IBM /
PQCA), IBM's **Sonar Cryptography Plugin** for in-IDE and CI detection. Several
commercial scanners exist; what distinguishes a useful one is whether it finds
crypto in *dependencies and binaries* rather than only first-party source.

The scanner here emits a draft inventory in JSON that is deliberately close in
shape to a CBOM component list. It is a starting point for a real CBOM tool, not
a replacement for one — say so if you hand it over.

## Confidence discipline

When you report a finding, say which of these it came from:

- **Measured** — you ran a handshake, read a certificate, executed the code path.
- **Read** — you opened the source or config and saw the algorithm named.
- **Inferred** — a version number, a default, or a vendor's claim.

Teams act on measured findings and argue about inferred ones. Marking them keeps
the argument in the right place, and keeps you honest about the gaps.
