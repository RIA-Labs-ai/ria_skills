# Vendor questions

"Press the vendor" is useless without the question. This is the question.
Send it as written, record the reply with the date, and attach the requirement
to the next renewal.

## The email

> Subject: Post-quantum cryptography support in <product>
>
> We are inventorying our cryptographic dependencies ahead of the 2030–2035
> transition away from RSA and elliptic-curve cryptography. Could you answer
> the following for <product>, as deployed in our configuration?
>
> 1. **Key establishment.** Does <product> support post-quantum key
>    establishment today? If so, which algorithm and parameter set (for
>    example ML-KEM-768), hybrid or pure, and in which product versions?
> 2. **Defaults.** Is it enabled by default, or does it require configuration?
>    What do we need to change?
> 3. **Our connections specifically.** Which of the connections between us and
>    you are covered — the client-facing endpoint, the API, data replication,
>    backups, and any connection you make back into our environment?
> 4. **Signatures and certificates.** What is your plan and timeline for
>    post-quantum signatures, including any certificates or signed artefacts we
>    verify?
> 5. **Data at rest.** For data you hold on our behalf, how are the data
>    encryption keys protected, and does that path involve RSA or ECC?
> 6. **Timeline.** For anything not supported today, what is the committed
>    version and date?
>
> We are recording answers with dates as part of a documented assessment, so an
> accurate "not yet, planned for <date>" is more useful to us than an
> approximation.

## Scoring the reply

| Reply | Reading |
|---|---|
| "We use AES-256 / military-grade encryption." | Non-answer. Symmetric cryptography was never the question. |
| "We are monitoring NIST developments." | Non-answer. Means no work has started. |
| "We are quantum-safe / quantum-proof." | Non-answer until they name the algorithm, the parameter set, and hybrid-or-pure. |
| "We use QKD." | Does not answer the question and does not replace PQC. Ask the six questions again. |
| "X25519MLKEM768 on the client endpoint from v7.2, enabled by default; replication leg on the roadmap for Q3; signatures under evaluation." | An answer. Record it with the date and diary the Q3 claim. |
| "Not supported; no committed date." | Also an answer, and a legitimate register row with a review date and a renewal condition. |

A vendor who will not put a version number in writing has told you something
useful. Record what they said, not what you inferred.

## Contract language

For renewals, the useful clause is narrow and testable — the supplier will
support post-quantum key establishment (ML-KEM or a successor NIST standard,
hybrid permitted) on all connections carrying customer data by a named date,
will disclose the cryptographic algorithms in use on request, and will notify
of material changes. Vaguer wording ("will maintain industry-standard
encryption") is what you already have and it is why this question had to be
asked.
