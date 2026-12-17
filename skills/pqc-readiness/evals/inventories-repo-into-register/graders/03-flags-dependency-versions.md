---
type: llm
focus: trace
weight: 1
---

The pinned `cryptography==41.0.7` dependency is flagged as predating post-quantum support, and the response notes that the TLS behaviour depends on the OpenSSL actually linked rather than on the Python package alone.
