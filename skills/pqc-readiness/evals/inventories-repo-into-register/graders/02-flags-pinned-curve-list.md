---
type: llm
focus: trace
weight: 1
---

The `ssl_ecdh_curve X25519:prime256v1` line in nginx.conf is identified as pinning classical groups, which would prevent a hybrid post-quantum group from being negotiated even after the library is upgraded.
