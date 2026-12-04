# Boba Network — `gateway.boba.network` recon

Black-box web attack-surface reconnaissance of `gateway.boba.network`, performed under
the Boba Network bug bounty program (Immunefi, *Websites & Applications* track).

**Result:** no vulnerabilities — the host is a hardened Cloudflare edge redirector with no
application attack surface. See [`REPORT.md`](REPORT.md) for the full assessment.

| | |
| --- | --- |
| Target | `https://gateway.boba.network` (in-scope) |
| Date | 2026-12-04 |
| Method | Autonomous recon (ARTEX, DeepSeek) + manual review, read-only, ≤2 req/s |
| Findings | 0 |

Testing was read-only, rate-limited, and confined to the single in-scope host; out-of-scope
redirects (to `hub.boba.network`) were recorded but never followed.
