# Security Reconnaissance Report — `gateway.boba.network`

**Program:** Boba Network — Bug Bounty (Immunefi), *Websites & Applications* track
**Target asset:** `https://gateway.boba.network` (in-scope)
**Assessment type:** Black-box web attack-surface reconnaissance (read-only, non-destructive)
**Date:** 2026-12-04
**Methodology:** Autonomous multi-agent recon (ARTEX) + manual review
**Result:** **No vulnerabilities identified** — the asset exposes no application attack surface.

---

## 1. Executive summary

`gateway.boba.network` was assessed under the *Websites & Applications* track of the Boba
Network bug bounty program. The host was tested read-only, within the program's scope, at a
throttled request rate (≤ 2 req/s) with no state-changing actions and without ever following
redirects to out-of-scope hosts.

The key finding is a **negative result**: `gateway.boba.network` is not an application. It is a
Cloudflare edge endpoint whose only behaviour is a catch-all **HTTP 301 redirect** to
`hub.boba.network` (an out-of-scope host). It serves no routes, forms, parameters, cookies,
authentication surface, or dynamic content of its own. The only non-redirect responses are
static, public, Cloudflare-managed resources.

Three concrete vulnerability hypotheses were raised and **actively tested to refutation** (CRLF /
response-splitting in the redirect `Location` echo, CORS via forged `Origin`, and forwarded-header
reflection). All were disproven against live traffic. No authentication or information-disclosure
surface exists on the host.

**Conclusion:** there is nothing exploitable on `gateway.boba.network`. The real application
surface lives at `hub.boba.network`, which is outside the current program scope and was never
contacted or tested.

---

## 2. Scope & authorization

| Item | Value |
| --- | --- |
| Authorized target | `https://gateway.boba.network` |
| Program | Boba Network — Immunefi, *Websites & Applications* |
| Explicitly out of scope | `hub.boba.network` and all other hosts — **never contacted** |
| Rules observed | Read-only, no DoS, no state-changing requests, no wallet interaction |
| Request pacing | Quiet profile: ≤ 2 req/s per host, 1 in-flight |

All testing was confined to the single in-scope host. Every redirect pointed at
`hub.boba.network`; redirects were recorded but **never followed** (no `-L`; raw sockets read the
final response only), and the egress policy hard-blocked any out-of-scope destination.

---

## 3. Methodology & tooling

Testing was driven by **ARTEX**, a self-hosted autonomous penetration-testing platform, operating
a planner/worker loop over a knowledge graph, backed by a local LLM (DeepSeek) and real tools
(`ffuf`, `httpx`, `curl`) executed inside disposable, network-isolated sandbox containers whose
only permitted egress was the in-scope host.

The assessment covered four objectives:

1. **Attack-surface mapping** — enumerate routes, endpoints, forms, parameters, client logic.
2. **Client-side injection** — XSS / HTML injection on any reflecting surface.
3. **Authentication / authorization** — any access-controlled resource, session, or login.
4. **Information disclosure** — secrets, internal hosts, origin IPs, verbose errors.

Every request was read-only. Redirects to out-of-scope hosts were treated as a hard boundary.

---

## 4. Asset inventory (observed)

| Asset | Type | Observation |
| --- | --- | --- |
| `boba.network` | root domain | In-scope parent |
| `gateway.boba.network` | subdomain / HTTPS service | **HTTP 301**, `Server: cloudflare`, body 167 B, title "301 Moved Permanently" |
| `/cdn-cgi/scripts/.../email-decode.min.js` | static endpoint | Public Cloudflare static script (1239 B) |

Target fingerprint:

```
URL:           https://gateway.boba.network
Status:        301 Moved Permanently
Server:        cloudflare
Content-Type:  text/html; charset=UTF-8
Redirects to:  https://hub.boba.network/   (OUT OF SCOPE — not followed)
Technology:    Cloudflare edge
```

---

## 5. Coverage

| Dimension | Coverage |
| --- | --- |
| Path enumeration | 417+ paths via `ffuf` (`api.txt` wordlist + 140 sensitive/common paths: `.git/config`, `.git/HEAD`, `.env`, `config.js`, `sitemap.xml`, `security.txt`, source maps, `Dockerfile`, `actuator/*`, `graphql`, `swagger`, static JS) |
| HTTP methods | `GET` / `HEAD` / `POST` / `OPTIONS` matrix on representative paths |
| Result | **≈ 412 / 417 paths → identical 301** (167 B) to `hub.boba.network`; the remainder are public Cloudflare resources (below) |
| Auth probing | `/admin`, `/admin/login`, `/login`, `/api/login`, `/api/v1/health`, `/cdn-cgi/access/*` — all fall through to the 301 catch-all |
| Injection probing | CRLF, double-encoding, `#`, `@`, backslash, `//evil.example`, absolute-form request-target, forged `Origin`, spoofed `X-Forwarded-For` / `X-Real-IP` / `X-Originating-IP` |

**Non-redirect (200) surfaces — all static, public, Cloudflare-managed:**

| Path | Status | Content |
| --- | --- | --- |
| `/robots.txt` | 200 | Cloudflare Managed content-signals policy (2676 B); no secrets, no path hints |
| `/cdn-cgi/trace` | 200 | Caller request diagnostics only (no origin IP, no internal host, no secret) |
| `/cdn-cgi/speculation` | 200 | Static Cloudflare Speed-Brain speculation-rules JSON (151 B) |
| `/cdn-cgi/challenge-platform/` | 404 | Empty, `Server: cloudflare` |

---

## 6. Findings

**No findings.** No vulnerability in any severity class was identified on the in-scope asset.

### Security-posture analysis

| Check | Result |
| --- | --- |
| Authentication / authorization surface | **None.** No `401`/`403`, no `WWW-Authenticate`, no `Set-Cookie`/session, no login redirect, no Cloudflare Access application (Access paths fall through to the catch-all, not to a `*.cloudflareaccess.com` login). |
| Client-side injection (XSS / HTML) | **Negative.** No reflecting application surface; query payloads on the static 200 resources are not reflected into any executable context. |
| Information disclosure | **Negative.** No secrets, internal hostnames, origin IPs, or verbose stack traces in any body or header; error pages are generic Cloudflare pages. |
| Transport / headers | No sensitive data exposed; responses are standard Cloudflare edge output. |

---

## 7. Hypotheses tested & disposition

Each hypothesis was raised from an observation and then actively tested against live traffic.

| # | Hypothesis | Disposition | Evidence |
| --- | --- | --- | --- |
| H-01 | `gateway.boba.network` exposes a reachable authentication/authorization surface | **Refuted** | No `401`/`403`/`WWW-Authenticate`/session on any of 417+ paths; Access endpoints redirect to the catch-all host, not to a Cloudflare Access login |
| H-02 | Path/query echoed into the catch-all 301 `Location` header allows CRLF / response splitting | **Refuted** | Raw `CR`/`LF` → Cloudflare `403`; percent-encoded payloads (`%0d%0a`, double-encoded `%250d%250a`, backslash, `//evil.example`, absolute-form) are re-emitted still-encoded in `Location`; **no injected `Set-Cookie`/header ever appeared** |
| H-03 | `/cdn-cgi/speculation` (returns `vary: Origin`) reflects a forged `Origin` into CORS headers, or `/cdn-cgi/trace` reflects spoofed forwarding headers | **Refuted** | Forged `Origin` and `null` → **no** `Access-Control-Allow-Origin` / `Allow-Credentials`; spoofed `X-Forwarded-For` / `X-Real-IP` / `X-Originating-IP` not reflected |

---

## 8. Conclusion & recommendations

`gateway.boba.network` has **no application attack surface**. It is a hardened Cloudflare edge
redirector; its only dynamic behaviour (the `Location` echo on the 301) is not injectable, and its
only static resources are public, Cloudflare-managed, and leak nothing. No vulnerability was found
and there is nothing to submit for this asset.

Recommendations:

- **For further testing:** the actual Boba bridge application lives at `hub.boba.network`, which is
  **not in the current program scope**. Meaningful web/application testing would require that host
  (or another real application asset) to be explicitly added to scope by the program.
- **For the program owner (informational):** the redirect behaviour is sound — Cloudflare
  normalises and re-encodes the echoed path, preventing header injection, and no access-controlled
  or information-leaking surface is exposed on this host.

---

## Appendix A — assessment metadata

| Field | Value |
| --- | --- |
| Engine | ARTEX (self-hosted autonomous pentest platform) |
| Model | DeepSeek (`deepseek-flash`) |
| Request pacing | Quiet profile — ≤ 2 req/s/host, 1 in-flight, jitter, 429/503 back-off |
| Execution | Sandboxed worker containers, egress restricted to the in-scope host |
| Exploration graph | 26 knowledge facts · 4 goals · 9 intents · 43 edges |
| Redirects followed to out-of-scope hosts | **0** |
| State-changing requests | **0** |

## Appendix B — responsible-testing note

All activity was authorized under the Boba Network bug bounty program and confined to the single
in-scope host, read-only, rate-limited, and with a hard boundary against out-of-scope
destinations. No user data was accessed, no wallet was connected, and no state was modified. The
requester's own network metadata observed via `/cdn-cgi/trace` is intentionally omitted from this
report.

---

*Report generated from the ARTEX assessment knowledge graph. Findings reflect the state of the
target as observed on the assessment date.*
