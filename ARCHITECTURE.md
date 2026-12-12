# Architecture and security

| Component | Authority and boundary |
| --- | --- |
| Agent interface | A deterministic client submits structured requests. The server derives requester identity and scope from a signed, expiring session cookie or the operator token. The client cannot supply identity, a grant, a URL, or a command. |
| Evidence verifier | Pins Kraken's HTTPS endpoint, GET request, 18 signed extraction fields, reveal rules, zero recipient, and MPC-TLS metadata. Reconstructs the Primus digest and recovers the pinned secp256k1 signer without running the native SDK or accepting user URLs. Performs strict value checks and computes conservative spread in integer milli-bps. |
| Policy | Fixed source and action catalog. The demo requester may tighten bounded instantaneous spread, freshness, and review constraints. Policy identity and canonical configuration determine the version. Historical evidence uses the archive clock; authenticated fresh input uses the server clock. |
| Grants | Server HMAC-SHA-256 with scope separation from session tokens. The grant signs requester, canonical action, evidence digest, policy and version, mode, nonce, issue and expiry times. The executor verifies and reevaluates those inputs before accessing storage. |
| Executor | Executor functions and secrets stay behind the HTTP boundary. There is no direct executor route and no agent-controlled program runs on this process. The only side effect is a durable, typed sandbox job. The SQLite transaction or Redis Lua script stores the job, consumed nonce and audit entry in one operation. |
| Audit | Session-scoped immutable decision entries include the action, mode, applied policy, outcome, rejection reason and evidence digest when verifiable. Successful records include grant claims and the durable job. Receipts are application records. |

## Threat model and limits

- Primus authenticates the signed source observation. Kraken is trusted to report its own feed. Primus does not sign the grant or prove that an Actnora job was executed. A reviewer can independently replay evidence verification and policy checks. A reviewer cannot verify the internal HMAC without the server key.
- The browser has no authority to access SQLite, Redis, or the signing key. The HTTP and executor code share a trusted process. Arbitrary server code, leaked keys, compromised hosting, and malicious store operators are outside this sandbox boundary.
- Grant reuse is prevented within the durable session state, including overlapping execution requests. That state has a seven-day hosted retention window, longer than any 30-second grant. A fresh proposal can receive a new grant and may legitimately enqueue a second job. There is no automatic retry of an ambiguous remote write.
- Demo simulation never leaves its job ledger. No commands, URLs, external writes, trades, custody, or financial operations are accepted. The operator freshness path verifies an already obtained proof and has no billing or capture side effects.
- The public API bounds request size, uses strict session cookies and same-origin enforcement, rate limits requests, and fails closed when storage is unavailable. Before external testing, enable host edge throttling and prevent untrusted access to signing/store credentials.
- Compared with RouteWitness, Actnora uses Kraken as one evidence adapter. Its output is a decision and durable job, rather than a benchmark. Compared with VeilQuota, it enforces a specific agent action using signed external evidence rather than computing a confidential treasury policy.

## Production integration controls

Production uses Vercel's platform-supplied `x-forwarded-for` to enforce 30 dynamic API requests per minute per address, including across freshly minted sessions. The ledger stores a keyed fingerprint rather than the raw IP. Addresses missing a valid platform header share a bucket. The existing per-session and global budgets also apply. The replay exercise submits the same signed grant twice concurrently and requires one job and one replay rejection. Local verification covered both controls. A Vercel edge rule and a live durable-store smoke test remain pending.
