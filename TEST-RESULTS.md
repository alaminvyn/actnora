# Stage 05 verification

- Node 24.24.0 ARM64. Five automated suites passed using the genuine Stage 04 archive. Coverage includes signature and metadata tampering, source and schema mismatch, missing or altered fields, expiry, policy and scope denial, requester mismatch, exact-action substitution, grant replay, SQLite persistence, duplicate submissions through separate SQLite connections, identity and origin checks, and simulated hosted-store outage.
- Desktop browser (1280 px): verified archive, queued both feed-health and feed-review jobs, and rejected the archived evidence under the current clock.
- Mobile browser (390 px): archived proof verification passed, a duplicate grant was rejected, and the final result fit the viewport without horizontal scrolling.
- Dependency audit reported zero known vulnerabilities for the pinned production dependency graph. Frontend and repository content were checked for configured Primus credentials and the local signing key. Live Redis and deployment tests remain pending.
- Historical Primus allowance is 99 after the Stage 04 capture. Stage 05 used zero attestations.

## Stage 06 pre-production

- Six automated suites passed. The added production limiter test checked 30 accepted requests, a 429 with Retry-After, a separate address bucket, and recovery in the next minute.
- Ran the deployment smoke script against the hardened loopback server on port 8788. Independent proof verification passed; anonymous, foreign-origin, direct-executor and demo fresh-mode requests were rejected. Five denial scenarios passed. Identical concurrent submissions yielded one job, one replay rejection and one retained job on an independent history read.
- These are local results. Hosted Redis, Vercel smoke tests, the edge rule, and production screenshots remain pending.
