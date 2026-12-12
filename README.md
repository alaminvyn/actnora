# Actnora

**AI agent authorization powered by Primus zkTLS**

Actnora is an evidence-bound execution gateway. A deterministic demo agent proposes a Kraken feed health check or review. The gateway independently verifies a genuine Primus proof, applies policy, signs a short-lived grant, and commits the sandbox job and nonce together. The demo never calls Kraken or triggers a live operation.

## Run locally

Use standalone Node.js 24 (tested on 24.24.0 ARM64).

```sh
npm ci --ignore-scripts
npm test
npm start
```

Open <http://127.0.0.1:8787>. Local signing material and the SQLite ledger live in the ignored, owner-only `.actnora/` directory. The demo needs no environment file, external service, or attestation quota.

## Review the workflow

1. Open **Workspace** and run **Verified evidence**. One durable sandbox feed-health job and an audit entry appear.
2. Try **Policy denial**, **Missing evidence**, **Tampered proof**, **Expired evidence**, and **Action substitution**. The result and history identify the reason. **Replay attempt** executes a new grant once and rejects the duplicate.
3. Select **Queue feed review** and run with review enabled. Disabling it in the policy blocks that action.
4. In **Verify a proof**, load the archive and verify it with the archived observation clock. Select **Current server time** to check why the archive is too old for a live decision.
5. Independently verify the genuine archived proof with `node scripts/verify.mjs` or give that command the downloaded JSON path. The script rebuilds the Primus signing digest and checks the recovered signer. It does not connect to a service or read a credential.

## Production reviewer captures

These full-page captures show the live reviewer journey after a permitted sandbox job, policy rejection, history refresh, and archived-proof verification. The mobile capture was checked at a 390 px viewport with no horizontal overflow.

![Actnora production desktop reviewer view](evidence/stage07/production-desktop.png)

![Actnora production mobile reviewer view](evidence/stage07/production-mobile.png)

The archived genuine proof was generated with Primus Core SDK 0.3.9 on the verified native MPC-TLS path. It contains public Kraken fields only. Archive decisions use the signed observation clock, while grants always expire on wall-clock time. The public client is deterministic.

## Hosting configuration

`vercel.json` targets the existing Vercel project and uses the serverless API in `api/control.mjs`. It serves `public/` as static assets. Production uses the Upstash Free Redis store `actnora-ledger` through the Vercel Marketplace, with automatic paid upgrades disabled. The verified Free limits are 250 MB, 10 GB monthly bandwidth, and 500,000 monthly commands ([Upstash pricing](https://upstash.com/pricing/redis)). The server-only `ACTNORA_GRANT_KEY` is a random 32-byte hex key, and `ACTNORA_ORIGIN` is `https://actnora.vercel.app`. The optional `ACTNORA_OPERATOR_TOKEN` must be a separate random 32-byte hex secret. These values are configured in Vercel Production and are never pulled into the local workspace or frontend bundle.

The local SQLite ledger is never used by the Vercel API. Hosted authorization, job, replay nonce, and audit history are committed together through one Redis Lua operation with a seven-day retention. Vercel's included Hobby firewall rule limits `/api/` production traffic to 120 requests per minute per IP. The API also applies a keyed-IP cap of 30 dynamic requests per minute plus requester and global daily caps. Storage failures fail closed. These limits reduce ordinary abuse; they do not guarantee availability against distributed denial of service or replace Vercel's platform protections.

## Fresh evidence

There is no public proof-generation API. The approved, private Primus Core SDK capture workflow is the only acquisition path. Once an operator obtains authorization for a new attempt, capture separately on the pinned native workstation and submit the genuine proof within the wall-clock freshness limit to POST `/api/run` with `mode:"fresh"`, `scenario:"allow"`, the action and policy, and a private operator bearer token. Use an HTTP client that reads its secret from a protected environment. The operator can request only sandbox actions from the same allowlist. Anonymous attempts at fresh execution are denied.

See [architecture and security](ARCHITECTURE.md) and [verification results](TEST-RESULTS.md).

For a short guided review, see [Reviewer guide](REVIEWER-GUIDE.md) or the [product overview PDF](deliverables/actnora-overview.pdf).

The Vercel adapter also recognizes the Marketplace's `KV_REST_API_URL` and `KV_REST_API_TOKEN` names. Production is deployed at <https://actnora.vercel.app>. Run `node scripts/production-smoke.mjs` to verify the live workflow; it verifies the archived proof and writes only typed sandbox test records. `TEST-RESULTS.md` records the last production results and any remaining checks.
