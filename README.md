# Actnora

**Intelligence acts. Evidence authorizes.**

Actnora is an evidence-bound execution gateway. A deterministic operations agent asks to queue a Kraken feed health check or review. The gateway independently verifies a genuine Primus proof, applies policy, signs a short-lived grant, and commits the sandbox job and nonce together.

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
4. In **Verify proof**, load the archive and verify it with the archived observation clock. Re-run with **Current server time** to see its freshness rejected.
5. Independently verify the genuine archived proof with `node scripts/verify.mjs` or give that command the downloaded JSON path. The script rebuilds the Primus signing digest and checks the recovered signer. It does not connect to a service or read a credential.

The archived genuine proof was generated with Primus Core SDK 0.3.9 on the verified native MPC-TLS path. It contains public Kraken fields only. Archive decisions use the signed observation clock, while grants always expire on wall-clock time. The public client is deterministic.

## Hosting configuration

`vercel.json` targets the existing Vercel project and uses the serverless API in `api/control.mjs`. It serves `public/` as static assets. Hosted mode requires an Upstash Redis HTTPS URL and token for a dedicated free store, a random 32-byte hex `ACTNORA_GRANT_KEY`, and `ACTNORA_ORIGIN=https://actnora.vercel.app`. The optional `ACTNORA_OPERATOR_TOKEN` must be a separate random 32-byte hex secret. Configure secrets in the host environment only.

The local SQLite ledger is never used by the Vercel API. Before opening a hosted preview to public traffic, verify the live Redis adapter and its limits, and configure edge rate limits. The application applies per-session and global operation caps, but those do not replace edge limits against HTTP floods. No store was provisioned or deployment made during this stage.

## Fresh evidence

There is no public proof-generation API. The approved, private Primus Core SDK capture workflow is the only acquisition path. Once an operator obtains authorization for a new attempt, capture separately on the pinned native workstation and submit the genuine proof within the wall-clock freshness limit to POST `/api/run` with `mode:"fresh"`, `scenario:"allow"`, the action and policy, and a private operator bearer token. Use an HTTP client that reads its secret from a protected environment. The operator can request only sandbox actions from the same allowlist. Anonymous attempts at fresh execution are denied.

See [architecture and security](ARCHITECTURE.md) and [verification results](TEST-RESULTS.md).

The Vercel adapter also recognizes the Marketplace's `KV_REST_API_URL` and `KV_REST_API_TOKEN` names. After a separately verified deployment, run `node scripts/production-smoke.mjs` against the existing production hostname. Use `--local` and optionally `ACTNORA_SMOKE_PORT` for a loopback run. The smoke script only verifies the archived proof and writes sandbox records.
