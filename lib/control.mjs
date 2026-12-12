import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { archive, canonical, digest, source, verifyEvidence } from './evidence.mjs';

export const actions = Object.freeze({
  'queue-feed-check': 'Queue feed health check',
  'queue-feed-review': 'Queue feed review',
});
export const defaults = Object.freeze({ maxSpreadMilliBps: 50_000, freshnessMs: 120_000, allowReview: true });

function requireThat(value, reason) { if (!value) throw new Error(reason); }
function shape(obj, keys, reason) {
  requireThat(obj && typeof obj === 'object' && !Array.isArray(obj) &&
    Object.keys(obj).every(k => keys.includes(k)) && keys.every(k => Object.hasOwn(obj,k)), reason);
}
export function validatePolicy(input) {
  shape(input, Object.keys(defaults), 'INVALID_POLICY');
  requireThat(Number.isInteger(input.maxSpreadMilliBps) && input.maxSpreadMilliBps >= 0 && input.maxSpreadMilliBps <= defaults.maxSpreadMilliBps &&
    Number.isInteger(input.freshnessMs) && input.freshnessMs >= 1000 && input.freshnessMs <= defaults.freshnessMs &&
    typeof input.allowReview === 'boolean', 'INVALID_POLICY');
  return { id: 'kraken-feed-control', version: '1:' + digest(input).slice(0,16), source, ...input };
}
export function validateAction(input) {
  shape(input, ['kind','feed'], 'INVALID_ACTION');
  requireThat(typeof input.kind === 'string' && Object.hasOwn(actions,input.kind) && input.feed === 'kraken-xbt-usdt', 'INVALID_ACTION');
  return { kind: input.kind, feed: input.feed };
}

export function tokens(key) {
  requireThat(Buffer.isBuffer(key) && key.length >= 32, 'SIGNING_CONFIGURATION');
  function mac(scope, payload) { return createHmac('sha256', key).update(scope + '\0' + payload).digest(); }
  return {
    seal(scope, message) {
      const payload = Buffer.from(canonical(message)).toString('base64url');
      return payload + '.' + mac(scope,payload).toString('base64url');
    },
    open(scope, token) {
      requireThat(typeof token === 'string' && /^[\w-]{1,4096}\.[\w-]{43}$/.test(token), 'INVALID_TOKEN');
      const [payload, signature] = token.split('.');
      requireThat(timingSafeEqual(mac(scope,payload), Buffer.from(signature,'base64url')), 'INVALID_TOKEN');
      return JSON.parse(Buffer.from(payload,'base64url'));
    },
  };
}
export const liveWindow = 30_000;
export function authorization({ ledger, key, now = Date.now }) {
  const token = tokens(key);
  function inspect(proof, mode, policy, testClock) {
    requireThat(mode === 'historical' || mode === 'fresh', 'INVALID_MODE');
    requireThat(proof, 'MISSING_EVIDENCE');
    requireThat(mode !== 'historical' || proof.timestamp === archive.timestamp, 'ARCHIVE_TIME');
    const at = mode === 'historical' ? archive.timestamp + (testClock ?? 0) : now();
    return verifyEvidence(proof, { at, freshnessMs: policy.freshnessMs, expectedSource: policy.source });
  }
  function permits(requester, action, mode, policy, evidence) {
    requireThat(requester.scope.includes(action.kind), 'REQUESTER_SCOPE');
    requireThat(mode !== 'historical' || requester.kind === 'demo', 'MODE_SCOPE');
    requireThat(action.kind !== 'queue-feed-review' || policy.allowReview, 'ACTION_POLICY');
    requireThat(evidence.spreadMilliBps <= policy.maxSpreadMilliBps, 'SPREAD_POLICY');
  }
  function evaluate(requester, proposal, proof, config, testClock) {
    const action = validateAction(proposal.action);
    const policy = validatePolicy(config);
    const evidence = inspect(proof, proposal.mode, policy, testClock);
    permits(requester, action, proposal.mode, policy, evidence);
    return { action, policy, evidence };
  }
  function grant(requester, proposal, proof, config, testClock) {
    const checked = evaluate(requester, proposal, proof, config, testClock);
    const issuedAt = now();
    return token.seal('grant', {
      requester: requester.id, action: checked.action, policy: checked.policy, evidence: checked.evidence.evidence,
      mode: proposal.mode, nonce: randomUUID(), issuedAt, expiresAt: issuedAt + liveWindow,
    });
  }
  function execute(requester, proposal, proof, config, sealed, testClock) {
    const claims = token.open('grant', sealed);
    requireThat(claims.requester === requester.id, 'REQUESTER_MISMATCH');
    const at = now();
    requireThat(claims.issuedAt <= at && at < claims.expiresAt, 'GRANT_EXPIRED');
    requireThat(canonical(validateAction(proposal.action)) === canonical(claims.action), 'ACTION_MISMATCH');
    requireThat(proposal.mode === claims.mode, 'MODE_MISMATCH');
    const checked = evaluate(requester, proposal, proof, config, testClock);
    requireThat(canonical(checked.policy) === canonical(claims.policy) &&
      checked.evidence.evidence === claims.evidence, 'GRANT_BINDING');
    // The job is the side effect. The executor writes the job and consumes the nonce in one durable operation.
    return ledger.append(requester.id, {
      id: randomUUID(), at, requester: requester.id, proposal, policy: checked.policy,
      evidence: claims.evidence, observedAt: checked.evidence.observedAt, grant: claims,
      outcome: 'executed', result: { id: claims.nonce, kind: checked.action.kind, feed: checked.action.feed,
        status: 'queued', scope: proposal.mode === 'historical' ? 'historical simulation' : 'isolated sandbox' },
    }, claims.nonce);
  }
  return { token, inspect, evaluate, grant, execute };
}
