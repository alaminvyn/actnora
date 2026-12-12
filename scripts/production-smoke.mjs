import assert from 'node:assert/strict';
import { verifyEvidence, archive } from '../lib/evidence.mjs';

const local = process.argv.includes('--local');
const port = Number(process.env.ACTNORA_SMOKE_PORT || 8787);
if (local && (!Number.isSafeInteger(port) || port < 1024 || port > 65535)) throw new Error('Invalid local port');
const origin = local ? 'http://127.0.0.1:' + port : 'https://actnora.vercel.app';
let cookie;
async function get(route, { body, auth = true, method = body ? 'POST' : 'GET', crossOrigin = false } = {}) {
  const response = await fetch(origin + '/api/' + route, {
    method, redirect:'error', signal:AbortSignal.timeout(15_000),
    headers: { ...(auth && cookie ? {cookie}:{}),
      ...(body ? {'content-type':'application/json',origin:crossOrigin?'https://example.org':origin}:{}) },
    ...(body ? {body:JSON.stringify(body)} : {}),
  });
  const data = await response.json();
  return {status:response.status,data,headers:response.headers};
}
const results = {};
const boot = await get('bootstrap');
assert.equal(boot.status,200);
cookie = boot.headers.get('set-cookie')?.split(';')[0];
assert.match(cookie ?? '', /^actnora_session=/);
if (!local) assert.match(boot.headers.get('set-cookie'), /; Secure(?:;|$)/i);
assert.match(boot.headers.get('set-cookie'), /; HttpOnly(?:;|$)/i);
const proof = await get('proof');
const verified = verifyEvidence(proof.data,{at:archive.timestamp,freshnessMs:120_000});
assert.equal(verified.evidence,boot.data.archive.evidence);
results.independentProof = verified.evidence;
const base = { mode:'historical', action:{kind:'queue-feed-check',feed:'kraken-xbt-usdt'}, policy:boot.data.defaults };
assert.equal((await get('run',{body:base,auth:false})).status,401);
assert.equal((await get('run',{body:base,crossOrigin:true})).status,403);
assert.equal((await get('execute',{body:base})).status,404);
assert.equal((await get('run',{body:{...base,mode:'fresh',proof:proof.data}})).status,403);
results.boundaries = ['anonymous run denied','foreign origin denied','direct executor unavailable','demo fresh mode denied'];
for (const [scenario,reason] of Object.entries({policy:'SPREAD_POLICY',missing:'MISSING_EVIDENCE',
  tampered:'SIGNATURE',expired:'STALE_EVIDENCE',substitution:'ACTION_MISMATCH'})) {
  const {status,data}=await get('run',{body:{...base,scenario}});
  assert.equal(status,200);
  assert.equal(data.record.outcome,'rejected');
  assert.equal(data.record.reason,reason);
  assert.ok(data.record.result == null);
  results[scenario]=reason;
}
const concurrent = await get('run',{body:{...base,scenario:'replay'}});
assert.equal(concurrent.status,200);
assert.equal(concurrent.data.record.outcome,'executed');
assert.equal(concurrent.data.replay.reason,'REPLAY');
assert.ok(concurrent.data.replay.result == null);
const id=concurrent.data.record.result.id;
assert.equal(concurrent.data.replay.grant.nonce,id);
const history=await get('history');
assert.equal(history.status,200);
assert.equal(history.data.history.filter(r=>r.result?.id===id).length,1);
assert.equal(history.data.history.filter(r=>r.grant?.nonce===id).length,2);
results.concurrent = { jobs:1,rejected:1,retainedOnIndependentRead:true };
const current = await get('verify',{body:{proof:proof.data,mode:'fresh'}});
assert.equal(current.status,422);
assert.equal(current.data.reason,'STALE_EVIDENCE');
results.currentClock = current.data.reason;
console.log(JSON.stringify({origin, ...results},null,2));
