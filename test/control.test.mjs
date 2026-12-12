import assert from 'node:assert/strict';
import test from 'node:test';
import { randomBytes } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { archive, verifyEvidence, source } from '../lib/evidence.mjs';
import { authorization, defaults, validatePolicy, liveWindow } from '../lib/control.mjs';
import { sqliteLedger, redisLedger } from '../lib/ledger.mjs';
import { createApi } from '../lib/http.mjs';

const proposed = { mode:'historical', action:{ kind:'queue-feed-check',feed:'kraken-xbt-usdt' } };
const agent = { id:'agent',kind:'demo',scope:['queue-feed-check','queue-feed-review'] };
const verifiedClock = { at:archive.timestamp, freshnessMs:1000 };
const tamper = (key,value) => ({ ...archive,[key]:value });
const key = randomBytes(32);

test('genuine archived signature, schema, fields and clock',()=>{
  const e = verifyEvidence(archive,verifiedClock);
  assert.equal(Object.keys(e.data).length,18);
  assert.equal(e.source,source);
  assert.equal(e.spreadMilliBps,1787);
  assert.throws(()=>verifyEvidence(tamper('data','{}'),verifiedClock),/SIGNATURE/);
  assert.throws(()=>verifyEvidence(tamper('signatures',['0x'+'00'.repeat(65)]),verifiedClock),/SIGNATURE/);
  assert.throws(()=>verifyEvidence(tamper('additionParams','{}'),verifiedClock),/METADATA/);
  assert.throws(()=>verifyEvidence(tamper('request',{...archive.request,url:'https://example.com'}),verifiedClock),/SOURCE/);
  assert.throws(()=>verifyEvidence(tamper('reponseResolve',[]),verifiedClock),/SCHEMA/);
  assert.throws(()=>verifyEvidence(tamper('data',JSON.stringify({...JSON.parse(archive.data),asks_0_price:null})),verifiedClock),/SIGNATURE/);
  assert.throws(()=>verifyEvidence(archive,{...verifiedClock,at:archive.timestamp+1001}),/STALE_EVIDENCE/);
});

test('grant and execution boundaries reject all bypasses',async()=>{
  let time = 30_000;
  const ledger = sqliteLedger(':memory:');
  const controller = authorization({ledger,key,now:()=>time});
  const grant = controller.grant(agent,proposed,archive,defaults);
  assert.throws(()=>controller.execute(agent,proposed,archive,defaults,'forged'),/INVALID_TOKEN/);
  assert.throws(()=>controller.execute({...agent,id:'other'},proposed,archive,defaults,grant),/REQUESTER_MISMATCH/);
  assert.throws(()=>controller.execute(agent,{...proposed, action:{...proposed.action,kind:'queue-feed-review'}},archive,defaults,grant),/ACTION_MISMATCH/);
  assert.throws(()=>controller.execute(agent,proposed,archive,{...defaults,freshnessMs:1000},grant),/GRANT_BINDING/);
  assert.throws(()=>controller.grant({...agent,scope:[]},proposed,archive,defaults),/REQUESTER_SCOPE/);
  assert.throws(()=>controller.grant(agent,proposed,null,defaults),/MISSING_EVIDENCE/);
  assert.throws(()=>controller.grant(agent,proposed,archive,{...defaults,maxSpreadMilliBps:0}),/SPREAD_POLICY/);
  assert.throws(()=>controller.grant(agent,proposed,archive,{...defaults,freshnessMs:999999}),/INVALID_POLICY/);
  assert.throws(()=>controller.grant(agent,{...proposed,action:{...proposed.action,url:'https://example.com'}},archive,defaults),/INVALID_ACTION/);
  assert.throws(()=>validatePolicy({...defaults,eval:'malicious'}),/INVALID_POLICY/);
  assert.equal(ledger.history(agent.id).length,0);
  assert.equal((await controller.execute(agent,proposed,archive,defaults,grant)).outcome,'executed');
  const duplicate = await controller.execute(agent,proposed,archive,defaults,grant);
  assert.equal(duplicate.reason,'REPLAY');
  assert.equal(duplicate.result,null);
  time += liveWindow;
  assert.throws(()=>controller.execute(agent,proposed,archive,defaults,grant),/GRANT_EXPIRED/);
  ledger.close();
});

test('concurrent duplicate and durable replay across independent SQLite connections',async()=>{
  const db = join(mkdtempSync(join(tmpdir(),'actnora-test-')),'ledger.sqlite');
  const l1 = sqliteLedger(db), l2 = sqliteLedger(db);
  const one = authorization({ledger:l1,key}), two = authorization({ledger:l2,key});
  const grant = one.grant(agent,proposed,archive,defaults);
  const runs = await Promise.all([one,two].map(c=>Promise.resolve().then(()=>c.execute(agent,proposed,archive,defaults,grant))));
  assert.deepEqual(runs.map(r=>r.outcome).sort(),['executed','rejected']);
  l1.close(); l2.close();
  const l3 = sqliteLedger(db);
  assert.equal(l3.history(agent.id).filter(r=>r.outcome==='executed').length,1);
  assert.equal(authorization({ledger:l3,key}).execute(agent,proposed,archive,defaults,grant).reason,'REPLAY');
  l3.close();
});

test('HTTP workspace scenarios and public endpoint boundaries',async()=>{
  const ledger = sqliteLedger(':memory:');
  const api=createApi({ledger,key});
  const root='http://127.0.0.1/api/';
  const read = (route,cookie) => api(new Request(root+route,{headers:cookie?{cookie}:{}}));
  const write = (route,body,cookie,origin) => api(new Request(root+route,{method:'POST',
    body:JSON.stringify(body),headers:{'content-type':'application/json',...(cookie?{cookie}:{}),...(origin?{origin}:{})}}));
  const boot=await read('bootstrap');
  assert.equal(boot.status,200);
  const cookie=boot.headers.get('set-cookie').split(';')[0];
  const payload={...proposed,policy:defaults};
  assert.equal((await write('run',payload)).status,401);
  assert.equal((await write('execute',payload,cookie)).status,404);
  assert.equal((await write('run',payload,cookie,'https://other.invalid')).status,403);
  assert.equal((await write('run',{...payload,mode:'fresh',proof:archive},cookie)).status,403);
  assert.equal((await write('run',{...payload,proof:archive},cookie)).status,403);
  for(const [scenario,reason] of Object.entries({policy:'SPREAD_POLICY',missing:'MISSING_EVIDENCE',
    tampered:'SIGNATURE',expired:'STALE_EVIDENCE',substitution:'ACTION_MISMATCH'})){
    const r=await write('run',{...payload,scenario},cookie);
    assert.equal((await r.json()).record.reason,reason);
  }
  const run=await (await write('run',{...payload,scenario:'replay'},cookie)).json();
  assert.equal(run.record.outcome,'executed');
  assert.equal(run.replay.reason,'REPLAY');
  assert.equal((await (await read('history',cookie)).json()).history.filter(r=>r.result).length,1);
  const proof=await (await read('proof')).json();
  assert.equal((await (await write('verify',{proof,mode:'historical'},cookie)).json()).verified,true);
  assert.equal((await write('verify',{proof,mode:'fresh'},cookie)).status,422);
  ledger.close();
});

test('Vercel-style relative request URL is anchored to configured origin',async()=>{
  const ledger=sqliteLedger(':memory:');
  const api=createApi({ledger,key,origin:'https://actnora.vercel.app',secure:true});
  const response=await api({url:'/api/bootstrap?route=bootstrap',method:'GET',headers:new Headers(),body:null});
  assert.equal(response.status,200);
  assert.match(response.headers.get('set-cookie'),/; Secure(?:;|$)/i);
  ledger.close();
});

test('external ledger errors fail closed and its endpoint is restricted',async()=>{
  assert.throws(()=>redisLedger('https://example.com','test'),/STORE_CONFIGURATION/);
  const ledger=redisLedger('https://example.upstash.io','test',async()=>new Response('error',{status:503}));
  await assert.rejects(ledger.append('session',{},'nonce'),/STORE_UNAVAILABLE/);
  const unavailable=createApi({ledger,key});
  const boot=await unavailable(new Request('http://localhost/api/bootstrap'));
  const cookie=boot.headers.get('set-cookie').split(';')[0];
  const response=await unavailable(new Request('http://localhost/api/history',{headers:{cookie}}));
  assert.equal(response.status,503);
  assert.deepEqual(await response.json(),{error:'SERVICE_UNAVAILABLE'});
});

test('production rate limit applies across requester cookies and resets by minute',async()=>{
  let now = 60_000;
  const ledger = sqliteLedger(':memory:');
  const api = createApi({ledger,key,now:()=>now,trustVercelProxy:true});
  const url = 'https://actnora.vercel.app/api/bootstrap';
  const boot = (ip) => api(new Request(url,{headers:{'x-forwarded-for':ip}}));
  const requests = await Promise.all(Array.from({length:31},()=>boot('203.0.113.1')));
  assert.equal(requests.filter(r=>r.status===200).length,30);
  const blocked=requests.find(r=>r.status===429);
  assert.equal(blocked.headers.get('retry-after'),'60');
  assert.equal((await boot('203.0.113.2')).status,200);
  now += 60_000;
  assert.equal((await boot('203.0.113.1')).status,200);
  ledger.close();
});
