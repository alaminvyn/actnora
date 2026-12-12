import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { actions, authorization, defaults, validateAction, validatePolicy } from './control.mjs';
import { archive, source } from './evidence.mjs';

const scenarios = ['allow','policy','missing','tampered','expired','substitution','replay'];
const reasons = new Set(['INVALID_ACTION','INVALID_POLICY','MISSING_EVIDENCE','SOURCE','SCHEMA','FIELDS','METADATA',
  'SIGNATURE','STALE_EVIDENCE','OBSERVATION_TIME','ARCHIVE_TIME','MODE_SCOPE','REQUESTER_SCOPE','ACTION_POLICY',
  'SPREAD_POLICY','CROSSED_BOOK','REQUESTER_MISMATCH','ACTION_MISMATCH','INVALID_TOKEN','GRANT_EXPIRED',
  'MODE_MISMATCH','GRANT_BINDING']);
const headers = { 'cache-control':'no-store', 'x-content-type-options':'nosniff' };
const json = (body,status=200,extra={}) => Response.json(body,{status,headers:{...headers,...extra}});
const hash = value => createHash('sha256').update(value).digest();
const bearer = (request, value) => value && timingSafeEqual(hash(request.headers.get('authorization') || ''), hash('Bearer ' + value));

async function readJson(req) {
  if (!req.body || !req.headers.get('content-type')?.startsWith('application/json')) throw new Error('INVALID_BODY');
  const reader = req.body.getReader(), chunks = [];
  let size = 0;
  try {
    while (true) {
      const {done,value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 24_576) throw new Error('BODY_LIMIT');
      chunks.push(value);
    }
    const data = JSON.parse(Buffer.concat(chunks).toString());
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('INVALID_BODY');
    return data;
  } catch (error) {
    await reader.cancel().catch(() => {});
    if (error.message === 'BODY_LIMIT') throw error;
    throw new Error('INVALID_BODY');
  }
}

export function createApi({ ledger, key, now = Date.now, secure = false, operatorToken, origin, trustVercelProxy = false }) {
  const core = authorization({ledger,key,now});
  function session(req) {
    if (bearer(req, operatorToken)) return { id:'operator', kind:'operator', scope:Object.keys(actions) };
    const signed = req.headers.get('cookie')?.match(/(?:^|;\s*)actnora_session=([^;]+)/)?.[1];
    try {
      const claims = core.token.open('session',signed);
      if (claims.expiresAt <= now() || !/^[a-f0-9-]{36}$/.test(claims.id)) return null;
      return {id:claims.id,kind:'demo',scope:Object.keys(actions)};
    } catch { return null; }
  }
  async function reject(requester, proposal, policy, reason, evidence) {
    return ledger.append(requester.id, { id:randomUUID(), requester:requester.id, at:now(), proposal, policy,
      evidence:evidence?.evidence ?? null, observedAt:evidence?.observedAt ?? null, outcome:'rejected', reason, result:null });
  }
  return async function handler(req) {
    // Vercel's Node function adapter may provide a relative request URL.
    // Anchor it to the configured canonical origin (or a local-only base).
    const url = new URL(req.url, origin || 'http://localhost');
    const route = url.searchParams.get('route') || url.pathname.replace(/^\/api\//,'');
    if (req.method === 'POST' && req.headers.get('origin') &&
        req.headers.get('origin') !== (origin || url.origin)) return json({ error:'ORIGIN' },403);
    try {
      if (trustVercelProxy) {
        // Vercel overwrites this header at the edge. Local requests never trust it.
        const rawIp = req.headers.get('x-forwarded-for') || '';
        const ip = isIP(rawIp) ? rawIp : 'unattributed';
        const bucket = Math.floor(now() / 60_000);
        const fingerprint = createHmac('sha256', key).update('rate-ip:' + ip).digest('hex').slice(0, 32);
        if (!(await ledger.rate('ip:' + fingerprint + ':' + bucket, 30, 120))) {
          return json({error:'LIMIT'},429,{'retry-after':'60'});
        }
      }
      if (req.method === 'GET' && route === 'bootstrap') {
        const requester = session(req);
        const extra = {};
        if (!requester) {
          const sealed = core.token.seal('session',{ id:randomUUID(), expiresAt: now()+3_600_000 });
          extra['set-cookie'] = 'actnora_session=' + sealed + '; Path=/api; HttpOnly; SameSite=Strict; Max-Age=3600' + (secure ? '; Secure' : '');
        }
        return json({ actions, defaults, scenarios, archive:core.inspect(archive,'historical',validatePolicy(defaults)),
          requester:requester?.kind === 'operator' ? 'Authenticated operator' : 'Deterministic demo agent' },200,extra);
      }
      if (req.method === 'GET' && route === 'proof') return json(archive,200,{
        'content-disposition':'attachment; filename="actnora-kraken-proof.json"',
      });
      const requester = session(req);
      if (!requester) return json({error:'UNAUTHORIZED'},401);
      const day = Math.floor(now()/86_400_000);
      if (req.method === 'GET' && route === 'history') {
        if (!(await ledger.rate('global-read:' + day, 750)) || !(await ledger.rate('read:' + requester.id + ':' + day, 60))) return json({error:'LIMIT'},429);
        return json({history:await ledger.history(requester.id)});
      }
      if (req.method === 'POST' && route === 'verify') {
        if (!(await ledger.rate('global-verify:' + day, 250)) || !(await ledger.rate('verify:' + requester.id + ':' + day, 24))) return json({error:'LIMIT'},429);
        const input = await readJson(req);
        try { return json({ verified:true, evidence:core.inspect(input.proof, input.mode, validatePolicy(defaults)) }); }
        catch (e) { return json({ verified:false, reason:reasons.has(e.message) ? e.message : 'INVALID_EVIDENCE' },422); }
      }
      if (req.method === 'POST' && route === 'run') {
        if (!(await ledger.rate('global-run:' + day, 250)) ||
            !(await ledger.rate('run:' + requester.id + ':' + day, 16))) return json({error:'LIMIT'},429);
        const input = await readJson(req);
        if (Object.keys(input).some(k => !['action','policy','scenario','mode','proof'].includes(k))) return json({error:'INVALID_BODY'},400);
        const {mode='historical',scenario='allow'} = input;
        if (!scenarios.includes(scenario) || !['historical','fresh'].includes(mode)) return json({error:'INVALID_BODY'},400);
        if (mode === 'fresh' && (requester.kind !== 'operator' || scenario !== 'allow')) return json({error:'MODE_SCOPE'},403);
        if (mode === 'historical' && Object.hasOwn(input,'proof')) return json({error:'MODE_SCOPE'},403);
        const proposal = { mode, action:validateAction(input.action) };
        const config = scenario === 'policy' ? {...input.policy,maxSpreadMilliBps:0} : input.policy;
        const policy = validatePolicy(config);
        let proof = mode === 'fresh' ? input.proof : archive;
        if (scenario === 'missing') proof = null;
        if (scenario === 'tampered') proof = { ...archive, data:archive.data.replace(/\d/,d=>d==='9'?'8':'9') };
        const clock = scenario === 'expired' ? policy.freshnessMs + 1 : undefined;
        try {
          const grant = core.grant(requester,proposal,proof,config,clock);
          const requested = scenario === 'substitution' ? {mode,action:{...proposal.action,kind:proposal.action.kind === 'queue-feed-check' ? 'queue-feed-review' : 'queue-feed-check'}} : proposal;
          if (scenario === 'replay') {
            const submit = () => core.execute(requester,requested,proof,config,grant,clock);
            const results = await Promise.all([submit(), submit()]);
            const record = results.find(item => item.outcome === 'executed');
            const replay = results.find(item => item.reason === 'REPLAY');
            if (!record || !replay) throw new Error('REPLAY_BOUNDARY');
            return json({record,replay});
          }
          return json({record:await core.execute(requester,requested,proof,config,grant,clock)});
        } catch (e) {
          if (!reasons.has(e.message)) throw e;
          let evidence;
          try { evidence = core.inspect(proof,mode,policy,clock); } catch { /* A rejected proof has no verified reference. */ }
          return json({record:await reject(requester,proposal,policy,e.message,evidence)});
        }
      }
      return json({error:'NOT_FOUND'},404);
    } catch (e) {
      if (reasons.has(e.message) || e.message === 'INVALID_BODY') return json({error:e.message},400);
      if (e.message === 'BODY_LIMIT') return json({error:e.message},413);
      if (e.message === 'LIMIT') return json({error:e.message},429);
      return json({error:'SERVICE_UNAVAILABLE'},503);
    }
  };
}
