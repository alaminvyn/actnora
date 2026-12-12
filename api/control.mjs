import { createApi } from '../lib/http.mjs';
import { redisLedger } from '../lib/ledger.mjs';

let handler;
async function handle(request) {
  try {
    if (!handler) {
      const { ACTNORA_GRANT_KEY, ACTNORA_ORIGIN, ACTNORA_OPERATOR_TOKEN, UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN, KV_REST_API_URL, KV_REST_API_TOKEN } = process.env;
      if (!/^[0-9a-f]{64}$/i.test(ACTNORA_GRANT_KEY ?? '') || ACTNORA_ORIGIN !== 'https://actnora.vercel.app' ||
          (ACTNORA_OPERATOR_TOKEN && !/^[a-f0-9]{64}$/i.test(ACTNORA_OPERATOR_TOKEN))) throw new Error('configuration');
      handler = createApi({ ledger:redisLedger(UPSTASH_REDIS_REST_URL || KV_REST_API_URL,
        UPSTASH_REDIS_REST_TOKEN || KV_REST_API_TOKEN),
        key:Buffer.from(ACTNORA_GRANT_KEY,'hex'), operatorToken:ACTNORA_OPERATOR_TOKEN, secure:true, origin:ACTNORA_ORIGIN, trustVercelProxy:process.env.VERCEL === '1' });
    }
    return handler(request);
  } catch { return Response.json({error:'SERVICE_UNAVAILABLE'}, { status:503, headers:{'cache-control':'no-store'} }); }
}

// Vercel Node.js functions use the Web Request/Response handler contract.
export default { fetch:handle };
