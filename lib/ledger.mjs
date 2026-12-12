import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';

const LIMIT = 40;
const RETENTION = 7 * 86_400;
const ledgerUpdate = `
local state = cjson.decode(redis.call('GET', KEYS[1]) or '{"jobs":{},"history":[]}')
if #state.history >= tonumber(ARGV[3]) then return 'LIMIT' end
local record = cjson.decode(ARGV[1])
local nonce = ARGV[2]
if nonce ~= '' and state.jobs[nonce] then
  record.outcome = 'rejected'; record.reason = 'REPLAY'; record.result = cjson.null
elseif nonce ~= '' then
  state.jobs[nonce] = record.result
end
table.insert(state.history,1,record)
redis.call('SET', KEYS[1], cjson.encode(state), 'EX', ARGV[4])
return cjson.encode(record)
`;

export function sqliteLedger(file) {
  if (file !== ':memory:') mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, state TEXT NOT NULL, expires INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS counters (id TEXT PRIMARY KEY, count INTEGER NOT NULL)');
  return {
    close: () => db.close(),
    history(id) {
      const row = db.prepare('SELECT state FROM sessions WHERE id=? AND expires>?').get(id, Date.now());
      return row ? JSON.parse(row.state).history : [];
    },
    append(id, record, nonce) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const now = Date.now();
        const row = db.prepare('SELECT state FROM sessions WHERE id=? AND expires>?').get(id, now);
        const state = row ? JSON.parse(row.state) : { jobs: {}, history: [] };
        if (state.history.length >= LIMIT) throw new Error('LIMIT');
        if (nonce && Object.hasOwn(state.jobs, nonce)) record = { ...record, outcome: 'rejected', reason: 'REPLAY', result: null };
        else if (nonce) state.jobs[nonce] = record.result;
        state.history.unshift(record);
        db.prepare('INSERT INTO sessions VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET state=excluded.state,expires=excluded.expires')
          .run(id, JSON.stringify(state), now + RETENTION * 1000);
        db.exec('COMMIT');
        return record;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    rate(key, max) {
      const row = db.prepare('INSERT INTO counters VALUES (?,1) ON CONFLICT(id) DO UPDATE SET count=count+1 RETURNING count').get(key);
      return row.count <= max;
    },
  };
}

export function redisLedger(url, token, fetcher = fetch) {
  const endpoint = new URL(url);
  if (endpoint.protocol !== 'https:' || !endpoint.hostname.endsWith('.upstash.io') ||
      endpoint.port || endpoint.username || endpoint.password || endpoint.pathname !== '/' ||
      endpoint.search || endpoint.hash || !token) throw new Error('STORE_CONFIGURATION');
  async function command(...args) {
    const res = await fetcher(endpoint, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(4000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(args) });
    if (!res.ok) throw new Error('STORE_UNAVAILABLE');
    const value = await res.json();
    if (value.error) throw new Error('STORE_UNAVAILABLE');
    return value.result;
  }
  const key = id => 'actnora:v1:session:' + id;
  return {
    async history(id) {
      const row = await command('GET', key(id));
      return row ? JSON.parse(row).history : [];
    },
    async append(id, record, nonce) {
      const result = await command('EVAL', ledgerUpdate,
        1, key(id), JSON.stringify(record), nonce ?? '', LIMIT, RETENTION);
      if (result === 'LIMIT') throw new Error('LIMIT');
      return JSON.parse(result);
    },
    async rate(id, max, ttlSeconds = 172800) {
      const script = "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],tonumber(ARGV[1])) end; return n";
      return await command('EVAL', script, 1, 'actnora:v1:rate:' + id, ttlSeconds) <= max;
    },
  };
}
