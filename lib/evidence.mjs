import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const source = 'https://api.kraken.com/0/public/Depth?pair=XBTUSDT&count=20';
export const signer = '5ed3176045f68617b0958a61ac1868875c98c14d';
export const archive = JSON.parse(readFileSync(new URL('../fixtures/kraken.json', import.meta.url)));
export const rules = ['bids', 'asks'].flatMap(side => [0,1,2].flatMap(i =>
  ['price', 'quantity', 'levelTime'].map((field, j) => ({
    keyName: side + '_' + i + '_' + field, parseType: '', parsePath: '$.result.XBTUSDT.' + side + '[' + i + '][' + j + ']',
  })),
));
const conditions = rules.map(r => ({ op: 'REVEAL_STRING', field: r.parsePath, reveal_id: r.keyName }));
const bytes = value => Buffer.from(value, 'utf8');
const pack = values => Buffer.concat(values.map(bytes));
const compact = value => Array.isArray(value) ? value.map(compact) : value && typeof value === 'object'
  ? Object.fromEntries(Object.keys(value).sort().map(key => [key, compact(value[key])])) : value;
export const canonical = value => JSON.stringify(compact(value));
export const digest = value => createHash('sha256').update(canonical(value)).digest('hex');
const assert = (ok, code) => { if (!ok) throw new Error(code); };

function recover(proof) {
  const req = proof.request;
  const sig = proof.signatures?.[0];
  assert(proof.signatures?.length === 1 && /^0x[0-9a-f]{130}$/i.test(sig), 'SIGNATURE');
  const raw = Buffer.from(sig.slice(2), 'hex');
  const recovery = raw[64] - 27;
  assert(recovery === 0 || recovery === 1, 'SIGNATURE');
  const clock = Buffer.alloc(8);
  clock.writeBigUInt64BE(BigInt(proof.timestamp));
  const hash = keccak_256(Buffer.concat([
    Buffer.from(proof.recipient.slice(2), 'hex'),
    keccak_256(pack([req.url, req.header, req.method, req.body])),
    keccak_256(pack(proof.reponseResolve.flatMap(r => [r.keyName, r.parseType, r.parsePath]))),
    bytes(proof.data), bytes(proof.attConditions), clock, bytes(proof.additionParams),
  ]));
  const publicKey = secp256k1.recoverPublicKey(Buffer.concat([Buffer.of(recovery), raw.subarray(0,64)]), hash, { prehash: false });
  const uncompressed = secp256k1.Point.fromBytes(publicKey).toBytes(false);
  return Buffer.from(keccak_256(uncompressed.slice(1))).subarray(12).toString('hex');
}

function scaled(value) {
  assert(typeof value === 'string' && /^\d{1,14}(?:\.\d{1,10})?$/.test(value), 'FIELDS');
  const [whole, fraction = ''] = value.split('.');
  const result = BigInt(whole) * 10n ** 10n + BigInt(fraction.padEnd(10,'0'));
  assert(result > 0n, 'FIELDS');
  return result;
}

export function verifyEvidence(proof, { at, freshnessMs, expectedSource = source }) {
  assert(proof && typeof proof === 'object', 'MISSING_EVIDENCE');
  assert(proof.request?.url === expectedSource && proof.request.method === 'GET' &&
    proof.request.header === '' && proof.request.body === '', 'SOURCE');
  assert(proof.recipient === '0x' + '0'.repeat(40) && proof.additionParams === '{"algorithmType":"mpctls"}', 'METADATA');
  assert(Number.isSafeInteger(proof.timestamp) && proof.timestamp > 0, 'OBSERVATION_TIME');
  assert(canonical(proof.reponseResolve) === canonical(rules), 'SCHEMA');
  let recovered;
  try { recovered = recover(proof); } catch { throw new Error('SIGNATURE'); }
  assert(recovered === signer, 'SIGNATURE');
  let data, resolved;
  try { data = JSON.parse(proof.data); resolved = JSON.parse(proof.attConditions); } catch { throw new Error('SCHEMA'); }
  assert(canonical(resolved) === canonical(conditions), 'SCHEMA');
  assert(data && canonical(Object.keys(data).sort()) === canonical(rules.map(r => r.keyName).sort()), 'FIELDS');
  for (const r of rules) {
    if (r.keyName.endsWith('levelTime')) assert(/^\d{10}$/.test(data[r.keyName]) && typeof data[r.keyName] === 'string', 'FIELDS');
    else scaled(data[r.keyName]);
  }
  const bid = scaled(data.bids_0_price), ask = scaled(data.asks_0_price);
  assert(ask > bid, 'CROSSED_BOOK');
  assert(Number.isSafeInteger(at) && proof.timestamp <= at + 5000 && at - proof.timestamp <= freshnessMs, 'STALE_EVIDENCE');
  return { evidence: digest(proof), observedAt: proof.timestamp, source: expectedSource, signer: '0x' + recovered,
    spreadMilliBps: Number(((ask - bid) * 10_000_000n + bid - 1n) / bid), data, mode: 'mpctls' };
}
