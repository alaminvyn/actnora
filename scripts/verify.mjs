import { readFileSync } from 'node:fs';
import { archive, verifyEvidence } from '../lib/evidence.mjs';

try {
  const filename = process.argv.slice(2).find(arg => arg !== '--fresh');
  const proof = filename ? JSON.parse(readFileSync(filename, 'utf8')) : archive;
  const at = process.argv.includes('--fresh') ? Date.now() : archive.timestamp;
  const { data, ...evidence } = verifyEvidence(proof, { at, freshnessMs: 120_000 });
  console.log(JSON.stringify({ verified: true, evaluatedAt: at, ...evidence, fields: Object.keys(data).length }, null, 2));
} catch (error) {
  console.error('Verification rejected:', /^[A-Z_]+$/.test(error.message) ? error.message : 'INVALID_EVIDENCE');
  process.exitCode = 1;
}
