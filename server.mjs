import { createServer, IncomingMessage } from 'node:http';
import { Readable } from 'node:stream';
import { createReadStream, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { createApi } from './lib/http.mjs';
import { sqliteLedger } from './lib/ledger.mjs';

process.umask(0o077);
mkdirSync('.actnora',{recursive:true,mode:0o700});
if (!existsSync('.actnora/signing.key')) {
  try { writeFileSync('.actnora/signing.key',randomBytes(32),{flag:'wx',mode:0o600}); }
  catch(e) { if (e.code !== 'EEXIST') throw e; }
}
const port = Number(process.env.PORT || 8787);
const origin = 'http://127.0.0.1:' + port;
const handler = createApi({ledger:sqliteLedger('.actnora/ledger.sqlite'),key:readFileSync('.actnora/signing.key'),
  operatorToken:process.env.ACTNORA_OPERATOR_TOKEN,origin});
const files = {'/':'index.html','/styles.css':'styles.css','/app.js':'app.js','/brand.svg':'brand.svg','/favicon.svg':'favicon.svg',
  '/logo.png':'logo.png','/wordmark.svg':'wordmark.svg','/flow.svg':'flow.svg'};
const types = { html:'text/html',css:'text/css',js:'text/javascript',svg:'image/svg+xml',png:'image/png' };
createServer(async (req,res) => {
  if (!(req instanceof IncomingMessage)) return res.end();
  try {
    const url = new URL(req.url,origin);
    if (url.pathname.startsWith('/api/')) {
      const hasBody = req.method === 'POST';
      const response = await handler(new Request(url,{ method:req.method,headers:req.headers,
        ...(hasBody ? {body:Readable.toWeb(req),duplex:'half'} : {}) }));
      res.writeHead(response.status,Object.fromEntries(response.headers));
      return response.body ? Readable.fromWeb(response.body).pipe(res) : res.end();
    }
    const file = files[url.pathname];
    if (!file || req.method !== 'GET') return res.writeHead(404).end();
    res.writeHead(200,{'content-type':types[file.split('.').pop()], 'x-content-type-options':'nosniff',
      'content-security-policy':"default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"});
    createReadStream(new URL('./public/'+file, import.meta.url)).pipe(res);
  } catch { res.writeHead(503).end(); }
}).listen(port,'127.0.0.1',()=>console.log('Actnora local workspace at ' + origin));
