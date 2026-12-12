const byId = name => document.getElementById(name);
const $ = byId;
const labels = {
  MISSING_EVIDENCE:'No proof was supplied', SIGNATURE:'The data does not match the Primus signature',
  STALE_EVIDENCE:'The observation is outside the policy freshness window', ACTION_MISMATCH:'The submitted action differs from the grant',
  SPREAD_POLICY:'The verified spread exceeds the threshold', REPLAY:'The executor already consumed this grant',
  ACTION_POLICY:'The selected policy disables this action', SOURCE:'The source does not match the approved endpoint',
  METADATA:'The required MPC-TLS metadata did not match', SCHEMA:'The extraction schema did not match',
  FIELDS:'Evidence fields were invalid', INVALID_EVIDENCE:'The supplied JSON could not be verified', ARCHIVE_TIME:'This observation is outside the archive replay clock',
  SERVICE_UNAVAILABLE:'Sandbox storage is unavailable', LIMIT:'Demo request limit reached', UNAUTHORIZED:'Reload to start a new demo session',
};
const why = code => labels[code] || code || 'Unknown response';
async function api(route,body) {
  const response = await fetch('/api/'+route, body === undefined ? {} :
    { method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body) });
  const data = await response.json();
  if (data.error || (!response.ok && data.verified !== false)) throw new Error(why(data.error));
  return data;
}
function text(parent,tag,value,className) {
  const el = document.createElement(tag);
  el.textContent = value;
  if (className) el.className = className;
  parent.append(el);
  return el;
}
const format = value => new Date(value).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'long'});
function showError(message) {
  $('notice').textContent = message;
  $('notice').hidden = !message;
}
function decision(parent,record) {
  const ok = record.outcome === 'executed';
  text(parent,'p',ok ? 'Sandbox job queued' : 'Rejected: '+why(record.reason),'decision'+(ok?'':' reject'));
  if (ok) text(parent,'p','Job '+record.result.id+' ('+record.result.kind+')','muted');
  text(parent,'p','Policy '+record.policy.version + ' ('+format(record.at)+')','muted');
  const details = document.createElement('details');
  text(details,'summary','Inspect decision record');
  text(details,'pre',JSON.stringify(record,null,2));
  parent.append(details);
}
async function history() {
  const result = await api('history');
  const list = $('history');
  list.replaceChildren();
  if (!result.history.length) text(list,'p','No decisions in this session','muted');
  for (const item of result.history) {
    const row = document.createElement('article');
    text(row,'strong',item.outcome.toUpperCase(),'decision'+(item.outcome==='executed'?'':' reject'));
    text(row,'span',item.proposal.action.kind + (item.reason ? ': '+why(item.reason) : ''));
    text(row,'time',format(item.at));
    const details = document.createElement('details');
    text(details,'summary','Inspect record');
    text(details,'pre',JSON.stringify(item,null,2));
    row.append(details);
    list.append(row);
  }
}
$('composer').addEventListener('submit',async event=>{
  event.preventDefault();
  $('run').disabled = true;
  showError('');
  try {
    const value = await api('run',{ mode:'historical',scenario:$('scenario').value,
      action:{kind:$('action').value,feed:'kraken-xbt-usdt'},
      policy:{maxSpreadMilliBps:Math.round(Number($('spread').value)*1000),
        freshnessMs:Number($('freshness').value)*1000,allowReview:$('review').checked} });
    $('result').replaceChildren();
    decision($('result'),value.record);
    if (value.replay) decision($('result'),value.replay);
    await history();
  } catch (e) { showError(e.message); }
  finally { $('run').disabled = false; }
});
$('refresh').addEventListener('click',()=>history().catch(e=>showError(e.message)));
$('archive').addEventListener('click',async ()=>{
  try { $('proof').value = JSON.stringify(await api('proof'),null,2); }
  catch (e) { $('verify-result').textContent = e.message; }
});
$('verify-form').addEventListener('submit',async event=>{
  event.preventDefault();
  $('verify-button').disabled = true;
  try {
    let proof;
    try { proof = JSON.parse($('proof').value); } catch { throw new Error('Enter valid attestation JSON'); }
    const mode = $('verify-mode').value;
    const value = await api('verify',{proof,mode});
    $('verify-result').textContent = value.verified
      ? 'Verified using the '+(mode === 'historical' ? 'archive clock' : 'server clock')+': '+value.evidence.evidence
      : 'Rejected: '+why(value.reason);
  } catch (e) { $('verify-result').textContent = e.message; }
  finally { $('verify-button').disabled = false; }
});
async function init() {
  try {
    const data = await api('bootstrap');
    $('requester').textContent = data.requester;
    $('observed').textContent = format(data.archive.observedAt);
    $('observed-spread').textContent = (data.archive.spreadMilliBps/1000).toFixed(3)+' bps';
    $('digest').textContent = data.archive.evidence;
    $('verification').textContent = 'Verified MPC-TLS proof';
    $('fields').textContent = JSON.stringify(data.archive.data,null,2);
    for (const id of ['run','refresh','archive','verify-button']) $(id).disabled = false;
    await history();
  } catch (e) { showError(e.message); }
}
void init();
