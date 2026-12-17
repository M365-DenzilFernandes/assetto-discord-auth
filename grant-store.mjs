import {trialIdentityKey} from './entitlement-core.mjs';
import {makeTrialGrant,inspectTrialGrant} from './trial-grant.mjs';
// Atomic first grant. Existing legacy numeric timestamps migrate in place using
// a caller-provided compare-and-swap operation; never overwrite an existing grant.
export async function issueFrozenGrant({command,provider,id,now=Date.now(),env=process.env}) {
  const key=trialIdentityKey(provider,id), candidate=makeTrialGrant({provider,now,env});
  const written=await command('SET',key,JSON.stringify(candidate),'NX');
  if(written!=='OK' && written!==null) throw new Error('Unexpected SET NX response');
  const raw=await command('GET',key);
  if(typeof raw!=='string') throw new Error('Missing grant');
  let parsed;
  try { parsed=JSON.parse(raw); } catch { throw new Error('Corrupt grant'); }
  if(typeof parsed==='number') return {status:'legacy_migration_required',activated_at:parsed};
  if(parsed?.provider!==provider) throw new Error('Grant provider mismatch');
  return {status:'ready',grant:parsed,entitlement:inspectTrialGrant(parsed,now)};
}
export async function readFrozenGrant({command,provider,id,now=Date.now()}) {
  const raw=await command('GET',trialIdentityKey(provider,id));
  if(raw===null) return {status:'not_activated'};
  if(typeof raw!=='string') throw new Error('Invalid grant payload');
  let grant;
  try {grant=JSON.parse(raw);} catch {throw new Error('Corrupt grant');}
  if(typeof grant==='number') return {status:'legacy_migration_required',activated_at:grant};
  if(grant?.provider!==provider) throw new Error('Grant provider mismatch');
  return {status:'ready',grant,entitlement:inspectTrialGrant(grant,now)};
}
