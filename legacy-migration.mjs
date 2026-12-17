import {trialIdentityKey,trialDays} from './entitlement-core.mjs';
import {inspectTrialGrant} from './trial-grant.mjs';
// Atomic compare-and-swap: convert only the exact numeric timestamp originally read.
// Never reset activation, and never overwrite a concurrent grant.
export const MIGRATE_LUA = `local current=redis.call('GET',KEYS[1]); if current==ARGV[1] then redis.call('SET',KEYS[1],ARGV[2]); return 1; end; return 0`;
export function prepareLegacyMigration({provider,id,raw,now=Date.now(),env=process.env}) {
  const key=trialIdentityKey(provider,id);
  if(typeof raw!=='string'|| !/^\d{12,13}$/.test(raw)) throw new TypeError('Not a legacy timestamp');
  const activated=Number(raw);
  if(!Number.isSafeInteger(activated)||activated<=0||activated>now) throw new TypeError('Invalid legacy timestamp');
  const days=trialDays(provider,env);
  const grant={v:1,provider,activated_at:activated,duration_days:days,expires_at:activated+days*86400000};
  inspectTrialGrant(grant,now);
  return {key,expected:raw,replacement:JSON.stringify(grant),grant};
}
export async function migrateLegacy({command,provider,id,now=Date.now(),env=process.env}) {
  const key=trialIdentityKey(provider,id);
  const raw=await command('GET',key);
  if(raw===null) return {status:'not_activated'};
  if(typeof raw!=='string') throw new TypeError('Unexpected record');
  let parsed;
  try {parsed=JSON.parse(raw);}catch{throw new Error('Corrupt grant');}
  if(typeof parsed==='object'&&parsed!==null) return {status:'already_versioned',grant:parsed,entitlement:inspectTrialGrant(parsed,now)};
  const plan=prepareLegacyMigration({provider,id,raw,now,env});
  const changed=Number(await command('EVAL',MIGRATE_LUA,1,key,plan.expected,plan.replacement));
  if(changed!==1) return {status:'concurrent_change_retry'};
  return {status:'migrated',grant:plan.grant,entitlement:inspectTrialGrant(plan.grant,now)};
}
