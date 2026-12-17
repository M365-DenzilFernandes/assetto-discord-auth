import {trialDays} from './entitlement-core.mjs';
// Freeze granted duration at activation, so later configuration edits affect new trials only.
export function makeTrialGrant({provider,now=Date.now(),env=process.env}) {
  if(!['discord','steam'].includes(provider) || !Number.isSafeInteger(now) || now<=0) throw new TypeError('Invalid grant');
  const days=trialDays(provider,env);
  return {v:1,provider,activated_at:now,duration_days:days,expires_at:now+days*86400000};
}
export function inspectTrialGrant(grant,now=Date.now()) {
  if(!grant || grant.v!==1 || !['discord','steam'].includes(grant.provider) ||
     !Number.isSafeInteger(grant.activated_at) || !Number.isInteger(grant.duration_days) ||
     grant.duration_days<1 || grant.duration_days>365 ||
     grant.expires_at!==grant.activated_at+grant.duration_days*86400000 ||
     grant.activated_at<=0 || grant.activated_at>now) throw new TypeError('Invalid stored grant');
  return {tier:grant.provider==='steam'?'steam_trial':'guest_trial',access:now<grant.expires_at?'allowed':'expired',
    expires_at:new Date(grant.expires_at).toISOString(),days_remaining:Math.max(0,Math.ceil((grant.expires_at-now)/86400000))};
}
