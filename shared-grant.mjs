import {resolveVerifiedLink} from './verified-link.mjs';
import {trialIdentityKey,trialDays} from './entitlement-core.mjs';

// Atomically select an account grant. The Lua script reads all existing provider
// grants in the same Redis operation, retaining the EARLIEST expiration.
// A newly linked account with no previous grant uses the shorter available
// trial duration, so changing provider cannot increase the grant.
export const SHARED_GRANT_LUA = `
local current=redis.call('GET',KEYS[1])
if current then return current end
local now=tonumber(ARGV[1]); local fallback=tonumber(ARGV[2]); local best=now+fallback
local activated=now; local found=false
for i=2,#KEYS do
  local raw=redis.call('GET',KEYS[i])
  if raw then
    local ok,parsed=pcall(cjson.decode,raw)
    if not ok then return redis.error_reply('Invalid provider grant JSON') end
    local start=nil; local expiry=nil
    if type(parsed)=='number' then
      start=parsed; expiry=start+tonumber(ARGV[i+1])
    elseif type(parsed)=='table' and parsed.v==1 then
      start=tonumber(parsed.activated_at); expiry=tonumber(parsed.expires_at)
      local days=tonumber(parsed.duration_days)
      if not start or not expiry or not days or days<1 or days>365 or expiry~=start+days*86400000 then
        return redis.error_reply('Invalid provider grant')
      end
    else return redis.error_reply('Invalid provider grant') end
    if not start or start<=0 or start>now or not expiry or expiry<=start then
      return redis.error_reply('Invalid provider grant time')
    end
    if not found or expiry<best then best=expiry; activated=start end
    found=true
  end
end
local grant=cjson.encode({v=1,activated_at=activated,expires_at=best,scope='linked_account'})
redis.call('SET',KEYS[1],grant,'NX')
return redis.call('GET',KEYS[1])
`;

function parseShared(raw,now) {
  if(typeof raw!=='string') throw new Error('Shared grant missing');
  let grant;
  try {grant=JSON.parse(raw);}catch{throw new Error('Shared grant invalid JSON');}
  if(grant?.v!==1||grant.scope!=='linked_account'||!Number.isSafeInteger(grant.activated_at)||
     !Number.isSafeInteger(grant.expires_at)||grant.activated_at<=0||grant.activated_at>now||
     grant.expires_at<=grant.activated_at) throw new Error('Invalid shared grant');
  return {tier:'linked_trial',access:now<grant.expires_at?'allowed':'expired',
    expires_at:new Date(grant.expires_at).toISOString(),days_remaining:Math.max(0,Math.ceil((grant.expires_at-now)/86400000)),grant};
}
export async function issueSharedTrial({command,provider,id,now=Date.now(),env=process.env}) {
  const link=await resolveVerifiedLink({command,provider,id});
  if(link.status!=='verified') return {status:link.status,reason:link.reason??null};
  const members=[...link.discordIds.map(id=>({provider:'discord',id})),...link.steamIds.map(id=>({provider:'steam',id}))];
  if(members.length<2) return {status:'unlinked'};
  const keys=['mydragypro:evo:trial:account:'+link.accountId,...members.map(x=>trialIdentityKey(x.provider,x.id))];
  const durations=members.map(x=>trialDays(x.provider,env)*86400000);
  const fallback=Math.min(...durations);
  const raw=await command('EVAL',SHARED_GRANT_LUA,keys.length,...keys,String(now),String(fallback),...durations.map(String));
  return {status:'ready',accountId:link.accountId,...parseShared(raw,now)};
}
export async function readSharedTrial({command,provider,id,now=Date.now()}) {
  const link=await resolveVerifiedLink({command,provider,id});
  if(link.status!=='verified') return {status:link.status};
  const raw=await command('GET','mydragypro:evo:trial:account:'+link.accountId);
  return raw===null?{status:'not_activated'}:{status:'ready',accountId:link.accountId,...parseShared(raw,now)};
}
