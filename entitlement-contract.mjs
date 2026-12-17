// E23: pure, versioned API contract. Does not perform authentication or grant access.
export const CONTRACT_VERSION = 1;
export function publicEntitlement({tier,access,expires_at=null,days_remaining=null,scope=null}) {
  if(!['pro','guest_trial','steam_trial'].includes(tier)) throw new TypeError('Invalid tier');
  if(!['allowed','expired'].includes(access)) throw new TypeError('Invalid access');
  if(tier==='pro' && expires_at!==null) throw new TypeError('Pro has no trial expiry');
  if(tier!=='pro' && (!Number.isFinite(Date.parse(expires_at)) || !/Z$|[+-]\d\d:\d\d$/.test(String(expires_at)))) throw new TypeError('Invalid expiry');
  if(scope!==null && !['provider','linked_account'].includes(scope)) throw new TypeError('Invalid scope');
  return {version:CONTRACT_VERSION,tier,access,expires_at,days_remaining:days_remaining===null?null:Math.max(0,Math.floor(days_remaining)),...(scope?{scope}:{})};
}
export function authPayload({provider,guest=false,display_name='',expires_in,token,entitlement}) {
  if(!['discord','steam'].includes(provider) || !Number.isFinite(expires_in) || expires_in<=0) throw new TypeError('Invalid authenticated session');
  const data={authenticated:true,authorized:true,guest:provider==='discord'?Boolean(guest):false,provider,display_name,expires_in:Math.floor(expires_in)};
  if(token) data.token=token;
  if(entitlement) data.entitlement=publicEntitlement(entitlement);
  return data;
}
