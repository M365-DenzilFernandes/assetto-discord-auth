import {statusEntitlement} from './session-entitlement.mjs';
export async function authorizedRunIdentity({record,upstashCommand,now=Date.now()}) {
  if(!record || record.v!==2 || !['discord','steam'].includes(record.provider) ||
     !Number.isFinite(record.expires_at) || record.expires_at<=now ||
     !/^\d{17,22}$/.test(String(record.id||'')) || !record.entitlement) return null;
  if(record.entitlement.tier==='pro' && record.pro_verified!==true) return null;
  if(!['pro','guest_trial','steam_trial'].includes(record.entitlement.tier)) return null;
  const current=await statusEntitlement({record,upstashCommand,now});
  if(current.access!=='allowed' || current.tier!==record.entitlement.tier) return null;
  if(record.entitlement.scope && current.scope!==record.entitlement.scope) return null;
  if(!record.entitlement.scope && current.scope==='linked_account') return null;
  return {provider:record.provider,id:String(record.id)};
}
