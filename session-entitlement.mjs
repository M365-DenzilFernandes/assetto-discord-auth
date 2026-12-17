import {issueFrozenGrant,readFrozenGrant} from './grant-store.mjs';
import {migrateLegacy} from './legacy-migration.mjs';
import {issueSharedTrial,readSharedTrial} from './shared-grant.mjs';
const validPro=record=>record?.provider==='discord'&&record.pro_verified===true;
const proResult=()=>({tier:'pro',access:'allowed',expires_at:null,days_remaining:null});
function normalize(result) {
  if(result.status==='legacy_migration_required') throw new Error('Legacy grant requires reviewed migration');
  if(result.status==='not_activated') return {tier:'not_activated',access:'pending',expires_at:null,days_remaining:null};
  if(!['ready','migrated','already_versioned'].includes(result.status)) throw new Error('Entitlement record unavailable');
  return result.entitlement;
}
function sharedResult(result,provider) {
  if(result.status!=='ready') throw new Error('Verified linked account has no shared grant');
  return {tier:provider==='discord'?'guest_trial':'steam_trial',access:result.access,
    expires_at:result.expires_at,days_remaining:result.days_remaining,scope:'linked_account'};
}
async function issueIndividual({upstashCommand,provider,id,now,env}) {
  let result=await issueFrozenGrant({command:upstashCommand,provider,id,now,env});
  if(result.status==='legacy_migration_required') {
    const migrated=await migrateLegacy({command:upstashCommand,provider,id,now,env});
    if(migrated.status==='concurrent_change_retry') {
      result=await readFrozenGrant({command:upstashCommand,provider,id,now});
      if(result.status!=='ready') throw new Error('Concurrent migration unresolved');
    } else if(migrated.status==='migrated'||migrated.status==='already_versioned') result=migrated;
    else throw new Error('Legacy migration unresolved');
  }
  return {...normalize(result),scope:'provider'};
}
export async function issueEntitlement({upstashCommand,provider,id,pro=false,now=Date.now(),env=process.env}) {
  if(pro&&provider==='discord') return proResult();
  const linked=await issueSharedTrial({command:upstashCommand,provider,id,now,env});
  if(linked.status==='ready') return sharedResult(linked,provider);
  if(linked.status==='unavailable') throw new Error('Verified identity link unavailable');
  if(linked.status!=='unlinked') throw new Error('Unexpected identity link status');
  return issueIndividual({upstashCommand,provider,id,now,env});
}
export async function statusEntitlement({upstashCommand,record,now=Date.now()}) {
  if(validPro(record)) return proResult();
  const linked=await readSharedTrial({command:upstashCommand,provider:record.provider,id:record.id,now});
  if(linked.status==='ready') return sharedResult(linked,record.provider);
  if(linked.status==='not_activated') throw new Error('Verified linked grant not activated');
  if(linked.status==='unavailable') throw new Error('Verified identity link unavailable');
  if(linked.status!=='unlinked') throw new Error('Unexpected identity link status');
  // A session issued under a linked grant cannot fall back to a provider trial
  // after unlinking or identity-index corruption.
  if(record.entitlement?.scope==='linked_account') throw new Error('Linked account no longer verifiable');
  return {...normalize(await readFrozenGrant({command:upstashCommand,provider:record.provider,id:record.id,now})),scope:'provider'};
}
export function publicEntitlement(e) {return {tier:e.tier,access:e.access,expires_at:e.expires_at??null,
  days_remaining:e.days_remaining??null,...(e.scope?{scope:e.scope}:{})};}
