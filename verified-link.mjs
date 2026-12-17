// Read-only lookup against the existing, server.js-owned hybrid identity indexes.
// Never creates links and never accepts an account ID asserted by the client.
const ACCOUNT_PREFIX='mydragypro:identity:account:';
const DISCORD_PREFIX='mydragypro:identity:discord:';
const STEAM_PREFIX='mydragypro:identity:steam:';
const accountPattern=/^acct_[a-f0-9]{32}$/;
const discordPattern=/^\d{17,22}$/;
const steamPattern=/^7656119\d{10}$/;
export async function resolveVerifiedLink({command,provider,id}) {
  if(typeof command!=='function') throw new TypeError('Missing trusted Upstash adapter');
  if(!['discord','steam'].includes(provider) || !(provider==='discord'?discordPattern:steamPattern).test(String(id))) throw new TypeError('Invalid authenticated identity');
  const index=(provider==='discord'?DISCORD_PREFIX:STEAM_PREFIX)+id;
  const pointer=await command('GET',index);
  if(pointer===null) return {status:'unlinked'};
  if(typeof pointer!=='string'||!accountPattern.test(pointer)) return {status:'unavailable',reason:'invalid_pointer'};
  const raw=await command('GET',ACCOUNT_PREFIX+pointer);
  if(typeof raw!=='string') return {status:'unavailable',reason:'missing_record'};
  let record;
  try {record=JSON.parse(raw);} catch {return {status:'unavailable',reason:'invalid_record'};}
  if(record?.account_id!==pointer) return {status:'unavailable',reason:'account_mismatch'};
  const discordIds=record.discord_ids,steamIds=record.steam_ids;
  if(!Array.isArray(discordIds)||!Array.isArray(steamIds)||
     !discordIds.every(x=>discordPattern.test(String(x)))||
     !steamIds.every(x=>steamPattern.test(String(x)))||
     !(provider==='discord'?discordIds:steamIds).includes(String(id))) return {status:'unavailable',reason:'identity_mismatch'};
  // Confirm the reverse index for every member of the linked identity group.
  // An inconsistent index must not be treated as a trusted cross-provider link.
  for(const d of discordIds) if(await command('GET',DISCORD_PREFIX+d)!==pointer) return {status:'unavailable',reason:'discord_index_mismatch'};
  for(const s of steamIds) if(await command('GET',STEAM_PREFIX+s)!==pointer) return {status:'unavailable',reason:'steam_index_mismatch'};
  return {status:'verified',accountId:pointer,discordIds:[...new Set(discordIds)],steamIds:[...new Set(steamIds)]};
}
