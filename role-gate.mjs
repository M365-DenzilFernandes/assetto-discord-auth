// E26: server-side verified Discord member-role lookup, with single-flight and
// shared Upstash cooldown. No role result is inferred from a cached UI badge.
export function createRoleGate({fetchRoles,command,now=()=>Date.now()}={}) {
  if(typeof fetchRoles!=='function'||typeof command!=='function') throw new TypeError('Missing adapters');
  const inFlight=new Map();
  async function verify(id) {
    if(!/^\d{17,22}$/.test(String(id))) throw new TypeError('Invalid Discord ID');
    if(inFlight.has(id)) return inFlight.get(id);
    const job=(async()=>{
      const cooldownKey='mydragypro:evo:discord-role-cooldown';
      const until=Number(await command('GET',cooldownKey)||0);
      if(Number.isFinite(until)&&until>now()) return {status:'unavailable',retry_after:until};
      try {
        const roles=await fetchRoles(id);
        if(!roles || typeof roles.guest!=='boolean'||typeof roles.pro!=='boolean'||typeof roles.eligible!=='boolean') throw new Error('Invalid role response');
        return {status:'verified',...roles};
      } catch(e) {
        if(e?.status===429 || e?.response?.status===429) {
          const seconds=Number(e?.retry_after ?? e?.response?.data?.retry_after);
          const delay=Number.isFinite(seconds)&&seconds>=0 ? Math.min(900000,Math.max(1000,Math.ceil(seconds*1000))) : 60000;
          const expires=now()+delay;
          await command('SET',cooldownKey,String(expires),'PX',String(delay),'NX');
          return {status:'unavailable',retry_after:expires};
        }
        throw e;
      }
    })().finally(()=>inFlight.delete(id));
    inFlight.set(id,job);return job;
  }
  return {verify};
}
