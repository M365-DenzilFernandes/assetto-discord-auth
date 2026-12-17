import {evoRoutePolicy} from './route-policy.mjs';
import {authorizedRunIdentity} from './run-access.mjs';
// Isolated MyDragyPro EVO v0.3.14 authentication. Does not modify identity links,
// leaderboard Steam linking, Admin sessions, Driver sessions, or run governance.
import crypto from 'node:crypto';
import {classifyDiscordRoles} from './membership.mjs';
import {createRoleGate} from './role-gate.mjs';
import {issueEntitlement, statusEntitlement, publicEntitlement} from './session-entitlement.mjs';
import {publicEntitlement as contractEntitlement} from './entitlement-contract.mjs';
const STEAM_OPENID_URL = 'https://steamcommunity.com/openid/login';
const GUILD_ID = '794666568591867905';
const SESSION_SECONDS = 14400;
const STATE_SECONDS = 600;
const PREFIX = 'mydragypro:evo:';
const random = () => crypto.randomBytes(32).toString('base64url');
const validToken = v => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v);
const key = (kind, token) => `${PREFIX}${kind}:${crypto.createHash('sha256').update(token).digest('hex')}`;
const parse = raw => { try { return typeof raw === 'string' ? JSON.parse(raw) : raw || null; } catch { return null; } };
const equal = (a,b) => { const x=Buffer.from(String(a||'')), y=Buffer.from(String(b||'')); return x.length===y.length && crypto.timingSafeEqual(x,y); };
const bearer = req => /^Bearer\s+([A-Za-z0-9_-]{43})$/i.exec(String(req.get('Authorization')||''))?.[1] || '';
const headers = res => res.set({'Cache-Control':'no-store','Pragma':'no-cache','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer'});
const error = (res, code, message) => res.status(code).json({authenticated:false,authorized:false,guest:false,error:message});
const identity = value => /^7656119\d{10}$/.test(String(value||''));

export function installEvoAuthRoutes({app,axios,upstashCommand,CLIENT_ID,CLIENT_SECRET,REDIRECT_URI,
  UPSTASH_REDIS_REST_URL,UPSTASH_REDIS_REST_TOKEN,
  oauthCooldownGate,respondToOAuthFailure,claimDiscordOAuthCode,
  exchangeDiscordOAuthCode,fetchDiscordOAuthProfile}) {
  const bot = String(process.env.DISCORD_BOT_TOKEN||'');
  const role = String(process.env.EVO_GUEST_ROLE_ID||'').trim();
  const proRole = String(process.env.EVO_PRO_ROLE_ID||'').trim();
  const redisReady = Boolean(UPSTASH_REDIS_REST_URL && UPSTASH_REDIS_REST_TOKEN);
  const discordReady = () => Boolean(redisReady && CLIENT_ID && CLIENT_SECRET &&
    /^https:\/\//.test(String(REDIRECT_URI||'')) && bot && /^\d{17,22}$/.test(role));
  // Dedicated callback: no dependency on an AC GUID or linked Steam/Discord account.
  const steamCallback = String(process.env.EVO_STEAM_REDIRECT_URI||'').trim();
  const steamReady = () => {
    try { const u=new URL(steamCallback); return redisReady && u.protocol==='https:' &&
      u.pathname==='/evo/steam/callback' && !u.search && !u.hash && !u.username && !u.password; }
    catch { return false; }
  };
  const roleGate=createRoleGate({command:upstashCommand,fetchRoles:async(discordId)=>{
    // Display-only Linked Accounts role cache MUST NOT grant access.
    const response=await axios.get(`https://discord.com/api/v10/guilds/${GUILD_ID}/members/${discordId}`,{
      headers:{Authorization:`Bot ${bot}`,'User-Agent':'MyDragyPro-EVO/0.3.14','Accept':'application/json'},
      timeout:7000,maxRedirects:0,validateStatus:s=>s===200||s===404});
    if (response.status!==200 || String(response.data?.user?.id||discordId)!==discordId) return {guest:false,pro:false,eligible:false};
    const status = classifyDiscordRoles(response.data?.roles, {guestRoleId:role, proRoleId:proRole});
    return status;
  }});
  const guest=async(discordId)=>{
    const result=await roleGate.verify(discordId);
    if(result.status==='unavailable') {const e=new Error('Discord role verification temporarily unavailable');e.status=429;e.retry_after=Math.max(1,Math.ceil((result.retry_after-Date.now())/1000));throw e;}
    return result;
  };
  const payload=(record,token='')=>({authenticated:true,authorized:true,guest:record.provider==='discord' && record.guest_verified===true,
    provider:record.provider,display_name:record.name,
    expires_in:Math.max(0,Math.floor((record.expires_at-Date.now())/1000)),...(record.entitlement?{entitlement:contractEntitlement(record.entitlement)}:{}),...(token?{token}:{})});
  async function read(req) {
    const token=bearer(req);
    if(!token) return {token:'',record:null};
    const record=parse(await upstashCommand('GET',key('session',token)));
    if(record?.v!==2 || !['discord','steam'].includes(record.provider) ||
       !Number.isFinite(record.expires_at) || record.expires_at<=Date.now() ||
       (record.provider==='discord'?!/^\d{17,22}$/.test(record.id):!identity(record.id)))
      return {token,record:null};
    return {token,record};
  }
  async function storeSession(provider,id,name,expiresAt=Date.now()+SESSION_SECONDS*1000,entitlement=null,proVerified=false,guestVerified=false) {
    const token=random();
    const record={v:2,provider,id,name:String(name||'').slice(0,80),expires_at:expiresAt,pro_verified:proVerified===true,guest_verified:guestVerified===true,...(entitlement?{entitlement:publicEntitlement(entitlement)}:{})};
    const ttl=Math.max(1,Math.min(SESSION_SECONDS,Math.ceil((expiresAt-Date.now())/1000)));
    await upstashCommand('SET',key('session',token),JSON.stringify(record),'EX',ttl);
    return payload(record,token);
  }
  async function createStart(req,res,provider) {
    headers(res);
    if(!(provider==='discord'?discordReady():steamReady())) return error(res,503,`${provider} authentication is not configured`);
    const challenge=req.body?.challenge;
    if(!validToken(challenge)) return error(res,400,'Invalid device challenge');
    if(provider==='discord' && await oauthCooldownGate(res,seconds=>error(res,429,`Discord rate limited; retry in ${seconds} seconds`))) return;
    try {
      const state=random();
      const record={v:2,provider,challenge,status:'pending',expires_at:Date.now()+STATE_SECONDS*1000};
      await upstashCommand('SET',key('state',state),JSON.stringify(record),'EX',STATE_SECONDS);
      if(provider==='discord') {
        const qs=new URLSearchParams({client_id:CLIENT_ID,redirect_uri:REDIRECT_URI,
          response_type:'code',scope:'identify',state:`evo2.${state}`});
        return res.json({state,provider,authorize_url:`https://discord.com/oauth2/authorize?${qs}`});
      }
      const returnTo=new URL(steamCallback);
      returnTo.searchParams.set('state',state);
      const url=new URL(STEAM_OPENID_URL);
      for(const [k,v] of Object.entries({'openid.ns':'http://specs.openid.net/auth/2.0',
        'openid.mode':'checkid_setup','openid.return_to':returnTo.toString(),
        'openid.realm':returnTo.origin+'/','openid.identity':'http://specs.openid.net/auth/2.0/identifier_select',
        'openid.claimed_id':'http://specs.openid.net/auth/2.0/identifier_select'})) url.searchParams.set(k,v);
      return res.json({state,provider,authorize_url:url.toString()});
    } catch(e) { console.warn(`[EVO ${provider}] start unavailable`);return error(res,503,'Sign-in service unavailable'); }
  }
  app.post('/evo/auth/start',(req,res)=>createStart(req,res,'discord'));
  app.post('/evo/auth/steam/start',(req,res)=>createStart(req,res,'steam'));

  async function getState(state,provider) {
    if(!validToken(state)) return null;
    const record=parse(await upstashCommand('GETDEL',key('state',state)));
    return record?.v===2 && record.provider===provider && record.status==='pending' &&
      record.expires_at>Date.now() && validToken(record.challenge) ? record : null;
  }
  async function finish(state,record,provider,id,name,approved) {
    // Callbacks consume the pending state once; only device proof can claim completion.
    await upstashCommand('SET',key('state',state),JSON.stringify({v:2,provider,
      challenge:record.challenge,status:'complete',id,name,approved,
      expires_at:Date.now()+STATE_SECONDS*1000}),'EX',STATE_SECONDS);
  }
  // Presentation only. Steam OpenID proof and device-state completion remain
  // untouched; only the already-verified success response uses this page.
  function steamSuccessPage(res) {
    const nonce=crypto.randomBytes(16).toString('base64');
    headers(res).set('Content-Security-Policy',
      `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`);
    return res.status(200).type('html').send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#090d14"><title>Steam Verified | MyDragyPro EVO</title>
<style nonce="${nonce}">
*{box-sizing:border-box}html,body{margin:0;min-height:100%}
body{min-height:100vh;display:grid;place-items:center;padding:24px;color:#f2f6fb;
font-family:"Segoe UI",Arial,sans-serif;background:radial-gradient(circle at 50% 0%,rgba(75,210,133,.13),transparent 50%),linear-gradient(150deg,#080b11,#141b27)}
.card{width:min(440px,100%);padding:38px 30px 30px;text-align:center;background:#131b27;
border:1px solid #293748;border-radius:22px;box-shadow:0 20px 60px #0009}
.brand{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:30px}
.mark{display:grid;place-items:center;width:42px;height:42px;border-radius:11px;background:#263a6a;font-weight:900;font-size:14px}
.brand-name{font-size:22px;font-weight:800;letter-spacing:-.5px}.brand-name span{color:#78a5ff}
.check{display:grid;place-items:center;width:76px;height:76px;margin:0 auto 22px;border:2px solid #52d889;border-radius:50%;font-size:40px;font-weight:800;color:#52d889;background:#153b2c;box-shadow:0 0 30px #1a8f5140}
.eyebrow{color:#52d889;font-size:12px;font-weight:800;letter-spacing:1.7px}
h1{font-size:27px;line-height:1.2;margin:9px 0 15px}p{color:#b6c2d1;font-size:15px;line-height:1.6;margin:0}
.note{margin-top:15px;min-height:38px;color:#94a4b6;font-size:12px;line-height:1.5}
.footer{margin-top:16px;padding-top:19px;border-top:1px solid #2b3745;color:#77899b;font-size:11px}
</style></head><body><main class="card">
<div class="brand"><span class="mark" aria-hidden="true">MDP</span><span class="brand-name">MyDragy<span>Pro</span> EVO</span></div>
<div class="check" role="img" aria-label="Verified" aria-hidden="false">&#10003;</div>
<div class="eyebrow">STEAM VERIFIED</div><h1>Authentication Complete</h1>
<p>Your Steam authentication is complete. MyDragyPro EVO can now finish unlocking your session.</p>
<div class="note" role="status">You can safely close this window and return to MyDragyPro EVO.</div>
<div class="footer">Secure identity verification via Steam</div></main></body></html>`);
  }
  function discordSuccessPage(res) {
    const nonce=crypto.randomBytes(16).toString('base64');
    headers(res).set('Content-Security-Policy',
      `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`);
    return res.status(200).type('html').send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#090d14"><title>Discord Verified | MyDragyPro EVO</title>
<style nonce="${nonce}">
*{box-sizing:border-box}html,body{margin:0;min-height:100%}
body{min-height:100vh;display:grid;place-items:center;padding:24px;color:#f2f6fb;
font-family:"Segoe UI",Arial,sans-serif;background:radial-gradient(circle at 50% 0%,rgba(75,210,133,.13),transparent 50%),linear-gradient(150deg,#080b11,#141b27)}
.card{width:min(440px,100%);padding:38px 30px 30px;text-align:center;background:#131b27;
border:1px solid #293748;border-radius:22px;box-shadow:0 20px 60px #0009}
.brand{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:30px}
.mark{display:grid;place-items:center;width:42px;height:42px;border-radius:11px;background:#263a6a;font-weight:900;font-size:14px}
.brand-name{font-size:22px;font-weight:800;letter-spacing:-.5px}.brand-name span{color:#78a5ff}
.check{display:grid;place-items:center;width:76px;height:76px;margin:0 auto 22px;border:2px solid #52d889;border-radius:50%;font-size:40px;font-weight:800;color:#52d889;background:#153b2c;box-shadow:0 0 30px #1a8f5140}
.eyebrow{color:#52d889;font-size:12px;font-weight:800;letter-spacing:1.7px}
h1{font-size:27px;line-height:1.2;margin:9px 0 15px}p{color:#b6c2d1;font-size:15px;line-height:1.6;margin:0}
.note{margin-top:15px;min-height:38px;color:#94a4b6;font-size:12px;line-height:1.5}
.footer{margin-top:16px;padding-top:19px;border-top:1px solid #2b3745;color:#77899b;font-size:11px}
</style></head><body><main class="card">
<div class="brand"><span class="mark" aria-hidden="true">MDP</span><span class="brand-name">MyDragy<span>Pro</span> EVO</span></div>
<div class="check" role="img" aria-label="Verified" aria-hidden="false">&#10003;</div>
<div class="eyebrow">DISCORD VERIFIED</div><h1>Authentication Complete</h1>
<p>Your Discord Guest verification is complete. MyDragyPro EVO can now finish unlocking your session.</p>
<div class="note" role="status">You can safely close this window and return to MyDragyPro EVO.</div>
<div class="footer">Secure Guest verification via Discord</div></main></body></html>`);
  }
  function page(res,status,text) { return headers(res).status(status).type('html').send(
    '<!doctype html><meta charset="utf-8"><title>MyDragyPro EVO</title><h2>'+text+'</h2><p>Return to MyDragyPro EVO.</p>'); }
  async function discordCallback(req,res,rawState,code) {
    const state=String(rawState||'').slice(5);
    if(!discordReady() || !validToken(state) || typeof code!=='string' || !code || req.query?.error)
      return page(res,400,'Discord sign-in was not completed.');
    if(await oauthCooldownGate(res,seconds=>page(res,429,`Discord rate limited. Retry in ${seconds} seconds.`))) return;
    try {
      const record=await getState(state,'discord');
      if(!record) return page(res,400,'Sign-in expired or already used.');
      if(!await claimDiscordOAuthCode(code)) return page(res,409,'Discord sign-in already processed.');
      const token=await exchangeDiscordOAuthCode(code,REDIRECT_URI);
      const user=await fetchDiscordOAuthProfile(token);
      const id=String(user?.id||'');
      if(!/^\d{17,22}$/.test(id)) throw Error('Invalid Discord identity');
      const membership=await guest(id);
      const approved=membership?.eligible===true;
      await finish(state,record,'discord',id,String(user.global_name||user.username||''),approved);
      return approved ? discordSuccessPage(res) : page(res,403,'Guest or Pro membership is required.');
    } catch(e) {
      // Feed rate limit into the shared Discord cooldown; never leak OAuth secrets.
      return respondToOAuthFailure(e,'evo',res,(seconds,status=502)=>page(res,status,
        seconds?`Discord rate limited. Retry in ${seconds} seconds.`:'Unable to verify Guest access.'));
    }
  }

  function validateSteam(query,returnTo) {
    const one=name=>typeof query?.[name]==='string'?query[name]:'';
    const signed=new Set(one('openid.signed').split(','));
    if(one('openid.ns')!=='http://specs.openid.net/auth/2.0' || one('openid.mode')!=='id_res' ||
      ['op_endpoint','claimed_id','identity','return_to','response_nonce','assoc_handle'].some(n=>!signed.has(n)) ||
      one('openid.op_endpoint')!==STEAM_OPENID_URL || one('openid.return_to')!==returnTo ||
      one('openid.identity')!==one('openid.claimed_id')) return '';
    const match=one('openid.claimed_id').match(/^https?:\/\/steamcommunity\.com\/openid\/id\/(7656119\d{10})$/);
    const nonce=one('openid.response_nonce');
    const date=nonce.match(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z/);
    const millis=date?Date.parse(date[0]):NaN;
    return match && identity(match[1]) && date && nonce.length>date[0].length &&
      Number.isFinite(millis) && Math.abs(Date.now()-millis)<=600000 ? match[1] : '';
  }
  app.get('/evo/steam/callback',async(req,res)=>{
    headers(res);
    if(!steamReady()) return page(res,503,'Steam EVO login is not configured.');
    const state=typeof req.query?.state==='string'?req.query.state:'';
    if(!validToken(state)) return page(res,400,'Invalid Steam sign-in.');
    try {
      const record=await getState(state,'steam');
      if(!record) return page(res,400,'Steam sign-in expired or already used.');
      const expected=new URL(steamCallback);expected.searchParams.set('state',state);
      const id=validateSteam(req.query,expected.toString());
      if(!id) return page(res,400,'Invalid Steam OpenID response.');
      const fields=new URLSearchParams();
      for(const [k,v] of Object.entries(req.query||{}))
        if(k.startsWith('openid.') && typeof v==='string') fields.set(k,v);
      fields.set('openid.mode','check_authentication');
      const answer=await axios.post(STEAM_OPENID_URL,fields,{
        headers:{'Content-Type':'application/x-www-form-urlencoded'},timeout:10000,
        responseType:'text',maxRedirects:0});
      if(!/(^|\n)is_valid\s*:\s*true\s*(\n|$)/i.test(String(answer.data||'')))
        return page(res,403,'Steam OpenID verification failed.');
      // Reject replay of a Steam assertion, even when a different device starts anew.
      const claimed=await upstashCommand('SET',key('steam-nonce',req.query['openid.response_nonce']),
        '1','NX','EX',900);
      if(claimed!=='OK') return page(res,409,'Steam response was already used.');
      await finish(state,record,'steam',id,'Steam '+id,true);
      return steamSuccessPage(res);
    } catch(e) {console.warn('[EVO STEAM] Callback unavailable');return page(res,503,'Steam sign-in unavailable.');}
  });
  app.post('/evo/auth/complete',async(req,res)=>{
    headers(res);
    const {state,verifier}=req.body||{};
    if(!validToken(state) || typeof verifier!=='string' || !/^[A-Za-z0-9_-]{43,128}$/.test(verifier))
      return error(res,400,'Invalid device sign-in proof');
    try {
      const record=parse(await upstashCommand('GET',key('state',state)));
      if(record?.v!==2 || record.expires_at<=Date.now()) return error(res,401,'Sign-in expired');
      const proof=crypto.createHash('sha256').update(verifier).digest('base64url');
      if(!equal(proof,record.challenge)) return error(res,403,'Invalid device proof');
      if(record.status==='pending') return res.status(202).json({pending:true});
      if(record.status!=='complete') return error(res,401,'Sign-in invalid');
      if(record.provider==='discord' && !discordReady()) return error(res,503,'Guest verification unavailable');
      if(record.provider==='steam' && !steamReady()) return error(res,503,'Steam authentication unavailable');
      if(record.provider==='discord' && await oauthCooldownGate(res,seconds=>error(res,429,
        `Discord rate limited; retry in ${seconds} seconds`))) return;
      const consumed=parse(await upstashCommand('GETDEL',key('state',state)));
      if(!consumed || consumed.status!=='complete' || !equal(consumed.challenge,proof))
        return error(res,401,'Sign-in already used');
      let proVerified=false, guestVerified=false;
      if(consumed.provider==='discord') {
        if(!discordReady() || !consumed.approved) return error(res,403,'Guest role required');
        // Revalidate at token issue; never trust a cached Linked Accounts badge.
        const membership=await guest(consumed.id);
        if(membership?.eligible!==true) return error(res,403,'Guest or Pro role required');
        proVerified=membership.pro;
        guestVerified=membership.guest;
      } else if(consumed.provider==='steam') {
        if(!steamReady() || !consumed.approved || !identity(consumed.id)) return error(res,403,'Steam verification required');
      } else return error(res,403,'Unknown identity provider');
      const entitlement=await issueEntitlement({upstashCommand,provider:consumed.provider,id:consumed.id,pro:proVerified});
      return res.json(await storeSession(consumed.provider,consumed.id,consumed.name,undefined,entitlement,proVerified,guestVerified));
    } catch(e) {
      return respondToOAuthFailure(e,'evo-guest-role',res,(seconds,status=503)=>
        error(res,status,seconds?`Discord rate limited; retry in ${seconds} seconds`:'Verification unavailable'));
    }
  });
  app.get('/evo/auth/session',async(req,res)=>{
    headers(res);
    try {
      const {record}=await read(req);
      if(!record) return error(res,401,'Session expired');
      // Guest role verified on issuance; its server-side 15-minute lease cannot be extended.
      if(record.provider==='discord' && !discordReady())
        return error(res,503,'Guest verification unavailable');
      if(record.provider==='steam' && !steamReady()) return error(res,503,'Steam authentication unavailable');
      return res.json(payload(record));
    } catch(e) {console.warn('[EVO] Session unavailable');return error(res,503,'Verification unavailable');}
  });
  app.post('/evo/auth/refresh',async(req,res)=>{
    headers(res);
    try {
      const {record,token:old}=await read(req);
      if(!record) return error(res,401,'Session expired');
      // Guest role verified on issuance; its server-side 15-minute lease cannot be extended.
      if(record.provider==='discord' && !discordReady())
        return error(res,503,'Guest verification unavailable');
      if(record.provider==='steam' && !steamReady()) return error(res,503,'Steam authentication unavailable');
      // Rotate without extending authorization when Redis fails: revoke client on error.
      const current=await statusEntitlement({upstashCommand,record});
      const renewed=await storeSession(record.provider,record.id,record.name,record.expires_at,current,record.pro_verified===true,record.guest_verified===true);
      await upstashCommand('DEL',key('session',old));
      return res.json(renewed);
    } catch(e) {console.warn('[EVO] Refresh unavailable');return error(res,503,'Verification unavailable');}
  });
  app.get('/evo/auth/entitlement-preview',async(req,res)=>{
    headers(res);
    try {
      const {record}=await read(req);
      if(!record) return error(res,401,'Session expired');
      const trial=await statusEntitlement({upstashCommand,record});
      return res.json({success:true,provider:record.provider,...trial,
        preview_only:true,not_enforced:true});
    } catch(e) {console.warn('[EVO] Entitlement preview unavailable');
      return error(res,503,'Entitlement preview unavailable');}
  });
  app.post('/evo/auth/logout',async(req,res)=>{
    headers(res);
    try {const token=bearer(req);if(token) await upstashCommand('DEL',key('session',token));
      return res.json({authenticated:false,authorized:false,guest:false}); }
    catch(e) {return error(res,503,'Sign-out temporarily unavailable');}
  });
  return discordCallback;
}

// Read-only session verification for the isolated EVO run endpoint.
// This deliberately does not renew or rotate a session.
export async function verifyEvoRunSession(req, upstashCommand) {
  const token = bearer(req);
  if (!token) return null;
  const record = parse(await upstashCommand('GET', key('session', token)));
  if (record?.v !== 2 || !['steam','discord'].includes(record.provider) ||
      !Number.isFinite(record.expires_at) || record.expires_at <= Date.now()) return null;
  if (record.provider === 'steam' ? !identity(record.id) : !/^\d{17,22}$/.test(String(record.id || ''))) return null;
  // The same verifier serves new runs and updates to previously recorded runs.
  // Existing-run graph/measurement operations retain session authentication and
  // server.js ownership validation even when a trial has expired.
  const policy=evoRoutePolicy(req.method,req.path || req.originalUrl || req.url);
  if(policy==='session_existing') return {provider:record.provider,id:String(record.id)};
  if(policy==='entitlement_write') return authorizedRunIdentity({record,upstashCommand});
  return null;
}
