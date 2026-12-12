// Dedicated, additive EVO Guest-role OAuth authorization.
// Integrate with existing server.js; never expose bot/OAuth credentials to Python.
import crypto from 'node:crypto';

const GUILD_ID = '794666568591867905'; // Matches existing linked-guild backend.
const STATE_SECONDS = 600;
const SESSION_SECONDS = 900;
const prefix = 'mydragypro:evo:';
const digest = text => crypto.createHash('sha256').update(text).digest('hex');
const random = () => crypto.randomBytes(32).toString('base64url');
const validToken = text => typeof text === 'string' && /^[A-Za-z0-9_-]{43}$/.test(text);
const key = (kind, token) => `${prefix}${kind}:${digest(token)}`;
const json = raw => { try { return raw && JSON.parse(raw); } catch { return null; } };
const equal = (a, b) => {
  const x = Buffer.from(String(a || '')), y = Buffer.from(String(b || ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const noCache = res => res.set('Cache-Control', 'no-store');
const bearer = req => {
  const m = /^Bearer\s+([A-Za-z0-9_-]{43})$/i.exec(String(req.get('Authorization') || ''));
  return m ? m[1] : '';
};
const configured = (clientId, clientSecret, redirectUri, botToken, guestRoleId, redisReady) =>
  Boolean(clientId && clientSecret && /^https:\/\//.test(redirectUri) && botToken &&
    /^\d{17,22}$/.test(guestRoleId) && redisReady);

export function installEvoGuestRoutes({app, axios, upstashCommand, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI,
  UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN}) {
  const bot = String(process.env.DISCORD_BOT_TOKEN || '');
  // Exact Guest role ID must be supplied by server administrator; no name or Pro fallback.
  const guestId = String(process.env.EVO_GUEST_ROLE_ID || '').trim();
  const ready = () => configured(CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, bot, guestId,
    UPSTASH_REDIS_REST_URL && UPSTASH_REDIS_REST_TOKEN);
  const error = (res, code, message) => res.status(code).json({authenticated:false, guest:false,
    authorized:false, error:message});

  // Log only the failing stage and status. Never log OAuth codes, tokens or Discord identities.
  const logStage = (stage, e) => console.warn('[EVO GUEST] ' + stage + ' failed:', e.response?.status || e.code || e.message);
  const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
  // Only GETs are retried. OAuth authorization-code exchange is one-time and must not be replayed.
  async function discordGet(stage, url, options) {
    for (let attempt=0; attempt<3; attempt++) {
      try { return await axios.get(url, options); }
      catch (e) {
        if (e.response?.status !== 429 || attempt === 2) { logStage(stage, e); throw e; }
        const header = Number(e.response.headers?.['retry-after']);
        const body = Number(e.response.data?.retry_after);
        const wait = Math.min(5000, Math.max(250, Math.ceil((Number.isFinite(body) && body > 0 ? body * 1000 : Number.isFinite(header) && header > 0 ? header * 1000 : 1000))));
        console.warn('[EVO GUEST] ' + stage + ' rate limited; retrying after ' + wait + 'ms');
        await delay(wait);
      }
    }
  }

  async function guest(discordId) {
    if (!/^\d{17,22}$/.test(discordId)) return false;
    // This is an authorization decision, so do NOT reuse cached Linked Accounts roles.
    const reply = await discordGet('guild-role-lookup', `https://discord.com/api/v10/guilds/${GUILD_ID}/members/${discordId}`, {
      headers:{Authorization:`Bot ${bot}`}, timeout:7000,
      validateStatus:s=>s===200 || s===404
    });
    if (reply.status === 404) return false;
    if (String(reply.data?.user?.id || discordId) !== discordId) return false;
    return Array.isArray(reply.data?.roles) && reply.data.roles.map(String).includes(guestId);
  }

  async function readSession(req) {
    const token = bearer(req);
    if (!token) return {token:'', session:null};
    const record = json(await upstashCommand('GET', key('session', token)));
    const valid = record?.v===1 && /^\d{17,22}$/.test(record.discord_id || '') &&
      Number(record.expires_at)>Date.now();
    return {token, session:valid ? record : null};
  }
  const payload = (session, token) => ({authenticated:true, guest:true, authorized:true,
    display_name:session.name, expires_in:Math.max(0, Math.floor((session.expires_at-Date.now())/1000)),
    ...(token ? {token} : {})});

  app.post('/evo/auth/start', async (req,res) => {
    noCache(res);
    if (!ready()) return error(res,503,'EVO Guest authentication is not configured');
    const challenge = req.body?.challenge;
    if (typeof challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(challenge))
      return error(res,400,'Invalid device challenge');
    try {
      const state=random();
      await upstashCommand('SET',key('state',state),JSON.stringify({v:1, challenge,
        status:'pending', expires_at:Date.now()+STATE_SECONDS*1000}),'EX',STATE_SECONDS);
      const qs = new URLSearchParams({client_id:CLIENT_ID,redirect_uri:REDIRECT_URI,
        response_type:'code',scope:'identify',state:`evo1.${state}`});
      res.json({state,authorize_url:`https://discord.com/oauth2/authorize?${qs}`});
    } catch (e) { console.warn('[EVO GUEST] start failed:',e.message); error(res,503,'Authorization service unavailable'); }
  });

  // Called from the existing /callback BEFORE legacy AC-GUID state handling.
  async function callback(req,res,rawState,code) {
    noCache(res);
    const state = rawState.slice(5);
    if (!ready() || !validToken(state) || !code || req.query.error)
      return res.status(400).type('html').send('<h2>EVO Discord sign-in was not completed.</h2>');
    try {
      const record=json(await upstashCommand('GET',key('state',state)));
      if (record?.v!==1 || record.status!=='pending' || record.expires_at<Date.now())
        return res.status(400).type('html').send('<h2>Login expired; please retry in EVO.</h2>');
      // Consume state before OAuth token exchange to prevent duplicate callbacks.
      const consumed=json(await upstashCommand('GETDEL',key('state',state)));
      if (consumed?.status!=='pending' || !equal(consumed.challenge, record.challenge))
        return res.status(400).type('html').send('<h2>Login already used.</h2>');
      let tokenReply;
      try { tokenReply=await axios.post('https://discord.com/api/oauth2/token',new URLSearchParams({
        client_id:CLIENT_ID,client_secret:CLIENT_SECRET,grant_type:'authorization_code',
        code,redirect_uri:REDIRECT_URI}),{
          headers:{'Content-Type':'application/x-www-form-urlencoded'},timeout:10000});
      } catch(e) { logStage('oauth-token-exchange', e); throw e; }
      const profile=await discordGet('oauth-profile', 'https://discord.com/api/users/@me',{
        headers:{Authorization:`Bearer ${tokenReply.data.access_token}`},timeout:10000});
      const id=String(profile.data?.id || '');
      if (!/^\d{17,22}$/.test(id)) throw Error('Invalid Discord identity');
      const allowed=await guest(id);
      const name=String(profile.data?.global_name || profile.data?.username || '').slice(0,80);
      await upstashCommand('SET',key('state',state),JSON.stringify({v:1,
        challenge:record.challenge,status:'complete',discord_id:id,name,guest:allowed,
        expires_at:Date.now()+STATE_SECONDS*1000}),'EX',STATE_SECONDS);
      return res.status(allowed?200:403).type('html').send(allowed
        ? '<h2>Discord Guest verified. Return to MyDragyPro EVO.</h2>'
        : '<h2>Discord connected, but the Guest role is required. Return to EVO.</h2>');
    } catch(e) {
      console.warn('[EVO GUEST] callback failed:',e.response?.status || e.message);
      return res.status(503).type('html').send('<h2>Unable to verify Guest access. Try again from EVO.</h2>');
    }
  }

  app.post('/evo/auth/complete', async (req,res) => {
    noCache(res);
    if (!ready()) return error(res,503,'EVO Guest authentication is not configured');
    const {state,verifier} = req.body || {};
    if (!validToken(state) || typeof verifier!=='string' || !/^[A-Za-z0-9_-]{43,128}$/.test(verifier))
      return error(res,400,'Invalid sign-in proof');
    try {
      const record=json(await upstashCommand('GET',key('state',state)));
      if (!record || record.v!==1 || record.expires_at<Date.now()) return error(res,401,'Sign-in expired');
      const proof=crypto.createHash('sha256').update(verifier).digest('base64url');
      if (!equal(record.challenge,proof)) return error(res,403,'Invalid device proof');
      if (record.status==='pending') return res.status(202).json({pending:true});
      if (record.status!=='complete') return error(res,401,'Sign-in invalid');
      const consumed=json(await upstashCommand('GETDEL',key('state',state)));
      if (!consumed || consumed.status!=='complete' || !equal(consumed.challenge,proof))
        return error(res,401,'Sign-in already used');
      // Fresh guild query: role may have been removed since browser completed.
      if (!consumed.guest || !(await guest(consumed.discord_id))) return error(res,403,'Guest role required');
      const token=random(), now=Date.now();
      const session={v:1,discord_id:consumed.discord_id,name:consumed.name,
        expires_at:now+SESSION_SECONDS*1000};
      await upstashCommand('SET',key('session',token),JSON.stringify(session),'EX',SESSION_SECONDS);
      return res.json(payload(session,token));
    } catch(e) { console.warn('[EVO GUEST] complete failed:',e.message); return error(res,503,'Guest verification unavailable'); }
  });

  app.get('/evo/auth/session', async(req,res) => {
    noCache(res);
    if (!ready()) return error(res,503,'EVO Guest authentication unavailable');
    try {
      const {session}=await readSession(req);
      if (!session) return error(res,401,'Session expired');
      if (!(await guest(session.discord_id))) return error(res,403,'Guest role required');
      res.json(payload(session));
    } catch(e) { console.warn('[EVO GUEST] session failed:',e.message); error(res,503,'Guest verification unavailable'); }
  });

  app.post('/evo/auth/refresh', async(req,res) => {
    noCache(res);
    if (!ready()) return error(res,503,'EVO Guest authentication unavailable');
    try {
      const {session,token:old}=await readSession(req);
      if (!session) return error(res,401,'Session expired');
      if (!(await guest(session.discord_id))) return error(res,403,'Guest role required');
      const token=random(), renewed={...session,expires_at:Date.now()+SESSION_SECONDS*1000};
      // Invalidate the old credential before returning its successor.
      await upstashCommand('SET',key('session',token),JSON.stringify(renewed),'EX',SESSION_SECONDS);
      await upstashCommand('DEL',key('session',old));
      res.json(payload(renewed,token));
    } catch(e) { console.warn('[EVO GUEST] refresh failed:',e.message); error(res,503,'Guest verification unavailable'); }
  });

  app.post('/evo/auth/logout', async(req,res) => {
    noCache(res);
    try { const token=bearer(req); if (token) await upstashCommand('DEL',key('session',token));
      res.json({authenticated:false,guest:false,authorized:false});
    } catch(e) { error(res,503,'Sign-out temporarily unavailable'); }
  });

  return callback;
}
