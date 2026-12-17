// Pure, offline-testable entitlement decisions. No Discord HTTP calls.
export const TRIAL_DEFAULTS = Object.freeze({discord_guest: 7, steam: 3});
export function trialDays(provider, env = process.env) {
  const field = provider === 'discord' ? 'EVO_GUEST_TRIAL_DAYS' : 'EVO_STEAM_TRIAL_DAYS';
  const fallback = provider === 'discord' ? TRIAL_DEFAULTS.discord_guest : TRIAL_DEFAULTS.steam;
  const raw = env[field];
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= 365 ? n : fallback;
}
export function decideEntitlement({provider, firstActivatedAt, now = Date.now(), pro = false, env = process.env}) {
  if (provider !== 'discord' && provider !== 'steam') throw new TypeError('Unknown provider');
  if (pro && provider === 'discord') return {tier:'pro', access:'allowed', expires_at:null, days_remaining:null};
  if (!Number.isSafeInteger(firstActivatedAt) || firstActivatedAt <= 0 || firstActivatedAt > now) throw new TypeError('Invalid activation');
  const expiresAt = firstActivatedAt + trialDays(provider, env) * 86400000;
  const active = now < expiresAt;
  return {tier:provider === 'steam' ? 'steam_trial' : 'guest_trial', access:active ? 'allowed' : 'expired', expires_at:new Date(expiresAt).toISOString(), days_remaining:Math.max(0, Math.ceil((expiresAt - now)/86400000))};
}
export function trialIdentityKey(provider, id) {
  if (!['discord','steam'].includes(provider) || !/^\d{17,22}$/.test(String(id))) throw new TypeError('Invalid identity');
  return `mydragypro:evo:trial:${provider}:${id}`;
}
