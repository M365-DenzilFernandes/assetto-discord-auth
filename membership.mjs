// Evaluate role IDs from an already verified Discord guild-member response.
// This module never calls Discord. Guest role checks remain in the original auth flow.
export function classifyDiscordRoles(roles, {guestRoleId, proRoleId}) {
  if (!Array.isArray(roles)) throw new TypeError('Missing verified Discord roles');
  const ids = new Set(roles.map(String));
  const valid = x => /^\d{17,22}$/.test(String(x || ''));
  const guest = valid(guestRoleId) && ids.has(String(guestRoleId));
  const pro = valid(proRoleId) && ids.has(String(proRoleId));
  return {guest, pro, eligible:guest || pro};
}
