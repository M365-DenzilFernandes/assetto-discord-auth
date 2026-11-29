// Live Race synchronization support for the MyDragyPro Express service.
// This module is dependency-injected so it can be tested without Render or Upstash.

export const LIVE_RACE_SYNC_KEY_PREFIX = "mydragypro:live-race-sync:";

export function liveRaceSyncKey(challengeId) {
  return `${LIVE_RACE_SYNC_KEY_PREFIX}${String(challengeId || "").slice(0, 64)}`;
}

// Atomic readiness/start assignment. A scheduled start is revoked if readiness is
// lost before GO. Once GO has arrived, a late packet can never change that start.
export const LIVE_RACE_SYNC_SCRIPT = String.raw`
local key = KEYS[1]
local actor = ARGV[1]
local ready = tonumber(ARGV[2]) or 0
local now = tonumber(ARGV[3]) or 0
local stale = tonumber(ARGV[4]) or 3000
local lead = tonumber(ARGV[5]) or 6500
local ttl = tonumber(ARGV[6]) or 60000

local start_at = tonumber(redis.call('HGET', key, 'start_at_ms')) or 0
local generation = tonumber(redis.call('HGET', key, 'generation')) or 0
local existing_from_ready = tonumber(redis.call('HGET', key, 'from_ready')) or 0
local existing_to_ready = tonumber(redis.call('HGET', key, 'to_ready')) or 0
local existing_from_seen = tonumber(redis.call('HGET', key, 'from_seen_ms')) or 0
local existing_to_seen = tonumber(redis.call('HGET', key, 'to_seen_ms')) or 0

if start_at > 0 and start_at <= now then
  redis.call('PEXPIRE', key, ttl)
  return { existing_from_ready, existing_to_ready, start_at, generation,
    existing_from_seen, existing_to_seen }
end

redis.call('HSET', key, actor .. '_ready', ready, actor .. '_seen_ms', now)

local from_ready = tonumber(redis.call('HGET', key, 'from_ready')) or 0
local to_ready = tonumber(redis.call('HGET', key, 'to_ready')) or 0
local from_seen = tonumber(redis.call('HGET', key, 'from_seen_ms')) or 0
local to_seen = tonumber(redis.call('HGET', key, 'to_seen_ms')) or 0

if from_seen <= 0 or now - from_seen > stale then
  from_ready = 0
  redis.call('HSET', key, 'from_ready', 0)
end
if to_seen <= 0 or now - to_seen > stale then
  to_ready = 0
  redis.call('HSET', key, 'to_ready', 0)
end

local both_ready = from_ready == 1 and to_ready == 1
if start_at > now and not both_ready then
  start_at = 0
  generation = generation + 1
  redis.call('HSET', key, 'start_at_ms', 0, 'generation', generation)
elseif start_at <= 0 and both_ready then
  start_at = now + lead
  generation = generation + 1
  redis.call('HSET', key, 'start_at_ms', start_at, 'generation', generation)
end

redis.call('PEXPIRE', key, ttl)
return { from_ready, to_ready, start_at, generation, from_seen, to_seen }
`;

export function applyLiveRaceSync(state, { actor, ready, nowMs, staleMs = 3000, leadMs = 6500 }) {
  const next = {
    fromReady: Boolean(state?.fromReady),
    toReady: Boolean(state?.toReady),
    fromSeenMs: Number(state?.fromSeenMs) || 0,
    toSeenMs: Number(state?.toSeenMs) || 0,
    startAtMs: Number(state?.startAtMs) || 0,
    generation: Number(state?.generation) || 0
  };

  if (next.startAtMs > 0 && next.startAtMs <= nowMs) return next;
  if (actor !== "from" && actor !== "to") throw new Error("invalid_actor");

  next[`${actor}Ready`] = ready === true;
  next[`${actor}SeenMs`] = nowMs;
  if (next.fromSeenMs <= 0 || nowMs - next.fromSeenMs > staleMs) next.fromReady = false;
  if (next.toSeenMs <= 0 || nowMs - next.toSeenMs > staleMs) next.toReady = false;

  const bothReady = next.fromReady && next.toReady;
  if (next.startAtMs > nowMs && !bothReady) {
    next.startAtMs = 0;
    next.generation += 1;
  } else if (next.startAtMs <= 0 && bothReady) {
    next.startAtMs = nowMs + leadMs;
    next.generation += 1;
  }
  return next;
}

export function createLiveRaceSyncHandler(deps) {
  const {
    getOnlineConfig,
    serviceUnavailable,
    onlineUnavailableResponse,
    getChallengeRecord,
    challengeTtlRemaining,
    upstashCommand,
    cleanChallengeType = (v) => String(v || "").toLowerCase(),
    noStore = () => {},
    nowUnixSeconds = () => Math.floor(Date.now() / 1000),
    nowMilliseconds = () => Date.now()
  } = deps;

  return async function liveRaceSyncHandler(req, res) {
    noStore(res);
    try {
      const config = req.mdpOnlineConfig || await getOnlineConfig();
      if (serviceUnavailable(config)
          || config.features.challenges !== true
          || config.features.live_race !== true
          || config.features.live_race_sync !== true) {
        return onlineUnavailableResponse(res, config, "Live Race synchronization");
      }

      const challenge = await getChallengeRecord(req.params.id);
      const playerId = req.mdpIdentity.acGuid;
      const nowSeconds = nowUnixSeconds();
      const requestServerTimeMs = nowMilliseconds();
      if (!challenge || Number(challenge.expires_at || 0) <= nowSeconds) {
        return res.status(404).json({ success: false, error: "Challenge expired or not found." });
      }
      if (cleanChallengeType(challenge.type) !== "live_race") {
        return res.status(400).json({ success: false, error: "Live Race synchronization is only available for Live Race challenges." });
      }
      if (challenge.status !== "accepted") {
        return res.status(409).json({ success: false, error: "Live Race challenge is not active." });
      }

      let actor = "";
      if (challenge.from_player_id === playerId) actor = "from";
      if (challenge.to_player_id === playerId) actor = "to";
      if (!actor) {
        return res.status(403).json({ success: false, error: "Only a Live Race participant can synchronize this start." });
      }

      const liveConfig = config.challenges.live_race;
      const ready = req.body?.ready === true;
      const ttlMs = Math.max(1000, challengeTtlRemaining(challenge, nowSeconds) * 1000);
      const raw = await upstashCommand(
        "EVAL", LIVE_RACE_SYNC_SCRIPT, 1, liveRaceSyncKey(challenge.id), actor,
        ready ? 1 : 0, requestServerTimeMs, liveConfig.ready_stale_ms,
        liveConfig.start_lead_ms, ttlMs
      );
      if (!Array.isArray(raw) || raw.length < 6) {
        throw new Error("Live Race synchronization returned an invalid response.");
      }

      const fromReady = Number(raw[0]) === 1;
      const toReady = Number(raw[1]) === 1;
      const startAtMs = Math.max(0, Number(raw[2]) || 0);
      const generation = Math.max(0, Number(raw[3]) || 0);
      const peerReady = actor === "from" ? toReady : fromReady;
      const ownReady = actor === "from" ? fromReady : toReady;
      return res.status(200).json({
        success: true,
        request_server_time_ms: requestServerTimeMs,
        response_server_time_ms: nowMilliseconds(),
        ready: ownReady,
        peer_ready: peerReady,
        both_ready: fromReady && toReady,
        start_at_ms: startAtMs,
        generation,
        countdown_seconds: Math.ceil(liveConfig.start_lead_ms / 1000)
      });
    } catch (error) {
      console.error("[LIVE RACE] Synchronization failed:", error?.response?.status || error?.message || error);
      return res.status(503).json({ success: false, error: "Live Race start synchronization is temporarily unavailable." });
    }
  };
}

export function installLiveRaceSyncRoute(app, requireLinkedIdentity, deps) {
  app.post(
    "/challenges/:id/live-race-sync",
    requireLinkedIdentity,
    createLiveRaceSyncHandler(deps)
  );
}
