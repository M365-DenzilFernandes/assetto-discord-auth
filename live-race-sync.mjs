const LIVE_RACE_SYNC_KEY_PREFIX = "mydragypro:live-race-sync:";

function cleanChallengeId(value) {

    return String(value ?? "").trim().slice(0, 64);

}

export function liveRaceSyncKey(challengeId) {

    return `${LIVE_RACE_SYNC_KEY_PREFIX}${cleanChallengeId(challengeId)}`;

}

// Atomically records both participants' staging state and owns the shared start.

// Once GO has passed, a late packet cannot revoke the start.

const LIVE_RACE_SYNC_SCRIPT = String.raw`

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

// KEYS: challenge, pair lock, start-sync key.

// ARGV: actor, result JSON (or empty for poll), now seconds, now ms,

// result timeout ms, tie window ms, challenge TTL seconds.

// The script is both the submission transaction and the passive polling

// adjudicator, so simultaneous finishes cannot produce conflicting winners.

const LIVE_RACE_RESULT_SCRIPT = String.raw`

local raw = redis.call('GET', KEYS[1])

if not raw then return { '', 'missing', 0 } end

local challenge = cjson.decode(raw)

local actor = ARGV[1] or ''

local result_raw = ARGV[2] or ''

local now_s = tonumber(ARGV[3]) or 0

local now_ms = tonumber(ARGV[4]) or 0

local timeout_ms = tonumber(ARGV[5]) or 45000

local tie_ms = tonumber(ARGV[6]) or 1

local ttl_s = math.max(1, tonumber(ARGV[7]) or 1)

if challenge.status ~= 'accepted' then

 return { raw, 'closed', 0 }

end

local duplicate = 0

if actor ~= '' and result_raw ~= '' then

 local field = actor .. '_live_result'

 local incoming = cjson.decode(result_raw)

 local existing = challenge[field]

 if existing then

 if tostring(existing.result_id or '') ~= tostring(incoming.result_id or '') then

 return { raw, 'conflict', 0 }

 end

 duplicate = 1

 else

 challenge[field] = incoming

 if not challenge.result_first_at_ms or tonumber(challenge.result_first_at_ms) <= 0 then

 challenge.result_first_at_ms = now_ms

 end

 challenge.result_deadline_at_ms = tonumber(challenge.result_first_at_ms) + timeout_ms

 end

end

local from_result = challenge.from_live_result

local to_result = challenge.to_live_result

local have_from = type(from_result) == 'table'

local have_to = type(to_result) == 'table'

if not have_from then from_result = nil end

if not have_to then to_result = nil end

local deadline = tonumber(challenge.result_deadline_at_ms) or 0

local timed_out = deadline > 0 and now_ms >= deadline

local finalize = (have_from and have_to) or ((have_from or have_to) and timed_out)

local function result_status(result)

 if not result then return 'missing' end

 return tostring(result.status or 'dnf')

end

local function player_for(which)

 if which == 'from' then return tostring(challenge.from_player_id or '') end

 if which == 'to' then return tostring(challenge.to_player_id or '') end

 return ''

end

local function other(which)

 if which == 'from' then return 'to' end

 return 'from'

end

if finalize then

 local winner = ''

 local loser = ''

 local tied = false

 local reason = ''

 local delta = 0

 local from_status = result_status(from_result)

 local to_status = result_status(to_result)

 if have_from and have_to then

 if from_status == 'finish' and to_status == 'finish' then

 local from_ms = tonumber(from_result.elapsed_ms) or 0

 local to_ms = tonumber(to_result.elapsed_ms) or 0

 delta = math.abs(from_ms - to_ms)

 if delta <= tie_ms then

 tied = true

 reason = 'tie'

 elseif from_ms < to_ms then

 winner, loser, reason = player_for('from'), player_for('to'), 'faster_time'

 else

 winner, loser, reason = player_for('to'), player_for('from'), 'faster_time'

 end

 elseif from_status == 'finish' then

 winner, loser, reason = player_for('from'), player_for('to'), to_status

 elseif to_status == 'finish' then

 winner, loser, reason = player_for('to'), player_for('from'), from_status

 elseif from_status == 'false_start' and to_status ~= 'false_start' then

 winner, loser, reason = player_for('to'), player_for('from'), 'false_start'

 elseif to_status == 'false_start' and from_status ~= 'false_start' then

 winner, loser, reason = player_for('from'), player_for('to'), 'false_start'

 elseif from_status == 'false_start' and to_status == 'false_start' then

 tied, reason = true, 'double_false_start'

 else

 tied, reason = true, 'double_dnf'

 end

 else

 local present_actor = have_from and 'from' or 'to'

 local present = have_from and from_result or to_result

 local present_status = result_status(present)

 if present_status == 'finish' then

 winner, loser, reason = player_for(present_actor), player_for(other(present_actor)), 'opponent_timeout'

 elseif present_status == 'false_start' then

 winner, loser, reason = player_for(other(present_actor)), player_for(present_actor), 'false_start'

 else

 winner, loser, reason = player_for(other(present_actor)), player_for(present_actor), 'dnf'

 end

 end

 challenge.status = 'completed'

 challenge.completed_at = now_s

 challenge.terminal_at = now_s

 challenge.winner_player_id = winner

 challenge.loser_player_id = loser

 challenge.result_tie = tied

 challenge.result_reason = reason

 challenge.result_delta_ms = delta

 challenge.result_elapsed_ms = 0

 if winner ~= '' then

 if winner == tostring(challenge.from_player_id or '') and from_result then

 challenge.result_elapsed_ms = tonumber(from_result.elapsed_ms) or 0

 elseif winner == tostring(challenge.to_player_id or '') and to_result then

 challenge.result_elapsed_ms = tonumber(to_result.elapsed_ms) or 0

 end

 end

end

local encoded = cjson.encode(challenge)

redis.call('SET', KEYS[1], encoded, 'EX', ttl_s)

if challenge.status == 'completed' then

 redis.call('DEL', KEYS[2])

 redis.call('DEL', KEYS[3])

end

return { encoded, duplicate == 1 and 'duplicate' or (challenge.status == 'completed' and 'completed' or 'waiting'), challenge.status == 'completed' and 1 or 0 }

`;

function assertDependency(name, value) {

    if (typeof value !== "function") {

        throw new TypeError(`installLiveRaceSyncRoute requires ${name}().`);

    }

}

function actorForChallenge(challenge, playerId) {

    if (challenge?.from_player_id === playerId) return "from";

    if (challenge?.to_player_id === playerId) return "to";

    return "";

}

function liveRaceUnavailable(config, serviceUnavailable) {

    return serviceUnavailable(config)

        || config.features.challenges !== true

        || config.features.live_race !== true

        || config.features.live_race_sync !== true;

}

export function installLiveRaceSyncRoute(app, requireLinkedIdentity, dependencies) {

    if (!app || typeof app.post !== "function" || typeof app.get !== "function") {

        throw new TypeError("installLiveRaceSyncRoute requires an Express app.");

    }

    assertDependency("requireLinkedIdentity", requireLinkedIdentity);

    const {

        getOnlineConfig,

        serviceUnavailable,

        onlineUnavailableResponse,

        getChallengeRecord,

        challengeTtlRemaining,

        challengeKey,

        challengePairKey,

        upstashCommand,

        cleanChallengeType,

        publicChallenge,

        resetChallengePollGuard,

        noStore,

        nowUnixSeconds

    } = dependencies || {};

    for (const [name, value] of Object.entries({

        getOnlineConfig,

        serviceUnavailable,

        onlineUnavailableResponse,

        getChallengeRecord,

        challengeTtlRemaining,

        challengeKey,

        challengePairKey,

        upstashCommand,

        cleanChallengeType,

        publicChallenge,

        resetChallengePollGuard,

        noStore,

        nowUnixSeconds

    })) {

        assertDependency(name, value);

    }

    app.post(

        "/challenges/:id/live-race-sync",

        requireLinkedIdentity,

        async (req, res) => {

            noStore(res);

            const requestServerTimeMs = Date.now();

            try {

                const config = req.mdpOnlineConfig || await getOnlineConfig();

                if (liveRaceUnavailable(config, serviceUnavailable)) {

                    return onlineUnavailableResponse(res, config, "Live Race synchronization");

                }

                const challenge = await getChallengeRecord(req.params.id);

                const playerId = req.mdpIdentity.acGuid;

                const nowSeconds = nowUnixSeconds();

                if (!challenge || Number(challenge.expires_at || 0) <= nowSeconds) {

                    return res.status(404).json({ success: false, error: "Challenge expired or not found." });

                }

                if (cleanChallengeType(challenge.type) !== "live_race") {

                    return res.status(400).json({ success: false, error: "Live Race synchronization is only available for Live Race challenges." });

                }

                if (challenge.status !== "accepted") {

                    return res.status(409).json({ success: false, error: "Live Race challenge is not active." });

                }

                const actor = actorForChallenge(challenge, playerId);

                if (!actor) {

                    return res.status(403).json({ success: false, error: "Only a Live Race participant can synchronize this start." });

                }

                const ready = req.body?.ready === true;

                const liveRaceConfig = config.challenges.live_race;

                const startLeadMs = challenge.race_type === "roll"

                    ? Number(liveRaceConfig.roll_start_lead_ms || 3000)

                    : Number(liveRaceConfig.drag_start_lead_ms || liveRaceConfig.start_lead_ms || 6500);

                const ttlMs = Math.max(1000, challengeTtlRemaining(challenge, nowSeconds) * 1000);

                const raw = await upstashCommand(

                    "EVAL",

                    LIVE_RACE_SYNC_SCRIPT,

                    1,

                    liveRaceSyncKey(challenge.id),

                    actor,

                    ready ? 1 : 0,

                    requestServerTimeMs,

                    liveRaceConfig.ready_stale_ms,

                    startLeadMs,

                    ttlMs

                );

                if (!Array.isArray(raw) || raw.length < 6) {

                    throw new Error("Live Race synchronization returned an invalid response.");

                }

                const fromReady = Number(raw[0]) === 1;

                const toReady = Number(raw[1]) === 1;

                const startAtMs = Math.max(0, Number(raw[2]) || 0);

                const generation = Math.max(0, Number(raw[3]) || 0);

                const responseServerTimeMs = Date.now();

                return res.status(200).json({

                    success: true,

                    request_server_time_ms: requestServerTimeMs,

                    response_server_time_ms: responseServerTimeMs,

                    server_time_ms: responseServerTimeMs,

                    ready: actor === "from" ? fromReady : toReady,

                    peer_ready: actor === "from" ? toReady : fromReady,

                    both_ready: fromReady && toReady,

                    start_at_ms: startAtMs,

                    generation,

                    countdown_seconds: Math.ceil(startLeadMs / 1000)

                });

            } catch (error) {

                console.error("[LIVE RACE] Synchronization failed:", error.response?.status || error.message);

                return res.status(503).json({ success: false, error: "Live Race start synchronization is temporarily unavailable." });

            }

        }

    );

    async function runResultTransaction(req, res, submitting) {

        noStore(res);

        try {

            const config = req.mdpOnlineConfig || await getOnlineConfig();

            if (liveRaceUnavailable(config, serviceUnavailable)) {

                return onlineUnavailableResponse(res, config, "Live Race results");

            }

            const challenge = await getChallengeRecord(req.params.id);

            const playerId = req.mdpIdentity.acGuid;

            const nowSeconds = nowUnixSeconds();

            if (!challenge || Number(challenge.expires_at || 0) <= nowSeconds) {

                return res.status(404).json({ success: false, error: "Challenge expired or not found." });

            }

            if (cleanChallengeType(challenge.type) !== "live_race") {

                return res.status(400).json({ success: false, error: "Live Race results are only available for Live Race challenges." });

            }

            const actor = actorForChallenge(challenge, playerId);

            if (!actor) {

                return res.status(403).json({ success: false, error: "Only a Live Race participant can access this result." });

            }

            if (challenge.status === "completed") {

                return res.status(200).json({ success: true, finalized: true, waiting: false, challenge: publicChallenge(challenge), server_time_ms: Date.now() });

            }

            if (challenge.status !== "accepted") {

                return res.status(409).json({ success: false, error: "Live Race challenge is not active." });

            }

            let resultJson = "";

            if (submitting) {

                const resultId = String(req.body?.result_id ?? "").trim().slice(0, 100);

                const status = String(req.body?.status ?? "").trim().toLowerCase();

                const elapsedMs = Math.round(Number(req.body?.elapsed_ms) || 0);

                const reactionMs = Math.max(0, Math.round(Number(req.body?.reaction_ms) || 0));

                const reason = String(req.body?.reason ?? "").trim().toLowerCase().slice(0, 80);

                const finishType = String(req.body?.finish_type ?? "").trim().toLowerCase();

                const finishValue = Number(req.body?.finish_value);

                const dragModeIndex = Math.round(Number(req.body?.drag_mode_index) || 0);

                const allowedStatuses = new Set(["finish", "false_start", "dnf"]);

                const expectedFinishType = String(challenge.finish_type || "").toLowerCase();

                const expectedFinishValue = Number(challenge.finish_value) || 0;

                const finishMatches = finishType === expectedFinishType

                    && Number.isFinite(finishValue)

                    && Math.abs(finishValue - expectedFinishValue) <= 0.01;

                const modeMatches = challenge.race_type !== "drag"

                    || dragModeIndex === Number(challenge.drag_mode_index);

                const statusMatchesRace = challenge.race_type !== "roll" || status !== "false_start";

                if (!resultId || !/^[A-Za-z0-9:_-]{8,100}$/.test(resultId)

                    || !allowedStatuses.has(status)

                    || !finishMatches

                    || !modeMatches

                    || !statusMatchesRace

                    || (status === "finish" && (elapsedMs < 1 || elapsedMs > Number(challenge.duration_seconds || 300) * 1000 + 10000))) {

                    return res.status(400).json({ success: false, error: "Completed Live Race result data is invalid." });

                }

                resultJson = JSON.stringify({

                    result_id: resultId,

                    status,

                    elapsed_ms: status === "finish" ? elapsedMs : 0,

                    reaction_ms: reactionMs,

                    reason: reason || status,

                    finish_type: expectedFinishType,

                    finish_value: expectedFinishValue,

                    drag_mode_index: Number(challenge.drag_mode_index) || 0,

                    submitted_at_ms: Date.now()

                });

            }

            const liveConfig = config.challenges.live_race;

            const nowMs = Date.now();

            const raw = await upstashCommand(

                "EVAL",

                LIVE_RACE_RESULT_SCRIPT,

                3,

                challengeKey(challenge.id),

                challengePairKey(challenge.from_player_id, challenge.to_player_id),

                liveRaceSyncKey(challenge.id),

                submitting ? actor : "",

                resultJson,

                nowSeconds,

                nowMs,

                Math.max(5000, Number(liveConfig.result_timeout_seconds || 45) * 1000),

                Math.max(0, Number(liveConfig.tie_window_ms || 1)),

                challengeTtlRemaining(challenge, nowSeconds)

            );

            if (!Array.isArray(raw) || !raw[0]) {

                throw new Error("Live Race result transaction returned an invalid response.");

            }

            if (raw[1] === "conflict") {

                return res.status(409).json({ success: false, error: "This participant already submitted a different Live Race result." });

            }

            const stored = JSON.parse(raw[0]);

            const finalized = Number(raw[2]) === 1 || stored.status === "completed";

            if (finalized) {

                resetChallengePollGuard(challenge.from_player_id);

                resetChallengePollGuard(challenge.to_player_id);

            }

            return res.status(200).json({

                success: true,

                duplicate: raw[1] === "duplicate",

                finalized,

                waiting: !finalized,

                result_deadline_at_ms: Number(stored.result_deadline_at_ms) || 0,

                server_time_ms: Date.now(),

                challenge: publicChallenge(stored)

            });

        } catch (error) {

            console.error("[LIVE RACE] Result transaction failed:", error.response?.status || error.message);

            return res.status(503).json({ success: false, error: "Live Race results are temporarily unavailable." });

        }

    }

    app.post(

        "/challenges/:id/live-race-result",

        requireLinkedIdentity,

        (req, res) => runResultTransaction(req, res, true)

    );

    app.get(

        "/challenges/:id/live-race-result",

        requireLinkedIdentity,

        (req, res) => runResultTransaction(req, res, false)

    );

}
