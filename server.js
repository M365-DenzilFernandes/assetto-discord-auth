import { installEvoAuthRoutes, verifyEvoRunSession } from "./evo-auth.mjs";
import express from "express";
import axios from "axios";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import { Transform } from "node:stream";
import {
    installLiveRaceSyncRoute,
    liveRaceSyncKey
} from "./live-race-sync.mjs";
const app = express();
// Render terminates TLS before forwarding requests to this process. Trust one
// proxy hop so security checks see the original HTTPS scheme.
app.set("trust proxy", 1);
const RUN_MAX_BODY_KB = Math.max(8, Math.min(64, Number(process.env.RUN_MAX_BODY_KB) || 32));
const RELEASE_HISTORY_MAX_BODY_KB = Math.max(
    64,
    Math.min(512, Number(process.env.RELEASE_HISTORY_MAX_BODY_KB) || 256)
);
// Release history can be larger than normal API payloads. Apply the larger
// parser only to its trusted sync route, leaving every existing route's body
// limit unchanged.
app.use(
    "/updates/history/sync",
    express.json({ limit: `${RELEASE_HISTORY_MAX_BODY_KB}kb` })
);
app.use(express.json({ limit: `${RUN_MAX_BODY_KB}kb` }));

// Allow public browser access to Service Control Center endpoints.
app.use(['/health', '/config', '/features/config', '/features/baseline', '/features/registry'], (req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    next();
});
// =========================================================
// Environment configuration
// =========================================================
const CLIENT_ID = process.env.CLIENT_ID;
const CLIENT_SECRET = process.env.CLIENT_SECRET;
const REDIRECT_URI = process.env.REDIRECT_URI;
// Steam uses OpenID 2.0 and does not require a Steam Web API key. Keep its
// callback separate from Discord OAuth while reusing this Render service.
const STEAM_OPENID_URL = "https://steamcommunity.com/openid/login";
const STEAM_REDIRECT_URI = String(
    process.env.STEAM_REDIRECT_URI
    || (() => {
        try { return new URL("/steam/callback", REDIRECT_URI).toString(); }
        catch { return "https://assetto-discord-auth.onrender.com/steam/callback"; }
    })()
).trim();
const STEAM_AUTH_STATE_PREFIX = "mydragypro:steam-auth-state:";
const STEAM_AUTH_STATE_TTL_SECONDS = Math.max(300, Math.min(900,
    Number(process.env.STEAM_AUTH_STATE_TTL_SECONDS) || 600));
const SPONSOR_REQUEST_WEBHOOK_URL =
    process.env.SPONSOR_REQUEST_WEBHOOK_URL;
const UPSTASH_REDIS_REST_URL =
    process.env.UPSTASH_REDIS_REST_URL;
const UPSTASH_REDIS_REST_TOKEN =
    process.env.UPSTASH_REDIS_REST_TOKEN;
const DISCORD_DASHBOARD_SECRET =
    process.env.DISCORD_DASHBOARD_SECRET;
// Stage A dashboard administration uses the existing Discord OAuth app, but a
// dedicated redirect keeps it isolated from the Assetto Corsa and updater flow.
const MYDRAGYPRO_ADMIN_DISCORD_ID = String(
    process.env.MYDRAGYPRO_ADMIN_DISCORD_ID || ""
).trim();
// Optional, independent Steam administrator login. Never infer this ID from
// linked leaderboard accounts; it must be explicitly configured on Render.
const ADMIN_STEAM_ID = String(process.env.ADMIN_STEAM_ID || "").trim();
const ADMIN_REDIRECT_URI = String(
    process.env.MYDRAGYPRO_ADMIN_REDIRECT_URI
    || "https://runs.mydragypro.com/admin/auth/callback"
).trim();
const ADMIN_AUTH_STATE_PREFIX = "mydragypro:admin-auth-state:";
const ADMIN_STEAM_AUTH_STATE_PREFIX = "mydragypro:admin-steam-auth-state:";
const ADMIN_STEAM_STATE_COOKIE = "__Secure-mdp_admin_steam_state";
const ADMIN_STEAM_REDIRECT_URI = String(
    process.env.ADMIN_STEAM_REDIRECT_URI
    || (() => {
        try { return new URL("/admin/steam/callback", ADMIN_REDIRECT_URI).toString(); }
        catch { return ""; }
    })()
).trim();
const ADMIN_SESSION_PREFIX = "mydragypro:admin-session:";
const ADMIN_AUTH_STATE_TTL_SECONDS = Math.max(300, Math.min(900,
    Number(process.env.ADMIN_AUTH_STATE_TTL_SECONDS) || 600));
const ADMIN_SESSION_TTL_SECONDS = Math.max(900, Math.min(86400,
    Number(process.env.ADMIN_SESSION_TTL_SECONDS) || 14400));
const ADMIN_SESSION_COOKIE = "__Secure-mdp_admin_session";
// Bound each bulk request so an accidental or forged payload cannot monopolize
// the Render worker. The dashboard transparently chunks larger selections.
const ADMIN_BULK_DELETE_MAX = 100;
// Update metadata is written by the existing Discord bot and stored server-side.
// Discord attachment URLs never leave Render: Stage 2 authorizes a short-lived
// session and proxies only a verified, entitlement-appropriate ZIP.
const UPDATE_RELEASE_KEY = "mydragypro:updates:release-metadata";
const UPDATE_RELEASE_HISTORY_KEY = "mydragypro:updates:release-history";
const UPDATE_RELEASE_HISTORY_SCHEMA_VERSION = 1;
const UPDATE_RELEASE_HISTORY_MAX_BYTES = RELEASE_HISTORY_MAX_BODY_KB * 1024;
const UPDATE_AUTH_STATE_PREFIX = "mydragypro:updates:auth-state:";
const UPDATE_SESSION_PREFIX = "mydragypro:updates:session:";
const UPDATE_AUTH_TTL_SECONDS = Math.max(300, Math.min(900,
    Number(process.env.UPDATE_AUTH_TTL_SECONDS) || 600));
const UPDATE_SESSION_TTL_SECONDS = Math.max(300, Math.min(3600,
    Number(process.env.UPDATE_SESSION_TTL_SECONDS) || 900));
// Full packages contain the Whisper runtime and models and can approach 1 GB.
// Keep a hard ceiling, but stream packages through temporary disk instead of
// retaining the complete archive in Render's memory.
const UPDATE_PACKAGE_MAX_BYTES = Math.max(1024 * 1024, Math.min(
    4 * 1024 * 1024 * 1024,
    Number(process.env.UPDATE_PACKAGE_MAX_BYTES) || 2 * 1024 * 1024 * 1024
));
const UPDATE_DOWNLOAD_TIMEOUT_MS = Math.max(120000, Math.min(
    60 * 60 * 1000,
    Number(process.env.UPDATE_DOWNLOAD_TIMEOUT_MS) || 30 * 60 * 1000
));
const UPDATE_MAX_CONCURRENT_DOWNLOADS = Math.max(1, Math.min(
    4,
    Number(process.env.UPDATE_MAX_CONCURRENT_DOWNLOADS) || 2
));
const UPDATE_TEMP_DIR = process.env.UPDATE_TEMP_DIR || os.tmpdir();
let activeUpdateDownloads = 0;
const PROSUBSCRIBER_DISCORD_URL =
    process.env.PROSUBSCRIBER_DISCORD_URL || "";
const UPDATE_ENTITLEMENT_CACHE_MS = Math.max(
    60 * 1000,
    Math.min(
        30 * 60 * 1000,
        Number(process.env.UPDATE_ENTITLEMENT_CACHE_MS) || 5 * 60 * 1000
    )
);
let updateEntitlementCache = {
    entries: new Map(),
    loadedAtMs: 0,
    source: "not_loaded"
};
// Remote operational configuration is edited manually in the Upstash Data
// Browser. The server validates it, caches it, and exposes only the client-safe
// subset through GET /config.
const ONLINE_CONFIG_KEY = "mydragypro:config:online";
const ONLINE_CONFIG_SERVER_CACHE_MS = 5 * 60 * 1000;
const DEFAULT_ONLINE_CONFIG = Object.freeze({
    version: 2,
    network: {
        config_refresh_seconds: 300,
        presence_heartbeat_seconds: 45,
        presence_ttl_seconds: 90,
        players_refresh_seconds: 45,
        beat_my_time_idle_refresh_seconds: 45,
        beat_my_time_active_refresh_seconds: 8,
        touge_idle_refresh_seconds: 45,
        touge_active_refresh_seconds: 8,
        touge_sync_refresh_seconds: 1,
        live_race_idle_refresh_seconds: 45,
        live_race_active_refresh_seconds: 8,
        live_race_sync_refresh_seconds: 1,
        live_race_result_refresh_seconds: 1,
        retry_seconds: 10,
        refresh_offset_seconds: 3
    },
    features: {
        online_presence: true,
        players: true,
        challenges: true,
        beat_my_time: true,
        touge: true,
        touge_sync: true,
        live_race: true,
        live_race_sync: true
    },
    limits: {
        max_visible_players: 100,
        max_challenges_per_list: 100,
        player_poll_min_seconds: 40,
        beat_my_time_poll_min_seconds: 8,
        touge_poll_min_seconds: 8,
        live_race_poll_min_seconds: 8
    },
    challenges: {
        ttl_seconds: 7200,
        beat_my_time: { pending_timeout_seconds: 300 },
        touge: {
            pending_timeout_seconds: 300,
            opponent_missing_timeout_seconds: 15,
            staging_timeout_seconds: 300,
            ready_stale_ms: 2500,
            start_lead_ms: 4000,
            duration_seconds: 180
        },
        live_race: {
            pending_timeout_seconds: 300,
            opponent_missing_timeout_seconds: 15,
            staging_timeout_seconds: 300,
            ready_stale_ms: 3000,
            start_lead_ms: 6500,
            drag_start_lead_ms: 6500,
            roll_start_lead_ms: 3000,
            sync_timeout_seconds: 20,
            result_timeout_seconds: 45,
            tie_window_ms: 1,
            duration_seconds: 300,
            drag_approach_m: 20,
            hard_reject_m: 60,
            drag_max_speed_kmh: 3,
            longitudinal_drag_m: 0.75,
            lateral_min_m: 2,
            lateral_max_m: 12,
            heading_tolerance_deg: 20,
            stable_seconds: 0.5,
            roll_min_speed_kmh: 50,
            roll_max_speed_kmh: 120,
            roll_speed_delta_kmh: 10,
            roll_formation_seconds: 4,
            roll_progress_drain_per_second: 0.5,
            roll_direct_m: 15,
            roll_longitudinal_m: 6,
            roll_lateral_max_m: 12,
            roll_heading_tolerance_deg: 15,
            roll_countdown_direct_m: 18,
            roll_countdown_longitudinal_m: 8,
            roll_countdown_lateral_max_m: 14,
            roll_countdown_heading_tolerance_deg: 20
        }
    },
    touge_rules: {
        beginner: { gap_limit_m: 300, grace_seconds: 4 },
        intermediate: { gap_limit_m: 200, grace_seconds: 3 },
        pro: { gap_limit_m: 100, grace_seconds: 2 },
        extreme: { gap_limit_m: 75, grace_seconds: 1.5 }
    },
    client: {
        minimum_online_version: "3.0.30",
        recommended_version: "3.0.50"
    },
    service: {
        online_enabled: true,
        maintenance: false,
        maintenance_message: ""
    },
    experience: {
        challenge_notification_seconds: 8,
        results_retention_seconds: 7200,
        show_offline_banner: true,
        show_update_notice: true
    },
    // announcements is authoritative for new clients. announcement is retained
    // as a compatibility mirror for older MyDragyPro builds.
    announcements: [],
    announcement: {
        enabled: false,
        id: "",
        severity: "info",
        message: ""
    }
});
let onlineConfigCache = {
    config: DEFAULT_ONLINE_CONFIG,
    loadedAtMs: 0,
    source: "defaults",
    lastError: ""
};
// Short-lived process cache.
//
// Upstash Redis is the durable source of truth.
// This object only avoids repeated Redis reads while the
// current Render process remains alive.
const authenticatedUsers = {};
// Redis key namespace.
const DISCORD_LINK_KEY_PREFIX =
    "mydragypro:oauth:";
// Option B hybrid identity records are additive. Existing Discord-link keys
// remain authoritative for entitlements and are migrated lazily into this
// verified leaderboard identity graph.
const IDENTITY_ACCOUNT_KEY_PREFIX = "mydragypro:identity:account:";
const IDENTITY_AC_KEY_PREFIX = "mydragypro:identity:ac:";
const IDENTITY_DISCORD_KEY_PREFIX = "mydragypro:identity:discord:";
const IDENTITY_STEAM_KEY_PREFIX = "mydragypro:identity:steam:";
const PRESENCE_KEY_PREFIX =
    "mydragypro:presence:";
const PRESENCE_INDEX_KEY =
    "mydragypro:presence:index";
// Durable application-open activity is intentionally separate from transient
// online presence and completed-run storage. One latest record is retained for
// each exact driver digest, including unlinked Guest identities.
const APP_ACTIVITY_KEY_PREFIX =
    "mydragypro:activity:";
const APP_ACTIVITY_INDEX_KEY =
    "mydragypro:activity:index";
// Beat My Time challenge records are short-lived coordination messages. Run
// timing remains entirely client-side; only completed, validated result data is
// submitted here.
const CHALLENGE_KEY_PREFIX =
    "mydragypro:challenge:";
const CHALLENGE_INDEX_KEY =
    "mydragypro:challenge:index";
const CHALLENGE_INBOX_PREFIX =
    "mydragypro:challenge-inbox:";
const CHALLENGE_OUTBOX_PREFIX =
    "mydragypro:challenge-outbox:";
const CHALLENGE_PAIR_PREFIX =
    "mydragypro:challenge-pair:";
const TOUGE_SYNC_KEY_PREFIX =
    "mydragypro:touge-sync:";
const challengePolls = new Map();
const playerPolls = new Map();
function allowChallengePoll(acGuid, challengeType = "all") {
    const playerId = normalizeAcGuid(acGuid);
    const type = cleanChallengeType(challengeType) || "all";
    const pollKey = `${playerId}:${type}`;
    const now = Date.now();
    // Live head-to-head modes need faster acceptance discovery. Beat My Time
    // keeps the original guard.
    const limits = getCachedOnlineConfig().limits;
    const minimumSeconds = type === "touge"
        ? limits.touge_poll_min_seconds
        : type === "live_race"
            ? limits.live_race_poll_min_seconds
            : limits.beat_my_time_poll_min_seconds;
    const minimumMs = minimumSeconds * 1000;
    const previous = Number(challengePolls.get(pollKey)) || 0;
    const waitMs = minimumMs - (now - previous);
    if (waitMs > 0) {
        return {
            allowed: false,
            retryAfter: Math.max(1, Math.ceil(waitMs / 1000))
        };
    }
    challengePolls.set(pollKey, now);
    // Bound stale process memory without timers or Redis operations.
    if (challengePolls.size > 10000) {
        const staleBefore =
            now - (
                Math.max(
                    limits.beat_my_time_poll_min_seconds,
                    limits.touge_poll_min_seconds,
                    limits.live_race_poll_min_seconds
                ) * 1000 * 3
            );
        for (const [key, timestamp] of challengePolls) {
            if (Number(timestamp) < staleBefore) challengePolls.delete(key);
        }
    }
    return { allowed: true, retryAfter: 0 };
}
function resetChallengePollGuard(acGuid) {
    const playerId = normalizeAcGuid(acGuid);
    challengePolls.delete(`${playerId}:all`);
    challengePolls.delete(`${playerId}:beat_my_time`);
    challengePolls.delete(`${playerId}:touge`);
    challengePolls.delete(`${playerId}:live_race`);
}
function allowPlayerPoll(acGuid) {
    const playerId = normalizeAcGuid(acGuid);
    const now = Date.now();
    const previous = Number(playerPolls.get(playerId)) || 0;
    const minimumMs = getCachedOnlineConfig().limits.player_poll_min_seconds * 1000;
    const waitMs = minimumMs - (now - previous);
    if (waitMs > 0) {
        return {
            allowed: false,
            retryAfter: Math.max(1, Math.ceil(waitMs / 1000))
        };
    }
    playerPolls.set(playerId, now);
    // Opportunistic cleanup keeps the map bounded without timers or Redis work.
    if (playerPolls.size > 10000) {
        const staleBefore = now - (minimumMs * 3);
        for (const [key, timestamp] of playerPolls) {
            if (Number(timestamp) < staleBefore) playerPolls.delete(key);
        }
    }
    return { allowed: true, retryAfter: 0 };
}
// =========================================================
// General helpers
// =========================================================
function cleanText(value, maxLength = 200) {
    if (value === undefined || value === null) {
        return "";
    }
    return String(value)
        .replace(/@everyone/gi, "@ everyone")
        .replace(/@here/gi, "@ here")
        .replace(/[<>]/g, "")
        .trim()
        .slice(0, maxLength);
}
function normalizeAcGuid(value) {
    return cleanText(value, 100);
}
function redisKeyForAcGuid(acGuid) {
    return `${DISCORD_LINK_KEY_PREFIX}${acGuid}`;
}
function appActivityKeyForDigest(digest) {
    return `${APP_ACTIVITY_KEY_PREFIX}${digest}`;
}
function assertUpstashConfigured() {
    if (
        !UPSTASH_REDIS_REST_URL ||
        !UPSTASH_REDIS_REST_TOKEN
    ) {
        throw new Error(
            "Upstash Redis environment variables are not configured."
        );
    }
}
function upstashHeaders() {
    return {
        Authorization:
            `Bearer ${UPSTASH_REDIS_REST_TOKEN}`,
        "Content-Type": "text/plain"
    };
}
function upstashJsonHeaders() {
    return {
        Authorization:
            `Bearer ${UPSTASH_REDIS_REST_TOKEN}`,
        "Content-Type": "application/json"
    };
}
function upstashBaseUrl() {
    return String(UPSTASH_REDIS_REST_URL || "")
        .replace(/\/+$/, "");
}
// Upstash pipelines keep a heartbeat to one HTTPS round trip even though it
// updates both the expiring record and the sorted-set index.
async function upstashPipeline(commands) {
    assertUpstashConfigured();
    if (!Array.isArray(commands) || commands.length === 0) {
        return [];
    }
    const response = await axios.post(
        `${upstashBaseUrl()}/pipeline`,
        commands,
        {
            headers: upstashJsonHeaders(),
            timeout: 10000
        }
    );
    if (!Array.isArray(response.data)) {
        throw new Error(
            "Upstash pipeline returned an invalid response."
        );
    }
    return response.data.map((item, index) => {
        if (item?.error) {
            throw new Error(
                `Upstash pipeline command ${index + 1} failed: ${item.error}`
            );
        }
        return item?.result;
    });
}
async function upstashCommand(command, ...args) {
    const results = await upstashPipeline([
        [command, ...args]
    ]);
    return results[0];
}

// =========================================================
// Shared Discord OAuth protection. Upstash coordinates all OAuth flows and
// all Render instances; a local deadline also guards requests while the shared
// cooldown is being written. No automatic retry: authorization codes are
// single-use, and replaying a blocked token exchange makes 1015 worse.
// =========================================================
const DISCORD_OAUTH_COOLDOWN_KEY = "mydragypro:discord:oauth:cooldown";
const DISCORD_OAUTH_STRIKES_KEY = "mydragypro:discord:oauth:strikes";
const DISCORD_OAUTH_CLAIM_PREFIX = "mydragypro:discord:oauth:code:";
const DISCORD_OAUTH_USER_AGENT = "MyDragyPro-OAuth/1.0";
const DISCORD_OAUTH_MAX_COOLDOWN_SECONDS = 1800;
let localDiscordOAuthCooldownUntil = 0;
const DISCORD_OAUTH_COOLDOWN_LUA = String.raw`
local attempts = math.min(6, (tonumber(redis.call('GET', KEYS[2])) or 0) + 1)
local duration = math.min(1800, math.max(tonumber(ARGV[1]), 30 * (2 ^ (attempts - 1))))
local remaining = redis.call('TTL', KEYS[1])
if remaining > duration then duration = remaining end
redis.call('SET', KEYS[1], '1', 'EX', duration)
redis.call('SET', KEYS[2], tostring(attempts), 'EX', 3600)
return duration
`;
const UPDATE_OAUTH_CLAIM_LUA = String.raw`
local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
local record = cjson.decode(raw)
if record.status ~= 'pending' then return 0 end
record.status = 'processing'
redis.call('SET', KEYS[1], cjson.encode(record), 'KEEPTTL')
return 1
`;
const UPDATE_OAUTH_FINISH_LUA = String.raw`
local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
local record = cjson.decode(raw)
if record.status ~= 'processing' then return 0 end
record.status = ARGV[1]
if ARGV[1] == 'complete' then
  record.discord_id = ARGV[2]
  record.completed_at = ARGV[3]
else
  record.retry_after_seconds = tonumber(ARGV[4]) or 0
end
redis.call('SET', KEYS[1], cjson.encode(record), 'KEEPTTL')
return 1
`;
function boundedOAuthRetryAfter(value) {
    if (value == null || value === "") return 0;
    const numeric = Number(value);
    const seconds = Number.isFinite(numeric) ? numeric : (Date.parse(String(value)) - Date.now()) / 1000;
    return Number.isFinite(seconds) && seconds > 0
        ? Math.min(DISCORD_OAUTH_MAX_COOLDOWN_SECONDS, Math.ceil(seconds)) : 0;
}
function oauthErrorSummary(error, stage) {
    const response = error?.response;
    const data = response?.data && typeof response.data === "object" ? response.data : {};
    const status = Number(response?.status) || 0;
    const cloudflare1015 = Number(data.error_code) === 1015
        || /(?:error\s*)?1015/i.test(String(data.title || ""))
        || /error-1015/i.test(String(data.type || ""));
    const headers = response?.headers || {};
    const getHeader = (name) => typeof headers.get === "function"
        ? headers.get(name) : headers[name] ?? headers[name.toLowerCase()];
    const retryAfter = Math.max(
        boundedOAuthRetryAfter(getHeader("retry-after")),
        boundedOAuthRetryAfter(data.retry_after)
    );
    const rayValue = String(getHeader("cf-ray") || data.ray_id || data.instance || "");
    const errorCode = Number(data.error_code);
    return {
        stage,
        operation: ["token", "profile"].includes(error?.oauthOperation) ? error.oauthOperation : "other",
        status, cloudflare1015,
        rateLimited: status === 429 || cloudflare1015,
        retryAfter,
        // Only log a syntactically plausible CF ray and a numeric error code.
        ray: /^[a-fA-F0-9]{8,32}(?:-[A-Z]{3})?$/.test(rayValue) ? rayValue : "",
        errorCode: Number.isInteger(errorCode) && errorCode >= 1000 && errorCode <= 9999 ? errorCode : null
    };
}
async function discordOAuthCooldownSeconds() {
    // Fail closed when Redis is unreachable, rather than sending another
    // Discord request without knowing whether a different instance is cooling.
    const local = Math.max(0, Math.ceil((localDiscordOAuthCooldownUntil - Date.now()) / 1000));
    const ttl = Number(await upstashCommand("PTTL", DISCORD_OAUTH_COOLDOWN_KEY));
    return Math.max(local, Number.isFinite(ttl) && ttl > 0 ? Math.ceil(ttl / 1000) : 0);
}
async function rememberDiscordOAuthCooldown(retryAfter) {
    const requested = Math.max(30, boundedOAuthRetryAfter(retryAfter));
    localDiscordOAuthCooldownUntil = Math.max(localDiscordOAuthCooldownUntil, Date.now() + requested * 1000);
    try {
        const seconds = Number(await upstashCommand("EVAL", DISCORD_OAUTH_COOLDOWN_LUA,
            2, DISCORD_OAUTH_COOLDOWN_KEY, DISCORD_OAUTH_STRIKES_KEY, requested));
        const duration = Math.max(requested, Number.isFinite(seconds) ? seconds : 0);
        localDiscordOAuthCooldownUntil = Math.max(localDiscordOAuthCooldownUntil, Date.now() + duration * 1000);
        return duration;
    } catch {
        console.error("[OAUTH] Shared cooldown could not be written (Redis unavailable).");
        return requested;
    }
}
function oauthRateLimitResponse(res, seconds, render) {
    noStore(res);
    res.set("Retry-After", String(Math.max(1, seconds)));
    return render(Math.max(1, seconds));
}
async function oauthCooldownGate(res, render) {
    try {
        const seconds = await discordOAuthCooldownSeconds();
        if (seconds > 0) {
            oauthRateLimitResponse(res, seconds, render);
            return true;
        }
        return false;
    } catch {
        console.error("[OAUTH] Shared cooldown lookup unavailable; declining OAuth request.");
        noStore(res);
        res.status(503).send("Discord sign-in is temporarily unavailable. Please try later.");
        return true;
    }
}
async function respondToOAuthFailure(error, stage, res, render, normalStatus = 502) {
    const summary = oauthErrorSummary(error, stage);
    let seconds = 0;
    if (summary.rateLimited) seconds = await rememberDiscordOAuthCooldown(summary.retryAfter);
    // Never print error.response.data, token, code, state, Authorization,
    // cookies, request URL, or raw axios message. Cloudflare ray is safe.
    console.error("[OAUTH] Discord request failed:", JSON.stringify({ ...summary, cooldownSeconds: seconds }));
    if (seconds > 0) return oauthRateLimitResponse(res, seconds, render);
    return render(0, normalStatus);
}
const discordOAuthRequestHeaders = (accessToken = "") => ({
    "User-Agent": DISCORD_OAUTH_USER_AGENT,
    "Accept": "application/json",
    ...(accessToken
        ? { "Authorization": `Bearer ${accessToken}` }
        : { "Content-Type": "application/x-www-form-urlencoded" })
});
async function exchangeDiscordOAuthCode(code, redirectUri) {
    // Explicit allowlisted Discord URL and outbound headers, never browser
    // headers. Disallow redirect following to avoid forwarding secrets.
    let response;
    try {
        response = await axios.post("https://discord.com/api/oauth2/token",
            new URLSearchParams({ client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
                grant_type: "authorization_code", code, redirect_uri: redirectUri }),
            { headers: discordOAuthRequestHeaders(), timeout: 10000, maxRedirects: 0 });
    } catch (error) {
        error.oauthOperation = "token";
        throw error;
    }
    const accessToken = cleanText(response.data?.access_token, 500);
    if (!accessToken) throw new Error("Discord token response did not contain an access token.");
    return accessToken;
}
async function fetchDiscordOAuthProfile(accessToken) {
    try {
        return (await axios.get("https://discord.com/api/users/@me", {
            headers: discordOAuthRequestHeaders(accessToken), timeout: 10000, maxRedirects: 0
        })).data || {};
    } catch (error) {
        error.oauthOperation = "profile";
        throw error;
    }
}
async function claimDiscordOAuthCode(code) {
    // Codes are unique and short-lived. A second request must not exchange a
    // consumed authorization code, even if it has a different legacy CSP state.
    return String(await upstashCommand("SET", DISCORD_OAUTH_CLAIM_PREFIX + sha256Text(code),
        "1", "NX", "EX", 600)) === "OK";
}
async function claimUpdaterOAuthState(stateToken) {
    return Number(await upstashCommand("EVAL", UPDATE_OAUTH_CLAIM_LUA,
        1, updateAuthStateKey(stateToken))) === 1;
}
async function finishUpdaterOAuthState(stateToken, status, discordId = "", retryAfter = 0) {
    return Number(await upstashCommand("EVAL", UPDATE_OAUTH_FINISH_LUA, 1,
        updateAuthStateKey(stateToken), status, discordId,
        new Date().toISOString(), retryAfter)) === 1;
}

function clampNumber(value, fallback, minimum, maximum, integer = false) {
    const parsed = Number(value);
    let result = Number.isFinite(parsed) ? parsed : Number(fallback);
    result = Math.max(minimum, Math.min(maximum, result));
    return integer ? Math.round(result) : result;
}
function configBoolean(value, fallback) {
    return typeof value === "boolean" ? value : fallback === true;
}
function configText(value, fallback, maxLength) {
    return typeof value === "string"
        ? cleanText(value, maxLength)
        : cleanText(fallback, maxLength);
}
function versionText(value, fallback = "") {
    const version = configText(value, fallback, 30).replace(/^v/i, "");
    return /^\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.-]+)?$/.test(version)
        ? version
        : String(fallback || "").replace(/^v/i, "");
}

const ANNOUNCEMENT_MAX_ITEMS = 20;
const ANNOUNCEMENT_MAX_TITLE = 80;
const ANNOUNCEMENT_MAX_MESSAGE = 1000;
const ANNOUNCEMENT_ID_PATTERN = /^[A-Za-z0-9._:-]{1,80}$/;

function generatedAnnouncementId(existingIds = new Set()) {
    let id = "";
    do {
        const stamp = new Date().toISOString().replace(/[-:TZ.]/g, "").slice(0, 14);
        id = `ann-${stamp}-${crypto.randomBytes(5).toString("hex")}`;
    } while (existingIds.has(id));
    return id;
}
function normalizeAnnouncementList(input, { strict = false, generateIds = false, now = nowUnixSeconds() } = {}) {
    if (!Array.isArray(input)) {
        if (strict) throw new Error("Announcements must be an array.");
        return [];
    }
    if (input.length > ANNOUNCEMENT_MAX_ITEMS) {
        if (strict) throw new Error(`A maximum of ${ANNOUNCEMENT_MAX_ITEMS} announcements can be published.`);
        input = input.slice(0, ANNOUNCEMENT_MAX_ITEMS);
    }
    const normalized = [];
    const ids = new Set();
    for (let index = 0; index < input.length; index += 1) {
        const source = input[index];
        if (!source || typeof source !== "object" || Array.isArray(source)) {
            if (strict) throw new Error(`Announcement ${index + 1} is invalid.`);
            continue;
        }
        let id = cleanText(source.id, 80);
        if (!id && generateIds) id = generatedAnnouncementId(ids);
        if (!ANNOUNCEMENT_ID_PATTERN.test(id)) {
            if (strict) throw new Error(`Announcement ${index + 1} has an invalid ID.`);
            continue;
        }
        if (ids.has(id)) {
            if (strict) throw new Error(`Announcement ID ${id} is duplicated.`);
            continue;
        }
        const title = cleanText(source.title, ANNOUNCEMENT_MAX_TITLE);
        const message = cleanText(source.message, ANNOUNCEMENT_MAX_MESSAGE);
        if (strict && !title) throw new Error(`Announcement ${index + 1} requires a title.`);
        if (!message) {
            if (strict) throw new Error(`Announcement ${index + 1} requires a message.`);
            continue;
        }
        const requestedSeverity = String(source.severity || "info").toLowerCase();
        const severity = ["info", "warning", "critical"].includes(requestedSeverity)
            ? requestedSeverity : "info";
        ids.add(id);
        normalized.push({
            id,
            title: title || "MyDragyPro Announcement",
            severity,
            message,
            enabled: source.enabled !== false,
            published_at: Math.max(0, Math.floor(Number(source.published_at) || now)),
            updated_at: strict ? now : Math.max(0, Math.floor(Number(source.updated_at) || Number(source.published_at) || now))
        });
    }
    return normalized;
}
function legacyAnnouncementMirror(announcements) {
    const current = announcements.find((item) => item.enabled) || null;
    return current ? {
        enabled: true,
        id: current.id,
        severity: current.severity,
        message: current.message
    } : { enabled: false, id: "", severity: "info", message: "" };
}

function validateOnlineConfig(raw) {
    const source = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
    const defaults = DEFAULT_ONLINE_CONFIG;
    const network = source.network && typeof source.network === "object" ? source.network : {};
    const features = source.features && typeof source.features === "object" ? source.features : {};
    const limits = source.limits && typeof source.limits === "object" ? source.limits : {};
    const challenges = source.challenges && typeof source.challenges === "object" ? source.challenges : {};
    const beat = challenges.beat_my_time && typeof challenges.beat_my_time === "object"
        ? challenges.beat_my_time : {};
    const touge = challenges.touge && typeof challenges.touge === "object" ? challenges.touge : {};
    const liveRace = challenges.live_race && typeof challenges.live_race === "object"
        ? challenges.live_race : {};
    const rules = source.touge_rules && typeof source.touge_rules === "object" ? source.touge_rules : {};
    const client = source.client && typeof source.client === "object" ? source.client : {};
    const service = source.service && typeof source.service === "object" ? source.service : {};
    const experience = source.experience && typeof source.experience === "object" ? source.experience : {};
    const announcement = source.announcement && typeof source.announcement === "object"
        ? source.announcement : {};
    const announcements = normalizeAnnouncementList(source.announcements);

    const validated = {
        version: clampNumber(source.version, defaults.version, 1, 1000000, true),
        network: {
            config_refresh_seconds: clampNumber(network.config_refresh_seconds, defaults.network.config_refresh_seconds, 60, 1800, true),
            presence_heartbeat_seconds: clampNumber(network.presence_heartbeat_seconds, defaults.network.presence_heartbeat_seconds, 15, 300, true),
            presence_ttl_seconds: clampNumber(network.presence_ttl_seconds, defaults.network.presence_ttl_seconds, 30, 900, true),
            players_refresh_seconds: clampNumber(network.players_refresh_seconds, defaults.network.players_refresh_seconds, 15, 300, true),
            beat_my_time_idle_refresh_seconds: clampNumber(network.beat_my_time_idle_refresh_seconds, defaults.network.beat_my_time_idle_refresh_seconds, 15, 300, true),
            beat_my_time_active_refresh_seconds: clampNumber(network.beat_my_time_active_refresh_seconds, defaults.network.beat_my_time_active_refresh_seconds, 5, 60, true),
            touge_idle_refresh_seconds: clampNumber(network.touge_idle_refresh_seconds, defaults.network.touge_idle_refresh_seconds, 15, 300, true),
            touge_active_refresh_seconds: clampNumber(network.touge_active_refresh_seconds, defaults.network.touge_active_refresh_seconds, 5, 60, true),
            touge_sync_refresh_seconds: clampNumber(network.touge_sync_refresh_seconds, defaults.network.touge_sync_refresh_seconds, 0.5, 5),
            live_race_idle_refresh_seconds: clampNumber(network.live_race_idle_refresh_seconds, defaults.network.live_race_idle_refresh_seconds, 15, 300, true),
            live_race_active_refresh_seconds: clampNumber(network.live_race_active_refresh_seconds, defaults.network.live_race_active_refresh_seconds, 5, 60, true),
            live_race_sync_refresh_seconds: clampNumber(network.live_race_sync_refresh_seconds, defaults.network.live_race_sync_refresh_seconds, 0.5, 5),
            live_race_result_refresh_seconds: clampNumber(network.live_race_result_refresh_seconds, defaults.network.live_race_result_refresh_seconds, 0.5, 5),
            retry_seconds: clampNumber(network.retry_seconds, defaults.network.retry_seconds, 5, 120, true),
            refresh_offset_seconds: clampNumber(network.refresh_offset_seconds, defaults.network.refresh_offset_seconds, 0, 30, true)
        },
        features: {
            online_presence: configBoolean(features.online_presence, defaults.features.online_presence),
            players: configBoolean(features.players, defaults.features.players),
            challenges: configBoolean(features.challenges, defaults.features.challenges),
            beat_my_time: configBoolean(features.beat_my_time, defaults.features.beat_my_time),
            touge: configBoolean(features.touge, defaults.features.touge),
            touge_sync: configBoolean(features.touge_sync, defaults.features.touge_sync),
            live_race: configBoolean(features.live_race, defaults.features.live_race),
            live_race_sync: configBoolean(features.live_race_sync, defaults.features.live_race_sync)
        },
        limits: {
            max_visible_players: clampNumber(limits.max_visible_players, defaults.limits.max_visible_players, 1, 500, true),
            max_challenges_per_list: clampNumber(limits.max_challenges_per_list, defaults.limits.max_challenges_per_list, 1, 250, true),
            player_poll_min_seconds: clampNumber(limits.player_poll_min_seconds, defaults.limits.player_poll_min_seconds, 5, 300, true),
            beat_my_time_poll_min_seconds: clampNumber(limits.beat_my_time_poll_min_seconds, defaults.limits.beat_my_time_poll_min_seconds, 5, 300, true),
            touge_poll_min_seconds: clampNumber(limits.touge_poll_min_seconds, defaults.limits.touge_poll_min_seconds, 5, 60, true),
            live_race_poll_min_seconds: clampNumber(limits.live_race_poll_min_seconds, defaults.limits.live_race_poll_min_seconds, 5, 60, true)
        },
        challenges: {
            ttl_seconds: clampNumber(challenges.ttl_seconds, defaults.challenges.ttl_seconds, 300, 86400, true),
            beat_my_time: {
                pending_timeout_seconds: clampNumber(beat.pending_timeout_seconds, defaults.challenges.beat_my_time.pending_timeout_seconds, 30, 3600, true)
            },
            touge: {
                pending_timeout_seconds: clampNumber(touge.pending_timeout_seconds, defaults.challenges.touge.pending_timeout_seconds, 30, 3600, true),
                opponent_missing_timeout_seconds: clampNumber(touge.opponent_missing_timeout_seconds, defaults.challenges.touge.opponent_missing_timeout_seconds, 5, 120, true),
                staging_timeout_seconds: clampNumber(touge.staging_timeout_seconds, defaults.challenges.touge.staging_timeout_seconds, 30, 1800, true),
                ready_stale_ms: clampNumber(touge.ready_stale_ms, defaults.challenges.touge.ready_stale_ms, 1000, 10000, true),
                start_lead_ms: clampNumber(touge.start_lead_ms, defaults.challenges.touge.start_lead_ms, 2000, 10000, true),
                duration_seconds: clampNumber(touge.duration_seconds, defaults.challenges.touge.duration_seconds, 30, 900, true)
            },
            live_race: {
                pending_timeout_seconds: clampNumber(liveRace.pending_timeout_seconds, defaults.challenges.live_race.pending_timeout_seconds, 30, 3600, true),
                opponent_missing_timeout_seconds: clampNumber(liveRace.opponent_missing_timeout_seconds, defaults.challenges.live_race.opponent_missing_timeout_seconds, 5, 120, true),
                staging_timeout_seconds: clampNumber(liveRace.staging_timeout_seconds, defaults.challenges.live_race.staging_timeout_seconds, 30, 1800, true),
                ready_stale_ms: clampNumber(liveRace.ready_stale_ms, defaults.challenges.live_race.ready_stale_ms, 1000, 10000, true),
                start_lead_ms: clampNumber(liveRace.start_lead_ms, defaults.challenges.live_race.start_lead_ms, 2000, 15000, true),
                drag_start_lead_ms: clampNumber(liveRace.drag_start_lead_ms, defaults.challenges.live_race.drag_start_lead_ms, 3000, 10000, true),
                roll_start_lead_ms: clampNumber(liveRace.roll_start_lead_ms, defaults.challenges.live_race.roll_start_lead_ms, 2000, 6000, true),
                sync_timeout_seconds: clampNumber(liveRace.sync_timeout_seconds, defaults.challenges.live_race.sync_timeout_seconds, 5, 120, true),
                result_timeout_seconds: clampNumber(liveRace.result_timeout_seconds, defaults.challenges.live_race.result_timeout_seconds, 5, 120, true),
                tie_window_ms: clampNumber(liveRace.tie_window_ms, defaults.challenges.live_race.tie_window_ms, 0, 100, true),
                duration_seconds: clampNumber(liveRace.duration_seconds, defaults.challenges.live_race.duration_seconds, 30, 900, true),
                drag_approach_m: clampNumber(liveRace.drag_approach_m, defaults.challenges.live_race.drag_approach_m, 5, 60),
                hard_reject_m: clampNumber(liveRace.hard_reject_m, defaults.challenges.live_race.hard_reject_m, 20, 100),
                drag_max_speed_kmh: clampNumber(liveRace.drag_max_speed_kmh, defaults.challenges.live_race.drag_max_speed_kmh, 1, 10),
                longitudinal_drag_m: clampNumber(liveRace.longitudinal_drag_m, defaults.challenges.live_race.longitudinal_drag_m, 0.25, 5),
                lateral_min_m: clampNumber(liveRace.lateral_min_m, defaults.challenges.live_race.lateral_min_m, 0.5, 10),
                lateral_max_m: clampNumber(liveRace.lateral_max_m, defaults.challenges.live_race.lateral_max_m, 2, 30),
                heading_tolerance_deg: clampNumber(liveRace.heading_tolerance_deg, defaults.challenges.live_race.heading_tolerance_deg, 5, 60),
                stable_seconds: clampNumber(liveRace.stable_seconds, defaults.challenges.live_race.stable_seconds, 0.25, 3),
                roll_min_speed_kmh: clampNumber(liveRace.roll_min_speed_kmh, defaults.challenges.live_race.roll_min_speed_kmh, 30, 100),
                roll_max_speed_kmh: clampNumber(liveRace.roll_max_speed_kmh, defaults.challenges.live_race.roll_max_speed_kmh, 80, 160),
                roll_speed_delta_kmh: clampNumber(liveRace.roll_speed_delta_kmh, defaults.challenges.live_race.roll_speed_delta_kmh, 3, 25),
                roll_formation_seconds: clampNumber(liveRace.roll_formation_seconds, defaults.challenges.live_race.roll_formation_seconds, 2, 8),
                roll_progress_drain_per_second: clampNumber(liveRace.roll_progress_drain_per_second, defaults.challenges.live_race.roll_progress_drain_per_second, 0.1, 2),
                roll_direct_m: clampNumber(liveRace.roll_direct_m, defaults.challenges.live_race.roll_direct_m, 8, 30),
                roll_longitudinal_m: clampNumber(liveRace.roll_longitudinal_m, defaults.challenges.live_race.roll_longitudinal_m, 3, 12),
                roll_lateral_max_m: clampNumber(liveRace.roll_lateral_max_m, defaults.challenges.live_race.roll_lateral_max_m, 4, 20),
                roll_heading_tolerance_deg: clampNumber(liveRace.roll_heading_tolerance_deg, defaults.challenges.live_race.roll_heading_tolerance_deg, 5, 30),
                roll_countdown_direct_m: clampNumber(liveRace.roll_countdown_direct_m, defaults.challenges.live_race.roll_countdown_direct_m, 10, 35),
                roll_countdown_longitudinal_m: clampNumber(liveRace.roll_countdown_longitudinal_m, defaults.challenges.live_race.roll_countdown_longitudinal_m, 4, 15),
                roll_countdown_lateral_max_m: clampNumber(liveRace.roll_countdown_lateral_max_m, defaults.challenges.live_race.roll_countdown_lateral_max_m, 5, 24),
                roll_countdown_heading_tolerance_deg: clampNumber(liveRace.roll_countdown_heading_tolerance_deg, defaults.challenges.live_race.roll_countdown_heading_tolerance_deg, 5, 40)
            }
        },
        touge_rules: {},
        client: {
            minimum_online_version: versionText(client.minimum_online_version, defaults.client.minimum_online_version),
            recommended_version: versionText(client.recommended_version, defaults.client.recommended_version)
        },
        service: {
            online_enabled: configBoolean(service.online_enabled, defaults.service.online_enabled),
            maintenance: configBoolean(service.maintenance, defaults.service.maintenance),
            maintenance_message: configText(service.maintenance_message, defaults.service.maintenance_message, 240)
        },
        experience: {
            challenge_notification_seconds: clampNumber(experience.challenge_notification_seconds, defaults.experience.challenge_notification_seconds, 2, 30, true),
            results_retention_seconds: clampNumber(experience.results_retention_seconds, defaults.experience.results_retention_seconds, 60, 86400, true),
            show_offline_banner: configBoolean(experience.show_offline_banner, defaults.experience.show_offline_banner),
            show_update_notice: configBoolean(experience.show_update_notice, defaults.experience.show_update_notice)
        },
        announcements,
        announcement: {
            enabled: configBoolean(announcement.enabled, defaults.announcement.enabled),
            id: configText(announcement.id, defaults.announcement.id, 80),
            severity: ["info", "warning", "critical"].includes(String(announcement.severity || "").toLowerCase())
                ? String(announcement.severity).toLowerCase() : defaults.announcement.severity,
            message: configText(announcement.message, defaults.announcement.message, ANNOUNCEMENT_MAX_MESSAGE)
        }
    };
    if (!validated.announcements.length && validated.announcement.enabled
        && ANNOUNCEMENT_ID_PATTERN.test(validated.announcement.id)
        && validated.announcement.message) {
        validated.announcements.push({
            id: validated.announcement.id,
            title: "MyDragyPro Announcement",
            severity: validated.announcement.severity,
            message: validated.announcement.message,
            enabled: true,
            published_at: 0,
            updated_at: 0
        });
    }
    if (validated.announcements.length) {
        validated.announcement = legacyAnnouncementMirror(validated.announcements);
    }

    for (const key of ["beginner", "intermediate", "pro", "extreme"]) {
        const candidate = rules[key] && typeof rules[key] === "object" ? rules[key] : {};
        validated.touge_rules[key] = {
            gap_limit_m: clampNumber(candidate.gap_limit_m, defaults.touge_rules[key].gap_limit_m, 25, 1000, true),
            grace_seconds: clampNumber(candidate.grace_seconds, defaults.touge_rules[key].grace_seconds, 1, 15)
        };
    }
    // Presence records must outlive a heartbeat by a safe margin.
    validated.network.presence_ttl_seconds = Math.max(
        validated.network.presence_ttl_seconds,
        validated.network.presence_heartbeat_seconds + 15
    );
    return validated;
}
function getCachedOnlineConfig() {
    return onlineConfigCache.config || DEFAULT_ONLINE_CONFIG;
}
async function getOnlineConfig(force = false) {
    const now = Date.now();
    if (!force && onlineConfigCache.loadedAtMs > 0
        && now - onlineConfigCache.loadedAtMs < ONLINE_CONFIG_SERVER_CACHE_MS) {
        return onlineConfigCache.config;
    }
    try {
        const stored = await upstashCommand("GET", ONLINE_CONFIG_KEY);
        const parsed = parseStoredJson(stored, "online configuration");
        const config = validateOnlineConfig(parsed || DEFAULT_ONLINE_CONFIG);
        onlineConfigCache = {
            config,
            loadedAtMs: now,
            source: parsed ? "upstash" : "defaults_missing_key",
            lastError: ""
        };
        return config;
    } catch (error) {
        onlineConfigCache = {
            config: getCachedOnlineConfig(),
            loadedAtMs: now,
            source: onlineConfigCache.loadedAtMs > 0 ? "stale_cache" : "defaults_error",
            lastError: String(error?.message || error)
        };
        console.error("[CONFIG] Using safe cached/default configuration:", onlineConfigCache.lastError);
        return onlineConfigCache.config;
    }
}
function publicOnlineConfig(config) {
    const { limits: _serverOnlyLimits, ...safe } = config;
    return {
        ...safe,
        limits: {
            live_race_poll_min_seconds: config.limits.live_race_poll_min_seconds
        }
    };
}
function compareVersions(left, right) {
    // Strip prerelease/build suffixes, but keep semantic-version dots. The
    // previous /[.+-]/ split discarded everything after the major component.
    const parts = (value) => String(value || "").replace(/^v/i, "").split(/[+-]/)[0]
        .split(".").map((part) => Number(part) || 0);
    const a = parts(left);
    const b = parts(right);
    for (let index = 0; index < Math.max(a.length, b.length, 4); index += 1) {
        if ((a[index] || 0) !== (b[index] || 0)) return (a[index] || 0) < (b[index] || 0) ? -1 : 1;
    }
    return 0;
}

function cleanUpdateUrl(value) {
    const text = String(value || "").trim();
    if (!text || text.length > 2000) return "";
    try {
        const parsed = new URL(text);
        return parsed.protocol === "https:" ? parsed.toString() : "";
    } catch {
        return "";
    }
}

function cleanUpdatePackage(value, packageType, version) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
        return null;
    }
    const filename = cleanText(value.filename, 240);
    const downloadUrl = cleanUpdateUrl(value.download_url);
    const packageSha256 = cleanHash(value.sha256);
    const packageSize = Math.max(0, Math.floor(Number(value.size_bytes) || 0));
    const suffix = packageType === "full" ? "-Full" : "";
    const expectedFilename = `MyDragyPro-v${version}${suffix}.zip`.toLowerCase();
    const packageAvailable = Boolean(
        value.package_available === true
        && downloadUrl
        && packageSha256
        && packageSize > 0
        && packageSize <= UPDATE_PACKAGE_MAX_BYTES
        && filename.toLowerCase() === expectedFilename
    );
    return {
        type: packageType,
        filename: packageAvailable ? filename : "",
        package_available: packageAvailable,
        // Stored only in the protected Redis record. Public update checks never
        // expose Discord attachment URLs.
        download_url: packageAvailable ? downloadUrl : "",
        sha256: packageAvailable ? packageSha256 : "",
        size_bytes: packageAvailable ? packageSize : 0
    };
}

function cleanUpdateRelease(value, channel) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
        return null;
    }
    const version = versionText(value.version, "");
    if (!version) return null;
    const packageSource = value.packages && typeof value.packages === "object"
        ? value.packages
        : {};
    // Schema-v2 publishers sent one Standard package at release level. Accept
    // that shape during rollout while preferring the dual-package schema.
    const standard = cleanUpdatePackage(
        packageSource.standard || value,
        "standard",
        version
    );
    const full = cleanUpdatePackage(packageSource.full, "full", version);
    const packageAvailable = Boolean(
        standard?.package_available || full?.package_available
    );
    return {
        channel,
        version,
        date: cleanText(value.date, 30),
        title: cleanText(value.title, 240),
        // Legacy Standard aliases remain for older Stage 2 clients.
        filename: standard?.filename || "",
        package_available: packageAvailable,
        download_url: standard?.download_url || "",
        sha256: standard?.sha256 || "",
        size_bytes: standard?.size_bytes || 0,
        packages: {
            standard: standard || cleanUpdatePackage({}, "standard", version),
            full: full || cleanUpdatePackage({}, "full", version)
        },
        release_post_url: cleanUpdateUrl(value.release_post_url),
        channel_id: cleanText(value.channel_id, 30),
        thread_id: cleanText(value.thread_id, 30),
        message_id: cleanText(value.message_id, 30),
        package_message_id: cleanText(value.package_message_id, 30)
    };
}

function validateUpdateReleaseMetadata(raw) {
    const source = raw && typeof raw === "object" && !Array.isArray(raw)
        ? raw
        : {};
    const pro = cleanUpdateRelease(source.pro, "pro");
    const publicRelease = cleanUpdateRelease(source.public, "public");
    if (!pro && !publicRelease) {
        throw new Error("Release metadata did not contain a valid Pro or Public release.");
    }
    return {
        schema_version: 3,
        generated_at: new Date().toISOString(),
        source_generated_at: cleanText(source.generated_at, 50),
        minimum_version: versionText(source.minimum_version, ""),
        pro,
        public: publicRelease
    };
}

function releaseHistoryValidationError(message) {
    const error = new Error(message);
    error.code = "INVALID_RELEASE_HISTORY";
    return error;
}

function normalizeReleaseHistoryDocument(rawValue) {
    if (typeof rawValue !== "string") {
        throw releaseHistoryValidationError("Release history must be plain text.");
    }
    let normalized = rawValue
        .replace(/^\uFEFF/, "")
        .replace(/\r\n?/g, "\n");
    if (Buffer.byteLength(normalized, "utf8") > UPDATE_RELEASE_HISTORY_MAX_BYTES) {
        throw releaseHistoryValidationError("Release history exceeded the size limit.");
    }
    const lines = normalized.split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
    if (lines.length === 0) {
        throw releaseHistoryValidationError("Release history contained no entries.");
    }
    const releasePattern = /^(\d{4}-\d{2}-\d{2})\s*\|\s*(v?\d+\.\d+\.\d+)\s*\|\s*(.+)$/i;
    const seenVersions = new Set();
    for (const line of lines) {
        const match = releasePattern.exec(line);
        if (!match) {
            throw releaseHistoryValidationError(`Malformed release-history entry: ${line.slice(0, 160)}`);
        }
        const [year, month, day] = match[1].split("-").map(Number);
        const candidateDate = new Date(Date.UTC(year, month - 1, day));
        if (candidateDate.getUTCFullYear() !== year
            || candidateDate.getUTCMonth() !== month - 1
            || candidateDate.getUTCDate() !== day) {
            throw releaseHistoryValidationError(`Invalid release date: ${match[1]}`);
        }
        const versionKey = match[2].replace(/^v/i, "").toLowerCase();
        if (seenVersions.has(versionKey)) {
            throw releaseHistoryValidationError(`Duplicate release version: ${match[2]}`);
        }
        seenVersions.add(versionKey);
        const description = match[3].trim();
        if (!description || description.length > 2000 || /[\u0000-\u001f\u007f]/.test(description)) {
            throw releaseHistoryValidationError(`Invalid release description for ${match[2]}.`);
        }
    }
    normalized = `${lines.join("\n")}\n`;
    return {
        history: normalized,
        entryCount: lines.length,
        sha256: crypto.createHash("sha256").update(normalized, "utf8").digest("hex")
    };
}

function parseStoredReleaseHistory(rawValue) {
    const stored = parseStoredJson(rawValue, "release history");
    if (!stored || typeof stored !== "object" || Array.isArray(stored)) return null;
    const validated = normalizeReleaseHistoryDocument(stored.history);
    if (stored.sha256 && !secureEqualText(stored.sha256, validated.sha256)) {
        throw new Error("Stored release history failed its integrity check.");
    }
    return {
        ...stored,
        history: validated.history,
        entry_count: validated.entryCount,
        sha256: validated.sha256
    };
}

function decodeLuaString(value) {
    try {
        return JSON.parse(`"${String(value || "")}"`);
    } catch {
        return String(value || "");
    }
}

function parseDiscordEntitlementLua(rawText) {
    const entries = new Map();
    const entryPattern = /\["(\d{5,30})"\]\s*=\s*\{([^{}]*)\}/g;
    let match;
    while ((match = entryPattern.exec(String(rawText || ""))) !== null) {
        const body = match[2] || "";
        const activeMatch = /\bactive\s*=\s*(true|false)\b/i.exec(body);
        const tierMatch = /\btier\s*=\s*"((?:\\.|[^"\\])*)"/i.exec(body);
        entries.set(match[1], {
            active: Boolean(activeMatch && activeMatch[1].toLowerCase() === "true"),
            tier: tierMatch ? cleanText(decodeLuaString(tierMatch[1]), 40) : "Pro"
        });
    }
    return entries;
}

async function getDiscordUpdateEntitlement(discordId) {
    if (!PROSUBSCRIBER_DISCORD_URL) {
        return {
            active: false,
            tier: "Public",
            source: "public_fallback_not_configured"
        };
    }
    const now = Date.now();
    if (now - updateEntitlementCache.loadedAtMs >= UPDATE_ENTITLEMENT_CACHE_MS) {
        const separator = PROSUBSCRIBER_DISCORD_URL.includes("?") ? "&" : "?";
        const response = await axios.get(
            `${PROSUBSCRIBER_DISCORD_URL}${separator}mdp_cache_bust=${Math.floor(now / UPDATE_ENTITLEMENT_CACHE_MS)}`,
            {
                headers: { "Cache-Control": "no-cache" },
                timeout: 10000,
                responseType: "text"
            }
        );
        const entries = parseDiscordEntitlementLua(response.data);
        updateEntitlementCache = {
            entries,
            loadedAtMs: now,
            source: "discord_entitlement_gist"
        };
    }
    const entry = updateEntitlementCache.entries.get(String(discordId || ""));
    return {
        active: entry?.active === true,
        tier: entry?.active === true ? (entry.tier || "Pro") : "Public",
        source: updateEntitlementCache.source
    };
}

async function getUpdateReleaseMetadata() {
    const stored = await upstashCommand("GET", UPDATE_RELEASE_KEY);
    return parseStoredJson(stored, "update release metadata");
}

function publicUpdatePackage(packageInfo) {
    return {
        type: packageInfo?.type || null,
        filename: packageInfo?.filename || null,
        package_available: packageInfo?.package_available === true,
        sha256: packageInfo?.sha256 || null,
        size_bytes: packageInfo?.size_bytes || 0
    };
}

function selectedUpdatePackage(release, requestedType) {
    const packageType = String(requestedType || "standard").toLowerCase();
    if (!new Set(["standard", "full"]).has(packageType)) return null;
    if (release?.packages?.[packageType]) return release.packages[packageType];
    // Compatibility with metadata accepted before schema 3.
    if (packageType === "standard" && release) {
        return {
            type: "standard",
            filename: release.filename || "",
            package_available: release.package_available === true,
            download_url: release.download_url || "",
            sha256: release.sha256 || "",
            size_bytes: release.size_bytes || 0
        };
    }
    return null;
}

async function fetchVerifiedUpdatePackage(packageInfo) {
    const tempName = `mydragypro-${crypto.randomBytes(16).toString("hex")}.zip.part`;
    const tempPath = path.join(UPDATE_TEMP_DIR, tempName);
    const hash = crypto.createHash("sha256");
    let receivedBytes = 0;
    const verifier = new Transform({
        transform(chunk, _encoding, callback) {
            receivedBytes += chunk.length;
            if (receivedBytes > packageInfo.size_bytes
                || receivedBytes > UPDATE_PACKAGE_MAX_BYTES) {
                callback(new Error("Update package exceeded its authorized size."));
                return;
            }
            hash.update(chunk);
            callback(null, chunk);
        }
    });

    await fs.promises.mkdir(UPDATE_TEMP_DIR, { recursive: true });
    try {
        const upstream = await axios.get(packageInfo.download_url, {
            responseType: "stream",
            timeout: UPDATE_DOWNLOAD_TIMEOUT_MS,
            maxContentLength: UPDATE_PACKAGE_MAX_BYTES,
            maxBodyLength: UPDATE_PACKAGE_MAX_BYTES,
            decompress: false,
            headers: { "User-Agent": "MyDragyPro-Updater/3" }
        });
        const upstreamLength = Number(upstream.headers["content-length"] || 0);
        if (upstreamLength > 0 && upstreamLength !== packageInfo.size_bytes) {
            upstream.data.destroy();
            throw new Error("Discord package size changed before download.");
        }
        await pipeline(
            upstream.data,
            verifier,
            fs.createWriteStream(tempPath, { flags: "wx" })
        );
        const actualHash = hash.digest("hex");
        if (receivedBytes !== packageInfo.size_bytes
            || !secureEqualText(actualHash, packageInfo.sha256)) {
            throw new Error("Release package failed server-side integrity verification.");
        }
        return { tempPath, size: receivedBytes };
    } catch (error) {
        await fs.promises.rm(tempPath, { force: true }).catch(() => { });
        throw error;
    }
}

function updateAuthStateKey(stateToken) {
    return `${UPDATE_AUTH_STATE_PREFIX}${stateToken}`;
}
function updateSessionKey(sessionToken) {
    return `${UPDATE_SESSION_PREFIX}${crypto.createHash("sha256").update(sessionToken).digest("hex")}`;
}
function cleanUpdateVerifier(value) {
    const verifier = String(value || "").trim();
    return /^[A-Za-z0-9._~-]{43,128}$/.test(verifier) ? verifier : "";
}
function secureEqualText(left, right) {
    const a = Buffer.from(String(left || ""));
    const b = Buffer.from(String(right || ""));
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function sha256Text(value) {
    return crypto.createHash("sha256").update(String(value || "")).digest("hex");
}
function randomUrlToken(bytes = 32) {
    return crypto.randomBytes(bytes).toString("base64url");
}
function adminAuthStateKey(stateToken) {
    return `${ADMIN_AUTH_STATE_PREFIX}${sha256Text(stateToken)}`;
}
function adminSteamStateKey(stateToken) {
    return `${ADMIN_STEAM_AUTH_STATE_PREFIX}${sha256Text(stateToken)}`;
}
function adminSessionKey(sessionToken) {
    return `${ADMIN_SESSION_PREFIX}${sha256Text(sessionToken)}`;
}
function adminAuthConfigured() {
    return Boolean(
        CLIENT_ID
        && CLIENT_SECRET
        && /^\d{5,30}$/.test(MYDRAGYPRO_ADMIN_DISCORD_ID)
        && /^https:\/\//i.test(ADMIN_REDIRECT_URI)
        && UPSTASH_REDIS_REST_URL
        && UPSTASH_REDIS_REST_TOKEN
    );
}
function adminSteamConfigured() {
    try {
        const uri = new URL(ADMIN_STEAM_REDIRECT_URI);
        return Boolean(cleanSteamId(ADMIN_STEAM_ID)
            && uri.protocol === "https:"
            && uri.pathname === "/admin/steam/callback"
            && !uri.search && !uri.hash
            && UPSTASH_REDIS_REST_URL && UPSTASH_REDIS_REST_TOKEN);
    } catch { return false; }
}
function anyAdminAuthConfigured() {
    return adminAuthConfigured() || adminSteamConfigured();
}
function adminAuditIdentity(session) {
    return session?.provider === "steam"
        ? `Steam administrator ${String(session.steam_id || "unknown")}`
        : `Discord administrator ${String(session?.discord_id || "unknown")}`;
}
function parseRequestCookies(req) {
    const cookies = {};
    for (const part of String(req.get("Cookie") || "").split(";")) {
        const separator = part.indexOf("=");
        if (separator < 1) continue;
        const name = part.slice(0, separator).trim();
        const value = part.slice(separator + 1).trim();
        if (!name) continue;
        try {
            cookies[name] = decodeURIComponent(value);
        } catch {
            cookies[name] = "";
        }
    }
    return cookies;
}
function adminSessionToken(req) {
    const token = parseRequestCookies(req)[ADMIN_SESSION_COOKIE] || "";
    return /^[A-Za-z0-9_-]{43}$/.test(token) ? token : "";
}
function setAdminSessionCookie(res, token) {
    res.append("Set-Cookie", [
        `${ADMIN_SESSION_COOKIE}=${encodeURIComponent(token)}`,
        "Path=/admin",
        `Max-Age=${ADMIN_SESSION_TTL_SECONDS}`,
        "HttpOnly",
        "Secure",
        "SameSite=Lax"
    ].join("; "));
}
function clearAdminSessionCookie(res) {
    res.append("Set-Cookie", [
        `${ADMIN_SESSION_COOKIE}=`,
        "Path=/admin",
        "Max-Age=0",
        "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "HttpOnly",
        "Secure",
        "SameSite=Lax"
    ].join("; "));
}
function setAdminSteamStateCookie(res, state) {
    res.append("Set-Cookie", [
        `${ADMIN_STEAM_STATE_COOKIE}=${encodeURIComponent(state)}`,
        "Path=/admin/steam", `Max-Age=${ADMIN_AUTH_STATE_TTL_SECONDS}`,
        "HttpOnly", "Secure", "SameSite=Lax"
    ].join("; "));
}
function clearAdminSteamStateCookie(res) {
    res.append("Set-Cookie", [
        `${ADMIN_STEAM_STATE_COOKIE}=`, "Path=/admin/steam", "Max-Age=0",
        "HttpOnly", "Secure", "SameSite=Lax"
    ].join("; "));
}
// Shared, fixed-window rate limit for this privileged Steam flow only.
// Upstash EVAL is atomic across Render instances; failures deny rather than bypass.
const ADMIN_STEAM_RATE_SCRIPT = `
local value = redis.call('INCR', KEYS[1])
if value == 1 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1])) end
return value
`;
async function adminSteamRateAllowed(req, stage, max) {
    const ipKey = sha256Text(String(req.ip || req.socket?.remoteAddress || "unknown"));
    const window = 600;
    const bucket = Math.floor(Date.now() / (window * 1000));
    const key = `mydragypro:admin-steam-rate:${stage}:${bucket}:${ipKey}`;
    const count = Number(await upstashCommand("EVAL", ADMIN_STEAM_RATE_SCRIPT, 1, key, window + 10));
    return Number.isFinite(count) && count <= max;
}
function adminSteamReturnTo(state) {
    const url = new URL(ADMIN_STEAM_REDIRECT_URI);
    url.searchParams.set("state", state);
    return url.toString();
}
function validateAdminSteamAssertion(query, expectedReturnTo) {
    const one = (name) => typeof query?.[name] === "string" ? query[name] : "";
    const signed = new Set(one("openid.signed").split(","));
    const mandatory = ["op_endpoint", "claimed_id", "identity", "return_to", "response_nonce", "assoc_handle"];
    if (one("openid.ns") !== "http://specs.openid.net/auth/2.0"
        || one("openid.mode") !== "id_res"
        || mandatory.some(field => !signed.has(field))
        || one("openid.op_endpoint") !== STEAM_OPENID_URL
        || one("openid.return_to") !== expectedReturnTo
        || !one("openid.response_nonce")) return "";
    const claimed = one("openid.claimed_id");
    if (claimed !== one("openid.identity")) return "";
    const match = claimed.match(/^https?:\/\/steamcommunity\.com\/openid\/id\/(7656119\d{10})$/);
    const steamId = cleanSteamId(match?.[1]);
    const nonce = one("openid.response_nonce");
    const nonceDate = nonce.match(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z/);
    const nonceTime = nonceDate ? Date.parse(nonceDate[0]) : NaN;
    if (!steamId || !nonceDate || nonce.length <= nonceDate[0].length
        || !Number.isFinite(nonceTime) || Math.abs(Date.now() - nonceTime) > 600000) return "";
    return steamId;
}
function prepareAdminAuthResponse(_req, res, next) {
    noStore(res);
    res.set({
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()"
    });
    return next();
}
function requestOriginMatchesHost(req) {
    const origin = String(req.get("Origin") || "").trim();
    if (!origin) return false;
    try {
        const expected = new URL(`${req.protocol}://${req.get("host")}`).origin;
        return new URL(origin).origin === expected;
    } catch {
        return false;
    }
}
function adminDiscordAuthorizeUrl(state) {
    const query = new URLSearchParams({
        client_id: CLIENT_ID,
        redirect_uri: ADMIN_REDIRECT_URI,
        response_type: "code",
        scope: "identify",
        state
    });
    return `https://discord.com/oauth2/authorize?${query.toString()}`;
}
function htmlEscape(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}
function sendAdminAuthPage(res, statusCode, {
    success,
    title,
    message,
    detail = ""
}) {
    const nonce = crypto.randomBytes(18).toString("base64");
    const accent = success ? "#40ff40" : "#ff6767";
    const icon = success ? "\u2713" : "!";
    res.set("Content-Security-Policy", [
        "default-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        `style-src 'nonce-${nonce}'`,
        `script-src 'nonce-${nonce}'`
    ].join("; "));
    return res.status(statusCode).type("html").send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><title>${htmlEscape(title)}</title>
<style nonce="${nonce}">
*{box-sizing:border-box}html,body{margin:0;min-height:100%}body{min-height:100vh;display:grid;place-items:center;padding:24px;color:#edf1f4;background:radial-gradient(circle at 18% 5%,rgba(79,223,255,.17),transparent 34rem),linear-gradient(145deg,#060708,#0a0e12);font-family:Inter,"Segoe UI",Arial,sans-serif}.card{width:min(460px,100%);padding:34px;text-align:center;border:1px solid rgba(79,223,255,.28);border-radius:12px;background:rgba(12,15,18,.97);box-shadow:0 24px 70px rgba(0,0,0,.55)}.brand{margin-bottom:24px;font-size:14px;font-weight:900;letter-spacing:.08em;text-transform:uppercase}.brand span{color:#4fdfff}.icon{width:68px;height:68px;display:grid;place-items:center;margin:0 auto 20px;border:2px solid ${accent};border-radius:50%;color:${accent};font-size:34px;font-weight:900;box-shadow:0 0 30px color-mix(in srgb,${accent} 22%,transparent)}h1{margin:0 0 12px;font-size:27px}.message{margin:0;color:#aeb7bf;line-height:1.6}.detail{margin:16px 0 0;padding:10px;border:1px solid rgba(255,255,255,.09);border-radius:7px;color:#cdd7de;background:rgba(255,255,255,.025);font-size:12px;line-height:1.5}.close{width:100%;margin-top:24px;padding:12px;border:1px solid rgba(79,223,255,.5);border-radius:5px;color:#4fdfff;background:rgba(79,223,255,.08);font:inherit;font-weight:850;cursor:pointer}.note{margin-top:12px;color:#75818a;font-size:11px}
</style></head><body><main class="card"><div class="brand">MyDragy<span>Pro</span> Administration</div><div class="icon">${icon}</div><h1>${htmlEscape(title)}</h1><p class="message">${htmlEscape(message)}</p>${detail ? `<p class="detail">${htmlEscape(detail)}</p>` : ""}<button class="close" id="close" type="button">Close Window</button><div class="note" id="note">Return to Service Control Center to view the current status.</div></main>
<script nonce="${nonce}">const result=${JSON.stringify({ type: "mydragypro-admin-auth-complete", success: Boolean(success) })};try{if(window.opener)window.opener.postMessage(result,window.location.origin)}catch{}document.getElementById('close').addEventListener('click',()=>{window.close();setTimeout(()=>{document.getElementById('note').textContent='Your browser prevented automatic closing. You can close this tab manually.'},250)});</script></body></html>`);
}
async function readAdminSession(req) {
    const token = adminSessionToken(req);
    if (!token) return { token: "", session: null };
    const stored = await upstashCommand("GET", adminSessionKey(token));
    const session = parseStoredJson(stored, "administrator session");
    const discordValid = (session?.provider === undefined || session?.provider === "discord")
        && adminAuthConfigured()
        && /^\d{5,30}$/.test(String(session?.discord_id || ""))
        && secureEqualText(session.discord_id, MYDRAGYPRO_ADMIN_DISCORD_ID);
    const steamValid = session?.provider === "steam"
        && adminSteamConfigured()
        && cleanSteamId(session?.steam_id)
        && secureEqualText(session.steam_id, ADMIN_STEAM_ID);
    const valid = session?.version === 1 && session?.is_admin === true
        && Boolean(discordValid || steamValid)
        && Number(session?.expires_at || 0) > Date.now();
    return { token, session: valid ? session : null };
}
async function requireAdminRunDeletion(req, res, next) {
    noStore(res);
    res.set("X-Content-Type-Options", "nosniff");
    if (!anyAdminAuthConfigured()) {
        return res.status(503).json({
            success: false,
            error: "Administrator authentication is not configured."
        });
    }
    if (!requestOriginMatchesHost(req)) {
        return res.status(403).json({
            success: false,
            error: "Invalid request origin."
        });
    }
    try {
        const { token, session } = await readAdminSession(req);
        if (!session) {
            if (token) {
                await upstashCommand("DEL", adminSessionKey(token)).catch(() => { });
                clearAdminSessionCookie(res);
            }
            return res.status(401).json({
                success: false,
                error: "A verified administrator session is required."
            });
        }
        const suppliedCsrf = String(req.get("X-CSRF-Token") || "");
        if (!suppliedCsrf || !secureEqualText(suppliedCsrf, session.csrf_token)) {
            return res.status(403).json({
                success: false,
                error: "Invalid CSRF token."
            });
        }
        req.mdpAdmin = session;
        return next();
    } catch (error) {
        console.error("[ADMIN RUNS] Authorization failed:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            error: "Administrator authorization is temporarily unavailable."
        });
    }
}
function discordAuthorizeUrl(state) {
    const query = new URLSearchParams({
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        response_type: "code",
        scope: "identify",
        state
    });
    return `https://discord.com/oauth2/authorize?${query.toString()}`;
}
function bearerToken(req) {
    const match = /^Bearer\s+([A-Za-z0-9_-]{43,128})$/i.exec(
        String(req.get("Authorization") || "").trim()
    );
    return match ? match[1] : "";
}
async function requireUpdateSession(req, res, next) {
    noStore(res);
    const token = bearerToken(req);
    if (!token) {
        return res.status(401).json({ success: false, error: "Update authorization is required." });
    }
    try {
        const stored = await upstashCommand("GET", updateSessionKey(token));
        const session = parseStoredJson(stored, "update session");
        const requestedGuid = normalizeAcGuid(req.body?.ac_guid || req.query?.ac_guid);
        if (!session?.ac_guid || !session?.discord_id
            || (requestedGuid && requestedGuid !== session.ac_guid)) {
            return res.status(401).json({ success: false, error: "Update authorization is invalid or expired." });
        }
        req.mdpUpdateSession = session;
        return next();
    } catch (error) {
        console.error("[UPDATES] Session verification failed:", error.message);
        return res.status(503).json({ success: false, error: "Update authorization is temporarily unavailable." });
    }
}
async function updateEntitlementForDiscord(discordId) {
    try {
        return {
            entitlement: await getDiscordUpdateEntitlement(discordId),
            warning: ""
        };
    } catch (error) {
        console.error("[UPDATES] Entitlement lookup failed; using Public channel:",
            error.response?.status || error.message);
        return {
            entitlement: { active: false, tier: "Public", source: "public_fallback_lookup_failed" },
            warning: "Pro entitlement could not be verified; Public channel used."
        };
    }
}
function serviceUnavailable(config) {
    return config.service.online_enabled !== true || config.service.maintenance === true;
}
function onlineUnavailableResponse(res, config, featureName = "online services") {
    const message = config.service.maintenance_message
        || `${featureName} are temporarily unavailable.`;
    return res.status(503).json({
        success: false,
        maintenance: config.service.maintenance === true,
        online_enabled: config.service.online_enabled === true,
        error: message
    });
}
async function attachOnlineConfig(req, _res, next) {
    req.mdpOnlineConfig = await getOnlineConfig();
    next();
}
function presenceKeyForAcGuid(acGuid) {
    return `${PRESENCE_KEY_PREFIX}${normalizeAcGuid(acGuid)}`;
}
function nowUnixSeconds() {
    return Math.floor(Date.now() / 1000);
}
function cleanHash(value) {
    const hash = cleanText(value, 64).toLowerCase();
    return /^[a-f0-9]{64}$/.test(hash) ? hash : "";
}
function cleanAvailability(value) {
    const availability = cleanText(value, 20).toLowerCase();
    return ["available", "busy", "dnd"].includes(availability)
        ? availability
        : "available";
}
function cleanChallengeAccess(value) {
    const access = cleanText(value, 20).toLowerCase();
    return ["friends", "everyone", "off"].includes(access)
        ? access
        : "friends";
}
function cleanSessionType(value) {
    const type = cleanText(value, 20).toLowerCase();
    return type === "multiplayer" ? "multiplayer" : "singleplayer";
}
function cleanModeKey(value) {
    const modeKey = cleanText(value, 100).toLowerCase();
    return /^[a-z0-9:_-]{1,100}$/.test(modeKey)
        ? modeKey
        : "";
}
function cleanChallengeType(value) {
    const type = cleanText(value, 40).toLowerCase();
    return ["beat_my_time", "touge", "live_race"].includes(type) ? type : "";
}
function cleanLiveRaceType(value) {
    return cleanText(value, 20).toLowerCase() === "roll" ? "roll" : "drag";
}
function cleanRollSpeed(value) {
    return clampNumber(value, 80, 20, 300);
}
const TOUGE_DIFFICULTIES = new Set(["beginner", "intermediate", "pro", "extreme"]);
function cleanTougeDifficulty(value) {
    const key = cleanText(value, 20).toLowerCase();
    return TOUGE_DIFFICULTIES.has(key) ? key : "intermediate";
}
function cleanTougeRole(value) {
    const role = cleanText(value, 20).toLowerCase();
    return role === "follower" ? "follower" : "leader";
}
function parseStoredJson(value, label = "record") {
    if (value === null || value === undefined || value === "") {
        return null;
    }
    try {
        return typeof value === "string"
            ? JSON.parse(value)
            : value;
    } catch {
        throw new Error(`Stored ${label} is invalid JSON.`);
    }
}
function challengeKey(challengeId) {
    return `${CHALLENGE_KEY_PREFIX}${cleanText(challengeId, 64)}`;
}
function challengeInboxKey(acGuid) {
    return `${CHALLENGE_INBOX_PREFIX}${normalizeAcGuid(acGuid)}`;
}
function challengeOutboxKey(acGuid) {
    return `${CHALLENGE_OUTBOX_PREFIX}${normalizeAcGuid(acGuid)}`;
}
function challengePairKey(firstPlayer, secondPlayer) {
    const pair = [
        normalizeAcGuid(firstPlayer),
        normalizeAcGuid(secondPlayer)
    ].sort().join("\u0000");
    const digest = crypto
        .createHash("sha256")
        .update(pair)
        .digest("hex");
    return `${CHALLENGE_PAIR_PREFIX}${digest}`;
}
function tougeSyncKey(challengeId) {
    return `${TOUGE_SYNC_KEY_PREFIX}${cleanText(challengeId, 64)}`;
}

// KEYS[1] is unique per challenge. The script updates one participant, expires
// stale readiness, and creates/cancels start_at_ms as one atomic Redis action.
// A start which has already reached GO is never revoked by a late packet.
const TOUGE_SYNC_SCRIPT = String.raw`
local key = KEYS[1]
local actor = ARGV[1]
local ready = tonumber(ARGV[2]) or 0
local now = tonumber(ARGV[3]) or 0
local stale = tonumber(ARGV[4]) or 2500
local lead = tonumber(ARGV[5]) or 4000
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
function challengeTtlRemaining(challenge, now = nowUnixSeconds()) {
    return Math.max(1, Number(challenge?.expires_at || 0) - now);
}
async function getPresenceRecord(acGuid) {
    const stored = await upstashCommand(
        "GET",
        presenceKeyForAcGuid(acGuid)
    );
    return parseStoredJson(stored, "presence record");
}
async function getChallengeRecord(challengeId) {
    const id = cleanText(challengeId, 64);
    if (!/^[a-f0-9]{32}$/.test(id)) return null;
    const stored = await upstashCommand("GET", challengeKey(id));
    return parseStoredJson(stored, "challenge record");
}
function challengeIsActive(challenge, now = nowUnixSeconds()) {
    return challenge
        && Number(challenge.expires_at || 0) > now
        && ["pending", "accepted"].includes(challenge.status);
}
function publicLiveRaceResult(result) {
    if (!result || typeof result !== "object") return null;
    const status = cleanText(result.status, 20).toLowerCase();
    if (!["finish", "false_start", "dnf"].includes(status)) return null;
    return {
        result_id: cleanText(result.result_id, 100),
        status,
        elapsed_ms: Number(result.elapsed_ms) || 0,
        reaction_ms: Number(result.reaction_ms) || 0,
        reason: cleanText(result.reason, 80),
        finish_type: cleanText(result.finish_type, 20),
        finish_value: Number(result.finish_value) || 0,
        drag_mode_index: Number(result.drag_mode_index) || 0,
        submitted_at_ms: Number(result.submitted_at_ms) || 0
    };
}
function publicChallenge(challenge) {
    if (!challenge || typeof challenge !== "object") return null;
    const type = cleanChallengeType(challenge.type) || "beat_my_time";
    return {
        id: cleanText(challenge.id, 64),
        type,
        from_player_id: cleanText(challenge.from_player_id, 100),
        from_driver_name: cleanText(challenge.from_driver_name, 100),
        to_player_id: cleanText(challenge.to_player_id, 100),
        to_driver_name: cleanText(challenge.to_driver_name, 100),
        from_car_id: cleanText(challenge.from_car_id, 100),
        to_car_id: cleanText(challenge.to_car_id, 100),
        server_hash: cleanHash(challenge.server_hash),
        track_hash: cleanHash(challenge.track_hash),
        challenger_role: type === "touge" ? cleanTougeRole(challenge.challenger_role) : "",
        difficulty: type === "touge" ? cleanTougeDifficulty(challenge.difficulty) : "",
        gap_limit_m: Number(challenge.gap_limit_m) || 0,
        grace_seconds: Number(challenge.grace_seconds) || 0,
        duration_seconds: Number(challenge.duration_seconds) || 0,
        mode_key: cleanModeKey(challenge.mode_key),
        mode_label: cleanText(challenge.mode_label, 120),
        target_ms: Number(challenge.target_ms) || 0,
        source_run_ref: cleanText(challenge.source_run_ref, 100),
        source_run_timestamp: Number(challenge.source_run_timestamp) || 0,
        status: cleanText(challenge.status, 20),
        created_at: Number(challenge.created_at) || 0,
        accepted_at: Number(challenge.accepted_at) || 0,
        expires_at: Number(challenge.expires_at) || 0,
        attempts: Number(challenge.attempts) || 0,
        best_ms: Number(challenge.best_ms) || 0,
        last_attempt_ms: Number(challenge.last_attempt_ms) || 0,
        last_attempt_at: Number(challenge.last_attempt_at) || 0,
        beaten: challenge.beaten === true,
        completed_at: Number(challenge.completed_at) || 0,
        terminal_at: Number(challenge.terminal_at) || 0,
        winner_player_id: cleanText(challenge.winner_player_id, 100),
        loser_player_id: cleanText(challenge.loser_player_id, 100),
        result_tie: challenge.result_tie === true,
        result_delta_ms: Number(challenge.result_delta_ms) || 0,
        result_first_at_ms: Number(challenge.result_first_at_ms) || 0,
        result_deadline_at_ms: Number(challenge.result_deadline_at_ms) || 0,
        from_live_result: type === "live_race" ? publicLiveRaceResult(challenge.from_live_result) : null,
        to_live_result: type === "live_race" ? publicLiveRaceResult(challenge.to_live_result) : null,
        winner_role: cleanText(challenge.winner_role, 20),
        forfeited_by: cleanText(challenge.forfeited_by, 100),
        result_reason: cleanText(challenge.result_reason, 80),
        result_elapsed_ms: Number(challenge.result_elapsed_ms) || 0,
        final_gap_m: Number(challenge.final_gap_m) || 0,
        min_gap_m: Number(challenge.min_gap_m) || 0,
        max_gap_m: Number(challenge.max_gap_m) || 0,
        race_type: type === "live_race" ? cleanLiveRaceType(challenge.race_type) : "",
        pace_driver_id: type === "live_race" ? cleanText(challenge.pace_driver_id, 100) : "",
        chase_driver_id: type === "live_race" ? cleanText(challenge.chase_driver_id, 100) : "",
        roll_speed_kmh: 0,
        drag_mode_index: type === "live_race" ? Number(challenge.drag_mode_index) || 0 : 0,
        finish_type: type === "live_race" ? cleanText(challenge.finish_type, 20) : "",
        finish_value: type === "live_race" ? Number(challenge.finish_value) || 0 : 0,
        version: Number(challenge.version)
            || (type === "live_race" ? 5 : type === "touge" ? 2 : 1)
    };
}
function noStore(res) {
    res.set("Cache-Control", "no-store");
}
function requireDashboardAccess(req, res, next) {
    const supplied = String(req.get("Authorization") || "");
    const expected = DISCORD_DASHBOARD_SECRET
        ? `Bearer ${DISCORD_DASHBOARD_SECRET}`
        : "";
    if (!expected) {
        return res.status(503).json({
            success: false,
            error: "Dashboard access is not configured."
        });
    }
    const suppliedBuffer = Buffer.from(supplied);
    const expectedBuffer = Buffer.from(expected);
    if (suppliedBuffer.length !== expectedBuffer.length
        || !crypto.timingSafeEqual(suppliedBuffer, expectedBuffer)) {
        return res.status(401).json({
            success: false,
            error: "Unauthorized."
        });
    }
    return next();
}
async function requireLinkedIdentity(req, res, next) {
    const acGuid = normalizeAcGuid(
        req.body?.ac_guid || req.query?.ac_guid
    );
    if (!acGuid) {
        return res.status(400).json({
            success: false,
            error: "Missing Assetto Corsa identity."
        });
    }
    try {
        const link = await getDiscordLink(acGuid);
        if (!link?.discord_id) {
            return res.status(401).json({
                success: false,
                error: "Discord authentication is required."
            });
        }
        req.mdpIdentity = {
            acGuid,
            discordId: link.discord_id
        };
        return next();
    } catch (error) {
        console.error(
            "[PRESENCE] Identity verification unavailable:",
            error.response?.status || error.message
        );
        return res.status(503).json({
            success: false,
            verification_unavailable: true,
            error: "Identity verification is temporarily unavailable."
        });
    }
}
// =========================================================
// Durable Discord-link storage
// =========================================================
async function saveDiscordLink(
    acGuid,
    discordId
) {
    assertUpstashConfigured();
    const normalizedGuid =
        normalizeAcGuid(acGuid);
    const normalizedDiscordId =
        cleanText(discordId, 30);
    if (!normalizedGuid) {
        throw new Error(
            "Cannot save Discord link without an AC GUID."
        );
    }
    if (!/^\d{5,30}$/.test(normalizedDiscordId)) {
        throw new Error(
            "Cannot save Discord link with an invalid Discord ID."
        );
    }
    const redisKey =
        redisKeyForAcGuid(normalizedGuid);
    const record = {
        discord_id: normalizedDiscordId,
        linked_at: new Date().toISOString(),
        version: 1
    };
    // Validate the hybrid link first. A pre-existing cross-account conflict is
    // rejected before the legacy entitlement mapping can be overwritten.
    await linkVerifiedExternalIdentity({
        acGuid: normalizedGuid,
        discordId: normalizedDiscordId
    });
    // Upstash REST treats the POST body as the final
    // argument to the Redis SET command.
    const response = await axios.post(
        `${UPSTASH_REDIS_REST_URL}/set/` +
        encodeURIComponent(redisKey),
        JSON.stringify(record),
        {
            headers: upstashHeaders(),
            timeout: 10000
        }
    );
    if (response.data?.result !== "OK") {
        throw new Error(
            "Upstash did not confirm the Discord link write."
        );
    }
    authenticatedUsers[normalizedGuid] =
        normalizedDiscordId;
    return record;
}
async function getDiscordLink(acGuid) {
    assertUpstashConfigured();
    const normalizedGuid =
        normalizeAcGuid(acGuid);
    if (!normalizedGuid) {
        return null;
    }
    // Use the local process cache first.
    if (authenticatedUsers[normalizedGuid]) {
        return {
            discord_id:
                authenticatedUsers[normalizedGuid],
            source: "memory"
        };
    }
    const redisKey =
        redisKeyForAcGuid(normalizedGuid);
    const response = await axios.get(
        `${UPSTASH_REDIS_REST_URL}/get/` +
        encodeURIComponent(redisKey),
        {
            headers: {
                Authorization:
                    `Bearer ${UPSTASH_REDIS_REST_TOKEN}`
            },
            timeout: 10000
        }
    );
    const storedValue = response.data?.result;
    // A successful Redis GET with a null result means
    // the user does not have a stored link.
    if (
        storedValue === null ||
        storedValue === undefined ||
        storedValue === ""
    ) {
        return null;
    }
    let record;
    try {
        record =
            typeof storedValue === "string"
                ? JSON.parse(storedValue)
                : storedValue;
    } catch {
        throw new Error(
            "Stored Discord-link record is invalid JSON."
        );
    }
    const discordId = cleanText(
        record?.discord_id,
        30
    );
    if (!/^\d{5,30}$/.test(discordId)) {
        throw new Error(
            "Stored Discord-link record has an invalid Discord ID."
        );
    }
    // Repopulate the process cache after Render wakes.
    authenticatedUsers[normalizedGuid] =
        discordId;
    return {
        discord_id: discordId,
        linked_at: record.linked_at || null,
        source: "upstash"
    };
}

// =========================================================
// Option B verified hybrid leaderboard identity
// =========================================================
function identityAccountKey(accountId) { return `${IDENTITY_ACCOUNT_KEY_PREFIX}${accountId}`; }
function identityAcKey(acGuid) { return `${IDENTITY_AC_KEY_PREFIX}${acGuid}`; }
function identityDiscordKey(discordId) { return `${IDENTITY_DISCORD_KEY_PREFIX}${discordId}`; }
function identitySteamKey(steamId) { return `${IDENTITY_STEAM_KEY_PREFIX}${steamId}`; }
function steamAuthStateKey(state) { return `${STEAM_AUTH_STATE_PREFIX}${state}`; }
function cleanAccountId(value) {
    const accountId = String(value || "").trim();
    return /^acct_[a-f0-9]{32}$/.test(accountId) ? accountId : "";
}
function cleanSteamId(value) {
    const steamId = String(value || "").trim();
    return /^7656119\d{10}$/.test(steamId) ? steamId : "";
}
function derivedAccountId(provider, externalId) {
    return `acct_${runDigest(`mydragypro:${provider}:${externalId}`).slice(0, 32)}`;
}
function boundedUnique(values, maximum = 64) {
    return [...new Set((Array.isArray(values) ? values : []).map((value) => String(value || "").trim()).filter(Boolean))]
        .slice(-maximum);
}
async function loadIdentityAccount(accountId) {
    const normalized = cleanAccountId(accountId);
    if (!normalized) return null;
    return parseStoredJson(
        await upstashCommand("GET", identityAccountKey(normalized)),
        "hybrid identity account"
    );
}
async function linkVerifiedExternalIdentity({ acGuid, discordId = "", steamId = "" }) {
    const normalizedGuid = normalizeAcGuid(acGuid);
    const normalizedDiscord = cleanText(discordId, 30);
    const normalizedSteam = cleanSteamId(steamId);
    if (!normalizedGuid) throw new Error("Cannot link an identity without an AC identity.");
    if (normalizedDiscord && !/^\d{5,30}$/.test(normalizedDiscord)) {
        throw new Error("Discord returned an invalid account identifier.");
    }
    if (steamId && !normalizedSteam) throw new Error("Steam returned an invalid SteamID64.");
    if (!normalizedDiscord && !normalizedSteam) throw new Error("No verified external identity was supplied.");

    const lookupCommands = [["GET", identityAcKey(normalizedGuid)]];
    if (normalizedDiscord) lookupCommands.push(["GET", identityDiscordKey(normalizedDiscord)]);
    if (normalizedSteam) lookupCommands.push(["GET", identitySteamKey(normalizedSteam)]);
    const pointers = await upstashPipeline(lookupCommands);
    const accountIds = boundedUnique(pointers.map(cleanAccountId));
    if (accountIds.length > 1) {
        // Never silently merge two pre-existing verified accounts. This protects
        // historical rankings from an accidental or malicious cross-account join.
        throw new Error("That account is already linked to a different verified MyDragyPro identity.");
    }
    const accountId = accountIds[0]
        || derivedAccountId(normalizedDiscord ? "discord" : "steam", normalizedDiscord || normalizedSteam);
    const existing = await loadIdentityAccount(accountId) || {};
    const existingDiscordIds = boundedUnique(existing.discord_ids || []);
    const existingSteamIds = boundedUnique(existing.steam_ids || []);
    if (normalizedDiscord && existingDiscordIds.length && !existingDiscordIds.includes(normalizedDiscord)) {
        throw new Error("This MyDragyPro identity already has a different Discord account linked.");
    }
    if (normalizedSteam && existingSteamIds.length && !existingSteamIds.includes(normalizedSteam)) {
        throw new Error("This MyDragyPro identity already has a different Steam account linked.");
    }
    const now = new Date().toISOString();
    const record = {
        version: 1,
        account_id: accountId,
        ac_guids: boundedUnique([...(existing.ac_guids || []), normalizedGuid]),
        discord_ids: boundedUnique([...existingDiscordIds, normalizedDiscord].filter(Boolean)),
        steam_ids: boundedUnique([...existingSteamIds, normalizedSteam].filter(Boolean)),
        created_at: existing.created_at || now,
        updated_at: now
    };
    const commands = [
        ["SET", identityAccountKey(accountId), JSON.stringify(record)],
        ["SET", identityAcKey(normalizedGuid), accountId]
    ];
    for (const value of record.discord_ids) commands.push(["SET", identityDiscordKey(value), accountId]);
    for (const value of record.steam_ids) commands.push(["SET", identitySteamKey(value), accountId]);
    commands.push(["INCR", RUN_RECORD_CACHE_VERSION_KEY]);
    await upstashPipeline(commands);
    runRecordResponseCache.clear();
    return record;
}
async function getHybridIdentity(acGuid, migrateLegacyDiscord = true) {
    const normalizedGuid = normalizeAcGuid(acGuid);
    if (!normalizedGuid) return null;
    const pointer = cleanAccountId(await upstashCommand("GET", identityAcKey(normalizedGuid)));
    if (pointer) {
        const account = await loadIdentityAccount(pointer);
        if (account) return account;
    }
    if (!migrateLegacyDiscord) return null;
    const legacyDiscord = await getDiscordLink(normalizedGuid);
    if (!legacyDiscord?.discord_id) return null;
    return linkVerifiedExternalIdentity({
        acGuid: normalizedGuid,
        discordId: legacyDiscord.discord_id
    });
}
function publicIdentityStatus(account) {
    const discordIds = boundedUnique(account?.discord_ids || []);
    const steamIds = boundedUnique(account?.steam_ids || []);
    const accountId = cleanAccountId(account?.account_id);
    return {
        verified: Boolean(accountId),
        discord_linked: discordIds.length > 0,
        steam_linked: steamIds.length > 0,
        leaderboard_key: accountId || null
    };
}
async function resolveRunIdentity(req, res, next) {
    const acGuid = normalizeAcGuid(req.body?.ac_guid || req.query?.ac_guid);
    if (!acGuid) {
        return res.status(400).json({ success: false, error: "Missing Assetto Corsa identity." });
    }
    try {
        const account = await getHybridIdentity(acGuid, true);
        req.mdpIdentity = {
            acGuid,
            accountId: cleanAccountId(account?.account_id),
            discordId: boundedUnique(account?.discord_ids || [])[0] || "",
            steamId: boundedUnique(account?.steam_ids || [])[0] || ""
        };
        return next();
    } catch (error) {
        console.error("[RUNS] Hybrid identity lookup unavailable:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            verification_unavailable: true,
            error: "Identity verification is temporarily unavailable."
        });
    }
}
// =========================================================
// Stage A dashboard administrator authentication
// =========================================================
app.use("/admin/auth", prepareAdminAuthResponse);
app.use("/admin/steam", prepareAdminAuthResponse);

// Steam admin sign-in is independent of Discord OAuth and never alters Steam
// leaderboard linking (/steam/login and /steam/callback).
app.get("/admin/steam/login", async (req, res) => {
    if (!adminSteamConfigured()) return sendAdminAuthPage(res, 503, {
        success: false, title: "Steam Sign-In Unavailable",
        message: "Steam administrator sign-in is not configured."
    });
    try {
        if (!await adminSteamRateAllowed(req, "login", 10)) return sendAdminAuthPage(res, 429, {
            success: false, title: "Too Many Sign-In Attempts",
            message: "Please wait a few minutes before trying Steam administrator sign-in again."
        });
        const state = randomUrlToken();
        const returnTo = adminSteamReturnTo(state);
        await upstashCommand("SET", adminSteamStateKey(state), JSON.stringify({
            version: 1, return_to: returnTo, created_at: Date.now()
        }), "EX", ADMIN_AUTH_STATE_TTL_SECONDS);
        setAdminSteamStateCookie(res, state);
        const authorize = new URL(STEAM_OPENID_URL);
        authorize.searchParams.set("openid.ns", "http://specs.openid.net/auth/2.0");
        authorize.searchParams.set("openid.mode", "checkid_setup");
        authorize.searchParams.set("openid.return_to", returnTo);
        authorize.searchParams.set("openid.realm", new URL(returnTo).origin + "/");
        authorize.searchParams.set("openid.identity", "http://specs.openid.net/auth/2.0/identifier_select");
        authorize.searchParams.set("openid.claimed_id", "http://specs.openid.net/auth/2.0/identifier_select");
        return res.redirect(302, authorize.toString());
    } catch (error) {
        console.error("[ADMIN STEAM] Login start failed:", error.response?.status || error.message);
        return sendAdminAuthPage(res, 503, {
            success: false, title: "Steam Sign-In Unavailable",
            message: "Secure sign-in state could not be created. Try again later."
        });
    }
});

app.get("/admin/steam/callback", async (req, res) => {
    const state = typeof req.query?.state === "string" ? req.query.state : "";
    const cookieState = parseRequestCookies(req)[ADMIN_STEAM_STATE_COOKIE] || "";
    clearAdminSteamStateCookie(res);
    if (!adminSteamConfigured()) return sendAdminAuthPage(res, 503, {
        success: false, title: "Steam Sign-In Unavailable", message: "Steam administrator sign-in is not configured."
    });
    if (!/^[A-Za-z0-9_-]{43}$/.test(state) || !secureEqualText(state, cookieState)) {
        return sendAdminAuthPage(res, 400, {
            success: false, title: "Invalid Sign-In State",
            message: "This Steam sign-in is invalid or expired. Start again from Administration."
        });
    }
    try {
        if (!await adminSteamRateAllowed(req, "callback", 20)) return sendAdminAuthPage(res, 429, {
            success: false, title: "Too Many Sign-In Attempts", message: "Wait before trying again."
        });
        // Atomic consume: exactly one callback may use this state, even on multiple workers.
        const stored = await upstashCommand("GETDEL", adminSteamStateKey(state));
        const record = parseStoredJson(stored, "Steam administrator state");
        const expectedReturnTo = adminSteamReturnTo(state);
        if (record?.version !== 1 || record?.return_to !== expectedReturnTo
            || !Number.isFinite(record?.created_at) || Date.now() - record.created_at > ADMIN_AUTH_STATE_TTL_SECONDS * 1000) {
            return sendAdminAuthPage(res, 400, {
                success: false, title: "Steam Sign-In Expired",
                message: "The sign-in request has expired or was already used. Start again."
            });
        }
        const steamId = validateAdminSteamAssertion(req.query, expectedReturnTo);
        if (!steamId) return sendAdminAuthPage(res, 400, {
            success: false, title: "Invalid Steam Response",
            message: "Steam did not return a valid authentication assertion."
        });
        // Never trust query-string identity alone. Steam validates the full signed assertion.
        const verification = new URLSearchParams();
        for (const [key, value] of Object.entries(req.query)) {
            if (key.startsWith("openid.") && typeof value === "string") verification.set(key, value);
        }
        verification.set("openid.mode", "check_authentication");
        const verified = await axios.post(STEAM_OPENID_URL, verification, {
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            timeout: 10000, responseType: "text"
        });
        if (!/(^|\n)is_valid\s*:\s*true\s*(\n|$)/i.test(String(verified.data || ""))) {
            throw new Error("Steam rejected the OpenID assertion.");
        }
        // Reject a signed assertion re-used with a different state (nonce replay).
        const nonceKey = `mydragypro:admin-steam-nonce:${sha256Text(req.query["openid.response_nonce"])}`;
        const claimedNonce = await upstashCommand("SET", nonceKey, "1", "NX", "EX", 900);
        if (claimedNonce !== "OK") return sendAdminAuthPage(res, 409, {
            success: false, title: "Steam Response Already Used", message: "Start a new Steam sign-in."
        });
        if (!secureEqualText(steamId, ADMIN_STEAM_ID)) {
            console.warn("[ADMIN STEAM] Denied a non-administrator Steam identity.");
            return sendAdminAuthPage(res, 403, {
                success: false, title: "Administrator Access Denied",
                message: "This Steam account is not the configured MyDragyPro administrator."
            });
        }
        const now = Date.now();
        const sessionToken = randomUrlToken();
        const session = {
            version: 1, is_admin: true, provider: "steam", steam_id: steamId,
            display_name: "Steam administrator", csrf_token: randomUrlToken(),
            created_at: now, expires_at: now + ADMIN_SESSION_TTL_SECONDS * 1000
        };
        const previousToken = adminSessionToken(req);
        const commands = [["SET", adminSessionKey(sessionToken), JSON.stringify(session), "EX", ADMIN_SESSION_TTL_SECONDS]];
        if (previousToken) commands.push(["DEL", adminSessionKey(previousToken)]);
        await upstashPipeline(commands);
        setAdminSessionCookie(res, sessionToken);
        console.log("[ADMIN STEAM] Verified administrator session created.");
        return sendAdminAuthPage(res, 200, {
            success: true, title: "Administrator Verified",
            message: "Your Steam account matches the configured administrator.",
            detail: "Your Administration session is active."
        });
    } catch (error) {
        console.error("[ADMIN STEAM] Verification unavailable:", error.response?.status || error.message);
        return sendAdminAuthPage(res, 503, {
            success: false, title: "Steam Sign-In Failed",
            message: "Steam identity could not be verified. Start a fresh sign-in later."
        });
    }
});

app.get("/admin/auth/login", async (req, res) => {
    if (!adminAuthConfigured()) {
        console.error("[ADMIN AUTH] Required OAuth, administrator, or Upstash configuration is missing.");
        return sendAdminAuthPage(res, 503, {
            success: false,
            title: "Administration Unavailable",
            message: "Administrator sign-in is not configured on the server.",
            detail: "Confirm CLIENT_ID, CLIENT_SECRET, MYDRAGYPRO_ADMIN_DISCORD_ID, the administrator callback, and Upstash settings."
        });
    }
    if (await oauthCooldownGate(res, seconds => sendAdminAuthPage(res, 429, {
        success: false, title: "Sign-In Temporarily Limited",
        message: `Discord is rate limiting new sign-ins. Try again in about ${seconds} seconds.`
    }))) return;
    try {
        const state = randomUrlToken();
        const stateRecord = {
            version: 1,
            created_at: Date.now(),
            redirect_uri: ADMIN_REDIRECT_URI,
            user_agent_hash: sha256Text(req.get("User-Agent") || "")
        };
        await upstashCommand(
            "SET",
            adminAuthStateKey(state),
            JSON.stringify(stateRecord),
            "EX",
            ADMIN_AUTH_STATE_TTL_SECONDS
        );
        return res.redirect(302, adminDiscordAuthorizeUrl(state));
    } catch (error) {
        console.error("[ADMIN AUTH] Could not start OAuth:", error.response?.status || error.message);
        return sendAdminAuthPage(res, 503, {
            success: false,
            title: "Sign-In Could Not Start",
            message: "The secure sign-in state could not be created. Please try again shortly."
        });
    }
});

app.get("/admin/auth/callback", async (req, res) => {
    const code = cleanText(req.query.code, 500);
    const state = cleanText(req.query.state, 100);
    if (req.query.error) {
        return sendAdminAuthPage(res, 400, {
            success: false,
            title: "Sign-In Cancelled",
            message: "Discord did not authorize administrator sign-in. No administrator session was created."
        });
    }
    if (!code || !/^[A-Za-z0-9_-]{43}$/.test(state)) {
        return sendAdminAuthPage(res, 400, {
            success: false,
            title: "Invalid Sign-In Response",
            message: "The Discord response is missing a valid authorization code or security state."
        });
    }
    if (!adminAuthConfigured()) {
        return sendAdminAuthPage(res, 503, {
            success: false,
            title: "Administration Unavailable",
            message: "Administrator sign-in is not configured on the server."
        });
    }
    if (await oauthCooldownGate(res, seconds => sendAdminAuthPage(res, 429, {
        success: false, title: "Sign-In Temporarily Limited",
        message: `Discord is rate limiting new sign-ins. Start a fresh login after about ${seconds} seconds.`
    }))) return;
    try {
        // GETDEL consumes the state exactly once, preventing callback replay.
        const storedState = await upstashCommand("GETDEL", adminAuthStateKey(state));
        const stateRecord = parseStoredJson(storedState, "administrator OAuth state");
        const expectedUserAgent = sha256Text(req.get("User-Agent") || "");
        if (stateRecord?.version !== 1
            || stateRecord?.redirect_uri !== ADMIN_REDIRECT_URI
            || !secureEqualText(stateRecord?.user_agent_hash, expectedUserAgent)) {
            return sendAdminAuthPage(res, 400, {
                success: false,
                title: "Sign-In Expired",
                message: "This administrator sign-in request is invalid, expired, or was already used. Start again from Service Control Center."
            });
        }

        if (!await claimDiscordOAuthCode(code)) {
            return sendAdminAuthPage(res, 409, {
                success: false, title: "Sign-In Already Used",
                message: "This Discord authorization response has already been processed. Start a new sign-in."
            });
        }
        const accessToken = await exchangeDiscordOAuthCode(code, ADMIN_REDIRECT_URI);
        const user = await fetchDiscordOAuthProfile(accessToken);
        const discordId = cleanText(user?.id, 30);
        if (!/^\d{5,30}$/.test(discordId)) {
            throw new Error("Discord returned an invalid user identity.");
        }
        if (!secureEqualText(discordId, MYDRAGYPRO_ADMIN_DISCORD_ID)) {
            const previousToken = adminSessionToken(req);
            if (previousToken) {
                await upstashCommand("DEL", adminSessionKey(previousToken)).catch(() => { });
            }
            clearAdminSessionCookie(res);
            console.warn(`[ADMIN AUTH] Access denied for Discord user ${discordId}.`);
            return sendAdminAuthPage(res, 403, {
                success: false,
                title: "Administrator Access Denied",
                message: "Discord sign-in succeeded, but this account is not the configured MyDragyPro administrator.",
                detail: "No administrator session was created."
            });
        }

        const now = Date.now();
        const sessionToken = randomUrlToken();
        const session = {
            version: 1,
            is_admin: true,
            discord_id: discordId,
            username: cleanText(user?.username, 80),
            display_name: cleanText(
                user?.global_name || user?.username,
                100
            ),
            csrf_token: randomUrlToken(),
            created_at: now,
            expires_at: now + (ADMIN_SESSION_TTL_SECONDS * 1000)
        };
        const previousToken = adminSessionToken(req);
        const commands = [
            [
                "SET",
                adminSessionKey(sessionToken),
                JSON.stringify(session),
                "EX",
                ADMIN_SESSION_TTL_SECONDS
            ]
        ];
        if (previousToken) commands.push(["DEL", adminSessionKey(previousToken)]);
        await upstashPipeline(commands);
        setAdminSessionCookie(res, sessionToken);
        console.log(`[ADMIN AUTH] Administrator session created for Discord user ${discordId}.`);
        return sendAdminAuthPage(res, 200, {
            success: true,
            title: "Administrator Verified",
            message: "Your Discord identity matches the configured MyDragyPro administrator.",
            detail: "Administrator authentication is active. Permanent run deletion is enabled in Historical Run Explorer."
        });
    } catch (error) {
        return respondToOAuthFailure(error, "admin", res, (seconds, status = 429) =>
            sendAdminAuthPage(res, status, {
                success: false, title: seconds ? "Discord Sign-In Rate Limited" : "Administrator Sign-In Failed",
                message: seconds
                    ? `Discord temporarily blocked OAuth. Start a fresh login after about ${seconds} seconds.`
                    : "Discord identity verification could not be completed. Start a new sign-in from Service Control Center."
            }));
    }
});

app.get("/admin/auth/session", async (req, res) => {
    if (!anyAdminAuthConfigured()) {
        clearAdminSessionCookie(res);
        return res.status(503).json({
            success: false,
            configured: false,
            discord_enabled: false,
            steam_enabled: false,
            authenticated: false,
            is_admin: false,
            error: "Administrator authentication is not configured."
        });
    }
    try {
        const { token, session } = await readAdminSession(req);
        if (!session) {
            if (token) {
                await upstashCommand("DEL", adminSessionKey(token)).catch(() => { });
                clearAdminSessionCookie(res);
            }
            return res.status(200).json({
                success: true,
                configured: true,
                discord_enabled: adminAuthConfigured(),
                steam_enabled: adminSteamConfigured(),
                authenticated: false,
                is_admin: false
            });
        }
        return res.status(200).json({
            success: true,
            configured: true,
            discord_enabled: adminAuthConfigured(),
            steam_enabled: adminSteamConfigured(),
            authenticated: true,
            is_admin: true,
            auth_provider: session.provider === "steam" ? "steam" : "discord",
            steam_user: session.provider === "steam" ? { id: session.steam_id, display_name: session.display_name } : null,
            discord_user: session.provider === "steam" ? null : {
                id: session.discord_id,
                username: session.username,
                display_name: session.display_name
            },
            csrf_token: session.csrf_token,
            expires_at: new Date(session.expires_at).toISOString(),
            deletion_enabled: RUN_STORAGE_ENABLED
        });
    } catch (error) {
        console.error("[ADMIN AUTH] Session check failed:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            configured: true,
            authenticated: false,
            is_admin: false,
            error: "Administrator session verification is temporarily unavailable."
        });
    }
});

app.post("/admin/auth/logout", async (req, res) => {
    if (!requestOriginMatchesHost(req)) {
        return res.status(403).json({ success: false, error: "Invalid request origin." });
    }
    try {
        const { token, session } = await readAdminSession(req);
        if (session) {
            const suppliedCsrf = String(req.get("X-CSRF-Token") || "");
            if (!suppliedCsrf || !secureEqualText(suppliedCsrf, session.csrf_token)) {
                return res.status(403).json({ success: false, error: "Invalid CSRF token." });
            }
        }
        if (token) await upstashCommand("DEL", adminSessionKey(token));
        clearAdminSessionCookie(res);
        return res.status(200).json({ success: true, authenticated: false, is_admin: false });
    } catch (error) {
        console.error("[ADMIN AUTH] Sign-out failed:", error.response?.status || error.message);
        return res.status(503).json({ success: false, error: "Administrator sign-out is temporarily unavailable." });
    }
});

// =========================================================
// Existing Discord authentication
// =========================================================
app.get("/login", async (req, res) => {
    const acGuid =
        normalizeAcGuid(req.query.ac_guid);
    if (!acGuid) {
        return res.status(400).send(
            "Missing or invalid Assetto Corsa identity."
        );
    }
    if (await oauthCooldownGate(res, seconds => res.status(429).send(
        `Discord sign-in temporarily limited; try again in about ${seconds} seconds.`))) return;
    const url =
        `https://discord.com/oauth2/authorize` +
        `?client_id=${encodeURIComponent(CLIENT_ID)}` +
        `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}` +
        `&response_type=code` +
        `&scope=identify` +
        `&state=${encodeURIComponent(acGuid)}`;
    return res.redirect(url);
});
function renderAuthPage({ success, title, message, provider = "Discord" }) {
    const accent = success ? "#55d68b" : "#ff5c70";
    const icon = success ? "\u2713" : "!";
    const status = success ? `${provider} Connected` : "Connection Failed";
    return `<!DOCTYPE html>
<html lang="en">
<head>
 <meta charset="UTF-8">
 <meta name="viewport" content="width=device-width, initial-scale=1">
 <meta name="theme-color" content="#090b12">
 <title>${title}</title>
 <style>
 * { box-sizing: border-box; }
 html, body { margin: 0; min-height: 100%; }
 body {
 min-height: 100vh;
 display: flex;
 align-items: center;
 justify-content: center;
 padding: 24px;
 color: #f4f6ff;
 background:
 radial-gradient(circle at 20% 10%, rgba(88,101,242,.22), transparent 35%),
 radial-gradient(circle at 80% 90%, rgba(39,201,123,.13), transparent 35%),
 linear-gradient(145deg, #080a10, #111521);
 font-family: Inter, "Segoe UI", Arial, sans-serif;
 }
 .card {
 width: min(440px, 100%);
 padding: 38px 32px 30px;
 text-align: center;
 background: rgba(18,22,34,.92);
 border: 1px solid rgba(255,255,255,.09);
 border-radius: 24px;
 box-shadow: 0 24px 70px rgba(0,0,0,.55);
 backdrop-filter: blur(16px);
 }
 .brand {
 display: flex;
 align-items: center;
 justify-content: center;
 gap: 11px;
 margin-bottom: 28px;
 }
 .brand-mark {
 width: 42px;
 height: 42px;
 display: grid;
 place-items: center;
 color: #fff;
 font-size: 15px;
 font-weight: 900;
 letter-spacing: -.5px;
 border-radius: 12px;
 background: linear-gradient(135deg, #5865f2, #7447ff);
 box-shadow: 0 8px 28px rgba(88,101,242,.38);
 }
 .brand-name {
 font-size: 21px;
 font-weight: 800;
 letter-spacing: -.4px;
 }
 .brand-name span { color: #8a93ff; }
 .status-icon {
 width: 72px;
 height: 72px;
 display: grid;
 place-items: center;
 margin: 0 auto 22px;
 color: ${accent};
 font-size: 37px;
 font-weight: 800;
 border: 2px solid ${accent};
 border-radius: 50%;
 background: ${success ? "rgba(85,214,139,.10)" : "rgba(255,92,112,.10)"};
 box-shadow: 0 0 35px ${success ? "rgba(85,214,139,.16)" : "rgba(255,92,112,.16)"};
 }
 .eyebrow {
 margin-bottom: 8px;
 color: ${accent};
 font-size: 12px;
 font-weight: 800;
 letter-spacing: 1.6px;
 text-transform: uppercase;
 }
 h1 {
 margin: 0 0 12px;
 font-size: 28px;
 line-height: 1.15;
 }
 .message {
 margin: 0 auto;
 max-width: 340px;
 color: #aeb5c8;
 font-size: 15px;
 line-height: 1.65;
 }
 button {
 width: 100%;
 margin-top: 28px;
 padding: 14px 20px;
 color: #fff;
 font: inherit;
 font-weight: 750;
 cursor: pointer;
 border: 0;
 border-radius: 12px;
 background: linear-gradient(135deg, #5865f2, #7549f5);
 box-shadow: 0 10px 28px rgba(88,101,242,.28);
 transition: transform .15s ease, filter .15s ease;
 }
 button:hover { transform: translateY(-1px); filter: brightness(1.08); }
 button:active { transform: translateY(0); }
 .close-note {
 min-height: 18px;
 margin-top: 12px;
 color: #777f93;
 font-size: 12px;
 }
 .footer {
 margin-top: 24px;
 padding-top: 20px;
 color: #666e82;
 font-size: 11px;
 border-top: 1px solid rgba(255,255,255,.07);
 }
 </style>
</head>
<body>
 <main class="card">
 <div class="brand">
 <div class="brand-mark">MDP</div>
 <div class="brand-name">MyDragy<span>Pro</span></div>
 </div>
 <div class="status-icon">${icon}</div>
 <div class="eyebrow">${status}</div>
 <h1>${title}</h1>
 <p class="message">${message}</p>
 <button type="button" onclick="closeAuthWindow()">Close Window</button>
 <div class="close-note" id="closeNote">You can safely return to MyDragyPro.</div>
 <div class="footer">Secure authentication powered by ${provider}</div>
 </main>
 <script>
 function closeAuthWindow() {
 window.close();
 setTimeout(function () {
 document.getElementById("closeNote").textContent =
 "Your browser prevented automatic closing. You can close this tab manually.";
 }, 300);
 }
 </script>
</body>
</html>`;
}
const evoDiscordCallback = installEvoAuthRoutes({
    app, axios, upstashCommand, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI,
    UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN,
    oauthCooldownGate, respondToOAuthFailure, claimDiscordOAuthCode,
    exchangeDiscordOAuthCode, fetchDiscordOAuthProfile
});
app.get("/callback", async (req, res) => {
    // EVO's one-time device state is isolated from CSP and updater AC GUIDs.
    const evoState = typeof req.query.state === "string" ? req.query.state : "";
    if (evoState.startsWith("evo2."))
        return evoDiscordCallback(req, res, evoState, req.query.code);
    if (await oauthCooldownGate(res, seconds => res.status(429).type("html").send(renderAuthPage({
        success: false, title: "Discord Rate Limited",
        message: `Start a new sign-in after about ${seconds} seconds.`
    })))) return;
    let updaterStateInProgress = "";
    try {
        const code = cleanText(
            req.query.code,
            500
        );
        const rawState = cleanText(req.query.state, 500);
        let acGuid = "";
        let updaterAuth = null;
        let updaterStateToken = "";
        if (rawState.startsWith("mdp2.")) {
            updaterStateToken = rawState.slice(5);
            if (!/^[A-Za-z0-9_-]{40,100}$/.test(updaterStateToken)) {
                return res.status(400).send("Invalid or expired updater authorization state.");
            }
            const storedState = await upstashCommand("GET", updateAuthStateKey(updaterStateToken));
            updaterAuth = parseStoredJson(storedState, "updater OAuth state");
            acGuid = normalizeAcGuid(updaterAuth?.ac_guid);
            if (!acGuid || updaterAuth?.status !== "pending") {
                return res.status(400).send("Invalid or expired updater authorization state.");
            }
        } else {
            // Preserve the existing login flow. Protected updater downloads use
            // the opaque mdp2 state above, not this legacy identity state.
            acGuid = normalizeAcGuid(rawState);
        }
        if (!code || !acGuid) {
            return res.status(400).send("Missing OAuth code or Assetto Corsa identity.");
        }
        if (!await claimDiscordOAuthCode(code)) {
            return res.status(409).send("This Discord sign-in response was already processed. Start a new login.");
        }
        if (updaterStateToken) {
            if (!await claimUpdaterOAuthState(updaterStateToken)) {
                return res.status(409).send("Updater sign-in is already in progress or completed.");
            }
            updaterStateInProgress = updaterStateToken;
        }
        const accessToken = await exchangeDiscordOAuthCode(code, REDIRECT_URI);
        const user = await fetchDiscordOAuthProfile(accessToken);
        const discordId = cleanText(user?.id, 30);
        // Save durably before displaying OAuth success.
        await saveDiscordLink(
            acGuid,
            discordId
        );
        if (updaterAuth && updaterStateToken) {
            if (!await finishUpdaterOAuthState(updaterStateToken, "complete", discordId)) {
                throw new Error("Updater authorization expired before completion.");
            }
            updaterStateInProgress = "";
        }
        console.log(
            `[AUTH] OAuth link stored durably: ` +
            `ac_guid=${JSON.stringify(acGuid)} ` +
            `discord_id=${discordId}`
        );
        return res
            .status(200)
            .type("html")
            .send(renderAuthPage({
                success: true,
                title: "Authentication Complete",
                message: "Your Discord account has been securely connected to MyDragyPro. You can now close this window and return to the app."
            }));
    } catch (error) {
        // Once the one-time code has been attempted, never replay it. Signal
        // failure to polling updater clients instead of leaving them pending.
        const summary = oauthErrorSummary(error, "csp-updater");
        const duration = summary.rateLimited ? Math.max(30, summary.retryAfter) : 0;
        if (updaterStateInProgress) {
            await finishUpdaterOAuthState(updaterStateInProgress, "failed", "", duration)
                .catch(() => console.error("[OAUTH] Could not mark updater authorization as failed."));
        }
        return respondToOAuthFailure(error, "csp-updater", res, (seconds, status = 429) =>
            res.status(status).type("html").send(renderAuthPage({
                success: false,
                title: seconds ? "Discord Rate Limited" : "Authentication Failed",
                message: seconds
                    ? `Discord temporarily blocked authentication. Start a new sign-in after about ${seconds} seconds.`
                    : "We could not connect your Discord account. Close this window, return to MyDragyPro, and try a new authentication process."
            })));
    }
});
app.get("/check", async (req, res) => {
    const acGuid =
        normalizeAcGuid(req.query.ac_guid);
    if (!acGuid) {
        return res.status(400).json({
            authenticated: false,
            discord_id: null,
            error: "Missing Assetto Corsa identity."
        });
    }
    try {
        const link =
            await getDiscordLink(acGuid);
        console.log(
            `[AUTH] Discord link check: ` +
            `ac_guid=${JSON.stringify(acGuid)} ` +
            `authenticated=${Boolean(link)} ` +
            `source=${link?.source || "none"}`
        );
        return res.json({
            authenticated: Boolean(link?.discord_id),
            discord_id:
                link?.discord_id || null
        });
    } catch (error) {
        console.error(
            "[AUTH] Discord link verification unavailable:",
            error.response?.status || error.message,
            error.response?.data || ""
        );
        // Do not incorrectly report the user as unlinked
        // when the durable store itself is unavailable.
        return res.status(503).json({
            authenticated: false,
            discord_id: null,
            verification_unavailable: true,
            error:
                "Discord-link verification is temporarily unavailable."
        });
    }
});

// =========================================================
// Steam OpenID account linking (leaderboards only)
// =========================================================
app.get("/steam/login", async (req, res) => {
    const acGuid = normalizeAcGuid(req.query.ac_guid);
    if (!acGuid) return res.status(400).send("Missing or invalid Assetto Corsa identity.");
    try {
        const state = randomUrlToken(32);
        const returnTo = new URL(STEAM_REDIRECT_URI);
        returnTo.searchParams.set("state", state);
        const realm = `${returnTo.protocol}//${returnTo.host}/`;
        await upstashCommand(
            "SET",
            steamAuthStateKey(state),
            JSON.stringify({ version: 1, ac_guid: acGuid, created_at: nowUnixSeconds() }),
            "EX",
            STEAM_AUTH_STATE_TTL_SECONDS
        );
        const authorize = new URL(STEAM_OPENID_URL);
        authorize.searchParams.set("openid.ns", "http://specs.openid.net/auth/2.0");
        authorize.searchParams.set("openid.mode", "checkid_setup");
        authorize.searchParams.set("openid.return_to", returnTo.toString());
        authorize.searchParams.set("openid.realm", realm);
        authorize.searchParams.set("openid.identity", "http://specs.openid.net/auth/2.0/identifier_select");
        authorize.searchParams.set("openid.claimed_id", "http://specs.openid.net/auth/2.0/identifier_select");
        return res.redirect(authorize.toString());
    } catch (error) {
        console.error("[STEAM AUTH] Login start failed:", error.response?.status || error.message);
        return res.status(503).send("Steam linking is temporarily unavailable.");
    }
});

app.get("/steam/callback", async (req, res) => {
    try {
        const state = cleanText(req.query.state, 120);
        if (!/^[A-Za-z0-9_-]{40,100}$/.test(state)) throw new Error("Invalid or expired Steam authorization state.");
        const [storedState] = await upstashPipeline([
            ["GET", steamAuthStateKey(state)],
            ["DEL", steamAuthStateKey(state)]
        ]);
        const authState = parseStoredJson(storedState, "Steam authorization state");
        const acGuid = normalizeAcGuid(authState?.ac_guid);
        if (!acGuid) throw new Error("Invalid or expired Steam authorization state.");

        const mode = String(req.query["openid.mode"] || "");
        const claimedId = String(req.query["openid.claimed_id"] || "");
        const identity = String(req.query["openid.identity"] || "");
        if (mode !== "id_res" || !claimedId || claimedId !== identity) {
            throw new Error("Steam did not return a valid OpenID identity assertion.");
        }
        const steamMatch = claimedId.match(/^https?:\/\/steamcommunity\.com\/openid\/id\/(7656119\d{10})$/);
        const steamId = cleanSteamId(steamMatch?.[1]);
        if (!steamId) throw new Error("Steam returned an invalid SteamID64.");

        const verification = new URLSearchParams();
        for (const [key, value] of Object.entries(req.query || {})) {
            if (key.startsWith("openid.")) verification.set(key, String(value));
        }
        verification.set("openid.mode", "check_authentication");
        const verified = await axios.post(STEAM_OPENID_URL, verification, {
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            timeout: 10000,
            responseType: "text"
        });
        if (!/(^|\n)is_valid\s*:\s*true\s*(\n|$)/i.test(String(verified.data || ""))) {
            throw new Error("Steam rejected the OpenID verification response.");
        }
        await linkVerifiedExternalIdentity({ acGuid, steamId });
        console.log(`[STEAM AUTH] Verified Steam link stored for ac_guid=${JSON.stringify(acGuid)}.`);
        return res.status(200).type("html").send(renderAuthPage({
            success: true,
            provider: "Steam",
            title: "Steam Account Connected",
            message: "Your Steam account has been verified for MyDragyPro Records. You can close this window and return to the app."
        }));
    } catch (error) {
        console.error("[STEAM AUTH] Callback failed:", error.response?.status || error.message);
        return res.status(400).type("html").send(renderAuthPage({
            success: false,
            provider: "Steam",
            title: "Steam Connection Failed",
            message: "We could not verify your Steam account. Close this window, return to MyDragyPro, and try again."
        }));
    }
});

app.get("/identity/check", async (req, res) => {
    noStore(res);
    const acGuid = normalizeAcGuid(req.query.ac_guid);
    if (!acGuid) {
        return res.status(400).json({ success: false, verified: false, discord_linked: false, steam_linked: false, error: "Missing Assetto Corsa identity." });
    }
    try {
        const account = await getHybridIdentity(acGuid, true);
        return res.json({ success: true, ...publicIdentityStatus(account) });
    } catch (error) {
        console.error("[IDENTITY] Status lookup failed:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            verified: false,
            discord_linked: false,
            steam_linked: false,
            verification_unavailable: true,
            error: "Identity verification is temporarily unavailable."
        });
    }
});
app.get("/config", async (_req, res) => {
    noStore(res);
    const config = await getOnlineConfig();
    return res.status(200).json({
        success: true,
        server_time: nowUnixSeconds(),
        source: onlineConfigCache.source,
        config: publicOnlineConfig(config)
    });
});

// Announcement Center administration is deliberately separate from all other
// operational configuration. Publishing rewrites only the two announcement
// fields and leaves every other stored Upstash setting unchanged.
app.get("/admin/announcements", async (req, res) => {
    noStore(res);
    try {
        // Read-only admin GET: browsers normally omit Origin on same-origin GETs.
        // Verify the admin session, as /admin/features/config already does.
        const { session } = await readAdminSession(req);
        if (!session) return res.status(401).json({ success: false, error: "Administrator sign-in required." });
        const config = await getOnlineConfig(true);
        return res.json({
            success: true,
            announcements: config.announcements,
            count: config.announcements.length,
            config_version: config.version,
            server_time: nowUnixSeconds()
        });
    } catch (error) {
        console.error("[ANNOUNCEMENTS] Admin read failed:", error.response?.status || error.message);
        return res.status(503).json({ success: false, error: "Announcements are temporarily unavailable." });
    }
});

app.put("/admin/announcements", requireAdminRunDeletion, express.json({ limit: "64kb" }), async (req, res) => {
    noStore(res);
    try {
        const now = nowUnixSeconds();
        const announcements = normalizeAnnouncementList(req.body?.announcements, {
            strict: true,
            generateIds: true,
            now
        });
        const stored = await upstashCommand("GET", ONLINE_CONFIG_KEY);
        const parsed = parseStoredJson(stored, "online configuration");
        const next = parsed && typeof parsed === "object" && !Array.isArray(parsed)
            ? { ...parsed }
            : JSON.parse(JSON.stringify(DEFAULT_ONLINE_CONFIG));
        next.announcements = announcements;
        next.announcement = legacyAnnouncementMirror(announcements);
        next.version = Math.max(1, Math.floor(Number(next.version) || DEFAULT_ONLINE_CONFIG.version)) + 1;
        await upstashCommand("SET", ONLINE_CONFIG_KEY, JSON.stringify(next));
        const validated = validateOnlineConfig(next);
        onlineConfigCache = {
            config: validated,
            loadedAtMs: Date.now(),
            source: "upstash_admin_publish",
            lastError: ""
        };
        return res.json({
            success: true,
            announcements: validated.announcements,
            count: validated.announcements.length,
            config_version: validated.version,
            server_time: now
        });
    } catch (error) {
        const validation = /announcement|array|title|message|maximum|duplicated|invalid ID/i.test(String(error.message));
        console.error("[ANNOUNCEMENTS] Publish failed:", error.response?.status || error.message);
        return res.status(validation ? 400 : 503).json({
            success: false,
            error: validation ? error.message : "Announcements could not be published."
        });
    }
});


// v3.0.73 feature governance: separate from legacy /config to protect older clients.
// Daily Trial decisions use a dedicated top-level map so older clients can keep
// consuming Guest/Basic/Plus/Pro policy data without understanding the new tier.
const FEATURE_POLICY_KEY = "mydragypro:config:feature-access:v1";
const FEATURE_POLICY_HISTORY_PREFIX = `${FEATURE_POLICY_KEY}:history:revision:`;
const FEATURE_POLICY_CACHE_MS = 60 * 1000;
let featurePolicyCache = { value: { schema: 1, features: {}, servers: {} }, at: 0 };

// Reaffirming a baseline is a metadata-only governance operation. Archive the
// exact prior revision and replace the current record in one Redis transaction,
// but only if the policy has not changed since it was verified.
const REAFFIRM_FEATURE_BASELINE_SCRIPT = `
local current = redis.call("GET", KEYS[1])
if current ~= ARGV[1] then
  return 0
end
local archived = redis.call("GET", KEYS[2])
if archived and archived ~= ARGV[2] then
  return -1
end
redis.call("SET", KEYS[2], ARGV[2])
redis.call("SET", KEYS[1], ARGV[3])
return 1
`;

// Publishing a new policy also archives the exact policy it replaces. This
// preserves revision 12 (and every later revision) instead of relying on a
// non-atomic GET followed by SET.
const PUBLISH_FEATURE_POLICY_SCRIPT = `
local current = redis.call("GET", KEYS[1])
if current ~= ARGV[1] then
  return 0
end
local archived = redis.call("GET", KEYS[2])
if archived and archived ~= ARGV[2] then
  return -1
end
redis.call("SET", KEYS[2], ARGV[2])
redis.call("SET", KEYS[1], ARGV[3])
return 1
`;

function featurePolicyHistoryKey(revision) {
  return `${FEATURE_POLICY_HISTORY_PREFIX}${revision}`;
}

// The same remote Lua registry used by the game client remains authoritative
// for sponsored-server identity, tier and expiry. Keep this integration
// separate from feature-policy storage: registry membership never grants a
// player entitlement; it only identifies scopes an administrator may govern.
const SPONSORED_TRACKS_REGISTRY_URL = String(
  process.env.SPONSORED_TRACKS_REGISTRY_URL
  || "https://gist.githubusercontent.com/raw/7441cdff25678bd749e1f1234b7e9353/sponsored_tracks.lua"
).trim();
const SPONSORED_TRACKS_REGISTRY_CACHE_MS = Math.max(
  30 * 1000,
  Math.min(15 * 60 * 1000, Number(process.env.SPONSORED_TRACKS_REGISTRY_CACHE_MS) || 5 * 60 * 1000)
);
const SPONSORED_TRACKS_REGISTRY_TIMEOUT_MS = Math.max(
  2000,
  Math.min(20000, Number(process.env.SPONSORED_TRACKS_REGISTRY_TIMEOUT_MS) || 8000)
);
const SPONSORED_TRACKS_REGISTRY_MAX_BYTES = 256 * 1024;
let sponsoredTracksRegistryCache = { servers: [], fetchedAt: 0 };

function decodeLuaRegistryString(value) {
  return String(value || "").replace(/\\(x[0-9a-fA-F]{2}|[0-9]{1,3}|.)/gs, (_match, escaped) => {
    if (/^x[0-9a-fA-F]{2}$/.test(escaped)) return String.fromCharCode(Number.parseInt(escaped.slice(1), 16));
    if (/^[0-9]{1,3}$/.test(escaped)) return String.fromCharCode(Math.min(255, Number.parseInt(escaped, 10)));
    return ({ a: "\x07", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\x0b" })[escaped] ?? escaped;
  });
}

function registryText(value, maximum) {
  return String(value || "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, maximum);
}

function registryExpiryEndMs(value) {
  const text = String(value || "").trim();
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const start = Date.UTC(year, month - 1, day);
  const date = new Date(start);
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) return null;
  return start + (24 * 60 * 60 * 1000) - 1;
}

function parseSponsoredTracksRegistry(luaSource, nowMs = Date.now()) {
  const source = String(luaSource || "");
  if (!source.trim() || Buffer.byteLength(source, "utf8") > SPONSORED_TRACKS_REGISTRY_MAX_BYTES) {
    throw new Error("Sponsored-server registry response was empty or too large");
  }
  const entryPattern = /\[\s*(["'])([a-f0-9]{64})\1\s*\]\s*=\s*\{([\s\S]*?)\}\s*,?/gi;
  const fieldPattern = /\b(expiresAt|sponsor|note|tier|join)\s*=\s*(["'])((?:\\.|(?!\2)[\s\S])*)\2/g;
  const servers = [];
  const seen = new Set();
  let entryMatch;
  while ((entryMatch = entryPattern.exec(source)) !== null) {
    const digest = entryMatch[2].toLowerCase();
    if (seen.has(digest)) throw new Error("Sponsored-server registry contains a duplicate digest");
    seen.add(digest);
    const fields = {};
    fieldPattern.lastIndex = 0;
    let fieldMatch;
    while ((fieldMatch = fieldPattern.exec(entryMatch[3])) !== null) {
      fields[fieldMatch[1]] = decodeLuaRegistryString(fieldMatch[3]);
    }
    const name = registryText(fields.sponsor, 240);
    const note = registryText(fields.note, 240);
    const tier = String(fields.tier || "").trim().toLowerCase();
    const expiresAt = String(fields.expiresAt || "").trim();
    const expiryEndMs = registryExpiryEndMs(expiresAt);
    if (!name || !["basic", "plus"].includes(tier) || expiryEndMs === null) {
      throw new Error(`Sponsored-server registry entry ${digest.slice(0, 12)} is invalid`);
    }
    // An expiry date remains active through 23:59:59.999 UTC on that date.
    if (nowMs <= expiryEndMs) {
      servers.push({ digest, name, note, tier, expires_at: expiresAt });
    }
  }
  if (!seen.size) throw new Error("Sponsored-server registry did not contain any recognized entries");
  return servers.sort((left, right) => left.name.localeCompare(right.name) || left.digest.localeCompare(right.digest));
}

async function readSponsoredTracksRegistry({ forceRefresh = false } = {}) {
  if (!forceRefresh
      && sponsoredTracksRegistryCache.fetchedAt
      && Date.now() - sponsoredTracksRegistryCache.fetchedAt < SPONSORED_TRACKS_REGISTRY_CACHE_MS) {
    return sponsoredTracksRegistryCache;
  }
  let parsedUrl;
  try { parsedUrl = new URL(SPONSORED_TRACKS_REGISTRY_URL); }
  catch { throw new Error("Sponsored-server registry URL is invalid"); }
  if (parsedUrl.protocol !== "https:") throw new Error("Sponsored-server registry URL must use HTTPS");
  const response = await axios.get(parsedUrl.toString(), {
    responseType: "text",
    timeout: SPONSORED_TRACKS_REGISTRY_TIMEOUT_MS,
    maxContentLength: SPONSORED_TRACKS_REGISTRY_MAX_BYTES,
    maxBodyLength: SPONSORED_TRACKS_REGISTRY_MAX_BYTES,
    headers: { Accept: "text/plain, text/x-lua;q=0.9, */*;q=0.1" }
  });
  const servers = parseSponsoredTracksRegistry(response.data);
  sponsoredTracksRegistryCache = { servers, fetchedAt: Date.now() };
  return sponsoredTracksRegistryCache;
}

// Only these IDs are active governance rows. Legacy IDs remain accepted and
// round-tripped so existing policy history and older clients keep working.
const FEATURE_POLICY_ACTIVE_IDS = Object.freeze([
  "miniMap", "runHistory", "tireTemps", "sessionTracker", "gripDisplay",
  "reactionTime", "zmaxAutoLaunch", "liveRunSlip", "powertrain", "pedalsDisplay",
  "runCardSettings", "teleportManagerSettings", "tronMode", "startGuide", "cruiseControl",
  "oncomingTraffic", "convoy", "watchSpectate", "pedalTelemetryGraphs", "sessionStats",
  "policeMode", "cameraPresets", "trackEffects", "paintModes", "myHesiOtherDrivers",
  "raceMessenger", "gameChat", "broadcastDirector", "purpleAdvantage", "remotePhoneBridge",
  "autoSteer", "autoFollow", "afkProtection", "voiceRecognition", "handsFreeChat",
  "sessionSummaryExport", "sessionTeleportTracking"
]);
const FEATURE_POLICY_LEGACY_IDS = Object.freeze([
  "controlCenterPro", "controlCenterPlus", "controlCenterTireTemps",
  "teleportManager", "teleportSidebar", "dragySlips"
]);
const FEATURE_POLICY_IDS = new Set([
  ...FEATURE_POLICY_ACTIVE_IDS,
  ...FEATURE_POLICY_LEGACY_IDS
]);
const FEATURE_BASELINE_RULES = Object.freeze({
  controlCenterPro: { guest:false, pro:true, dev:true, basic:false, plus:false },
  controlCenterPlus: { guest:false, pro:true, dev:true, basic:false, plus:true },
  controlCenterTireTemps: { guest:false, pro:true, dev:true, basic:false, plus:true },
  teleportManager: { guest:false, pro:true, dev:true, basic:false, plus:true },
  teleportSidebar: { guest:false, pro:true, dev:true, basic:false, plus:true },
  dragySlips: { guest:false, pro:true, dev:true, basic:false, plus:true },
  miniMap: { guest:false, pro:true, dev:true, basic:false, plus:true },
  runHistory: { guest:false, pro:true, dev:true, basic:false, plus:true },
  tireTemps: { guest:false, pro:true, dev:true, basic:true, plus:true },
  sessionTracker: { guest:false, pro:true, dev:true, basic:false, plus:true },
  gripDisplay: { guest:false, pro:true, dev:true, basic:false, plus:false },
  reactionTime: { guest:false, pro:true, dev:true, basic:false, plus:true },
  zmaxAutoLaunch: { guest:false, pro:true, dev:true, basic:false, plus:false },
  liveRunSlip: { guest:false, pro:true, dev:true, basic:false, plus:true },
  powertrain: { guest:true, pro:true, dev:true, basic:true, plus:true },
  pedalsDisplay: { guest:false, pro:true, dev:true, basic:false, plus:true },
  runCardSettings: { guest:false, pro:true, dev:true, basic:false, plus:true },
  teleportManagerSettings: { guest:false, pro:true, dev:true, basic:false, plus:false },
  tronMode: { guest:false, pro:true, dev:true, basic:false, plus:true },
  startGuide: { guest:false, pro:true, dev:true, basic:false, plus:false },
  cruiseControl: { guest:false, pro:true, dev:true, basic:false, plus:true },
  oncomingTraffic: { guest:false, pro:true, dev:true, basic:false, plus:true },
  convoy: { guest:false, pro:true, dev:true, basic:false, plus:true },
  watchSpectate: { guest:false, pro:true, dev:true, basic:false, plus:true },
  pedalTelemetryGraphs: { guest:false, pro:true, dev:true, basic:false, plus:true },
  sessionStats: { guest:false, pro:true, dev:true, basic:false, plus:true },
  policeMode: { guest:false, pro:true, dev:true, basic:false, plus:true },
  cameraPresets: { guest:false, pro:true, dev:true, basic:false, plus:true },
  trackEffects: { guest:false, pro:true, dev:true, basic:false, plus:true },
  paintModes: { guest:false, pro:true, dev:true, basic:false, plus:false },
  myHesiOtherDrivers: { guest:false, pro:true, dev:true, basic:false, plus:false },
  raceMessenger: { guest:false, pro:true, dev:true, basic:true, plus:true },
  gameChat: { guest:false, pro:true, dev:true, basic:true, plus:true },
  broadcastDirector: { guest:false, pro:true, dev:true, basic:false, plus:true },
  purpleAdvantage: { guest:false, pro:true, dev:true, basic:false, plus:true },
  remotePhoneBridge: { guest:false, pro:true, dev:true, basic:false, plus:true },
  autoSteer: { guest:false, pro:true, dev:true, basic:false, plus:false },
  autoFollow: { guest:false, pro:true, dev:true, basic:false, plus:false },
  afkProtection: { guest:false, pro:true, dev:true, basic:false, plus:false },
  voiceRecognition: { guest:false, pro:true, dev:true, basic:false, plus:false },
  handsFreeChat: { guest:false, pro:true, dev:true, basic:false, plus:false },
  sessionSummaryExport: { guest:false, pro:true, dev:true, basic:false, plus:false },
  sessionTeleportTracking: { guest:false, pro:true, dev:true, basic:false, plus:false }
});
const FEATURE_TRIAL_RULES = Object.freeze({
  miniMap: true,
  runHistory: false,
  tireTemps: true,
  sessionTracker: true,
  gripDisplay: false,
  reactionTime: false,
  zmaxAutoLaunch: false,
  liveRunSlip: true,
  powertrain: true,
  pedalsDisplay: true,
  runCardSettings: true,
  teleportManagerSettings: true,
  tronMode: false,
  startGuide: false,
  cruiseControl: true,
  oncomingTraffic: true,
  convoy: true,
  watchSpectate: true,
  pedalTelemetryGraphs: true,
  sessionStats: true,
  policeMode: true,
  cameraPresets: true,
  trackEffects: true,
  paintModes: true,
  myHesiOtherDrivers: true,
  raceMessenger: true,
  gameChat: true,
  broadcastDirector: false,
  purpleAdvantage: false,
  remotePhoneBridge: false,
  autoSteer: false,
  autoFollow: false,
  afkProtection: false,
  voiceRecognition: false,
  handsFreeChat: false,
  sessionSummaryExport: false,
  sessionTeleportTracking: false
});
const FEATURE_BASELINE_CORE = Object.freeze({
  schema: 1,
  id: "mydragypro-v3.0.73-feature-governance-r13-online-trial",
  governable_ids: FEATURE_POLICY_ACTIVE_IDS,
  governable_tiers: ["guest", "trial", "basic", "plus", "pro"],
  legacy_compatibility_ids: FEATURE_POLICY_LEGACY_IDS,
  rules: FEATURE_BASELINE_RULES,
  // These values remain the client-safe fallback when no explicit online
  // Daily Trial decision is available.
  trial_rules: FEATURE_TRIAL_RULES
});
const FEATURE_BASELINE = Object.freeze({
  ...FEATURE_BASELINE_CORE,
  sha256: crypto.createHash("sha256").update(JSON.stringify(FEATURE_BASELINE_CORE), "utf8").digest("hex")
});

function validateFeatureGovernance(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const revision = Number(raw.revision);
  const publishedAt = String(raw.published_at || "").trim();
  const baselineSha256 = String(raw.baseline_sha256 || "").trim().toLowerCase();
  if (!Number.isSafeInteger(revision) || revision < 1) return null;
  if (!publishedAt || Number.isNaN(Date.parse(publishedAt))) return null;
  if (!/^[a-f0-9]{64}$/.test(baselineSha256)) return null;
  return { revision, published_at: publishedAt, baseline_sha256: baselineSha256 };
}
function validateFeaturePolicy(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw) || raw.schema !== 1) throw new Error("Invalid feature policy schema");
  const cleanFeatures = (features, allowedTiers) => {
    if (!features || typeof features !== "object" || Array.isArray(features)) throw new Error("Invalid feature permissions");
    const clean = {};
    for (const [name, tiers] of Object.entries(features)) {
      if (!FEATURE_POLICY_IDS.has(name) || !tiers || typeof tiers !== "object" || Array.isArray(tiers)) throw new Error("Unknown feature permission");
      const cleanTiers = {};
      for (const [tier, value] of Object.entries(tiers)) {
        if (!allowedTiers.includes(tier) || typeof value !== "boolean") throw new Error("Invalid feature tier");
        if (name === "zmaxAutoLaunch" && tier !== "pro" && value === true) throw new Error("ZMAX Automatic Launch is Pro-only");
        cleanTiers[tier] = value;
      }
      if (Object.keys(cleanTiers).length) clean[name] = cleanTiers;
    }
    return clean;
  };
  const cleanTrialRules = trialRules => {
    if (trialRules === undefined) return undefined;
    if (!trialRules || typeof trialRules !== "object" || Array.isArray(trialRules)) throw new Error("Invalid Daily Trial permissions");
    const clean = {};
    for (const [name, value] of Object.entries(trialRules)) {
      if (!FEATURE_POLICY_IDS.has(name) || typeof value !== "boolean") throw new Error("Invalid Daily Trial permission");
      if (name === "zmaxAutoLaunch" && value === true) throw new Error("ZMAX Automatic Launch is Pro-only");
      clean[name] = value;
    }
    return clean;
  };
  const servers = {};
  if (raw.servers !== undefined) {
    if (!raw.servers || typeof raw.servers !== "object" || Array.isArray(raw.servers)) throw new Error("Invalid server policies");
    for (const [digest, value] of Object.entries(raw.servers)) {
      if (!/^[a-f0-9]{64}$/i.test(digest) || !value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid sponsor key");
      const features = cleanFeatures(value.features, ["basic", "plus"]);
      if (Object.keys(features).length) servers[digest.toLowerCase()] = { features };
    }
  }
  const clean = { schema: 1, features: cleanFeatures(raw.features, ["guest", "pro", "basic", "plus"]), servers };
  const trialRules = cleanTrialRules(raw.trial_rules);
  // Omission is meaningful to new clients: use the local Lua fallback. Keep it
  // omitted until an administrator publishes explicit online trial decisions.
  if (trialRules !== undefined) clean.trial_rules = trialRules;
  const governance = validateFeatureGovernance(raw.governance);
  if (governance) clean.governance = governance;
  return clean;
}

function canonicalFeatureServerEntry(entry) {
  const features = {};
  for (const featureId of Object.keys(entry?.features || {}).sort()) {
    const tiers = {};
    for (const tier of ["basic", "plus"]) {
      if (typeof entry.features[featureId]?.[tier] === "boolean") tiers[tier] = entry.features[featureId][tier];
    }
    if (Object.keys(tiers).length) features[featureId] = tiers;
  }
  return JSON.stringify({ features });
}

function preserveInactiveFeatureServerPolicies(nextPolicy, currentPolicy, activeDigests) {
  const currentServers = currentPolicy?.servers || {};
  for (const [digest, nextEntry] of Object.entries(nextPolicy.servers || {})) {
    if (activeDigests.has(digest)) continue;
    const currentEntry = currentServers[digest];
    if (!currentEntry || canonicalFeatureServerEntry(nextEntry) !== canonicalFeatureServerEntry(currentEntry)) {
      throw new Error("Invalid sponsor key: sponsored server is unknown, removed or expired");
    }
  }
  // Keep historical policy data for scopes that have left or expired from the
  // authoritative registry. They stay hidden and immutable, rather than being
  // silently destroyed by a later global-policy publication.
  for (const [digest, currentEntry] of Object.entries(currentServers)) {
    if (!activeDigests.has(digest)) {
      nextPolicy.servers[digest] = JSON.parse(JSON.stringify(currentEntry));
    }
  }
  return nextPolicy;
}
function preserveLegacyFeatureDecisions(nextPolicy, currentPolicy) {
  if (!currentPolicy) return nextPolicy;
  for (const id of FEATURE_POLICY_LEGACY_IDS) {
    if (currentPolicy.features?.[id]) nextPolicy.features[id] = JSON.parse(JSON.stringify(currentPolicy.features[id]));
  }
  for (const [digest, currentEntry] of Object.entries(currentPolicy.servers || {})) {
    for (const id of FEATURE_POLICY_LEGACY_IDS) {
      if (!currentEntry.features?.[id]) continue;
      if (!nextPolicy.servers[digest]) nextPolicy.servers[digest] = { features: {} };
      nextPolicy.servers[digest].features[id] = JSON.parse(JSON.stringify(currentEntry.features[id]));
    }
  }
  for (const id of FEATURE_POLICY_LEGACY_IDS) {
    if (typeof currentPolicy.trial_rules?.[id] !== "boolean") continue;
    if (!nextPolicy.trial_rules) nextPolicy.trial_rules = {};
    nextPolicy.trial_rules[id] = currentPolicy.trial_rules[id];
  }
  return nextPolicy;
}
const FEATURE_GLOBAL_DECISION_COUNT = FEATURE_POLICY_ACTIVE_IDS.length * 5;

function allPublishedGlobalDecisionsMatchBaseline(policy) {
  for (const id of FEATURE_POLICY_ACTIVE_IDS) {
    for (const tier of ["guest", "basic", "plus", "pro"]) {
      const decision = policy?.features?.[id]?.[tier];
      if (typeof decision !== "boolean" || decision !== (FEATURE_BASELINE_RULES[id]?.[tier] === true)) {
        return false;
      }
    }
    if (typeof policy?.trial_rules?.[id] !== "boolean"
        || policy.trial_rules[id] !== (FEATURE_TRIAL_RULES[id] === true)) {
      return false;
    }
  }
  return true;
}
async function readStoredFeaturePolicy() {
  const stored = await upstashCommand("GET", FEATURE_POLICY_KEY);
  const parsed = parseStoredJson(stored, "feature access policy");
  return parsed ? validateFeaturePolicy(parsed) : { schema: 1, features: {}, servers: {} };
}
app.get("/features/baseline", (_req, res) => {
  noStore(res);
  res.set("X-Content-Type-Options", "nosniff");
  return res.status(200).json({ success: true, baseline: FEATURE_BASELINE });
});
app.get("/features/registry", async (_req, res) => {
  noStore(res);
  res.set("X-Content-Type-Options", "nosniff");
  try {
    const registry = await readSponsoredTracksRegistry();
    return res.status(200).json({
      success: true,
      source: "remote_lua",
      fetched_at: new Date(registry.fetchedAt).toISOString(),
      servers: registry.servers
    });
  } catch (error) {
    console.error("[FEATURE ACCESS] Sponsored-server registry read failed:", error.response?.status || error.message);
    return res.status(503).json({ success: false, error: "Sponsored-server registry unavailable" });
  }
});
app.get("/features/config", async (_req, res) => {
  noStore(res);
  res.set("X-Content-Type-Options", "nosniff");
  try {
    if (Date.now() - featurePolicyCache.at >= FEATURE_POLICY_CACHE_MS) {
      featurePolicyCache = { value: await readStoredFeaturePolicy(), at: Date.now() };
    }
    return res.status(200).json(featurePolicyCache.value);
  } catch (error) {
    console.error("[FEATURE ACCESS] Policy read failed:", error.message);
    return res.status(503).json({ success: false, error: "Feature configuration unavailable" });
  }
});

// Feature policy writes reuse the same Discord admin session, origin and CSRF checks as run deletion.
app.get("/admin/features/config", async (req, res) => {
  noStore(res);
  try {
    const { session } = await readAdminSession(req);
    if (!session) return res.status(401).json({ success: false, error: "Administrator sign-in required" });
    return res.json({ success: true, config: await readStoredFeaturePolicy(), baseline: FEATURE_BASELINE });
  } catch (error) { return res.status(503).json({ success: false, error: "Feature policy unavailable" }); }
});
app.put("/admin/features/config", requireAdminRunDeletion, express.json({ limit: "128kb" }), async (req, res) => {
  try {
    const currentRaw = await upstashCommand("GET", FEATURE_POLICY_KEY);
    const currentParsed = parseStoredJson(currentRaw, "feature access policy");
    const current = currentParsed ? validateFeaturePolicy(currentParsed) : { schema: 1, features: {}, servers: {} };
    // Publishing always bypasses the read cache and verifies the authoritative
    // registry. If it cannot be verified, fail closed without touching the
    // existing revision or stored global/server-specific policies.
    const registry = await readSponsoredTracksRegistry({ forceRefresh: true });
    const activeDigests = new Set(registry.servers.map(server => server.digest));
    const requestedPolicy = validateFeaturePolicy(req.body);
    // A pre-online-trial dashboard does not know about trial_rules. Preserve
    // already-published trial decisions when that field is absent; the new
    // dashboard always sends an object (including {} when intentionally clear).
    if (!Object.prototype.hasOwnProperty.call(req.body || {}, "trial_rules") && current.trial_rules) {
      requestedPolicy.trial_rules = JSON.parse(JSON.stringify(current.trial_rules));
    }
    const config = preserveLegacyFeatureDecisions(
      preserveInactiveFeatureServerPolicies(requestedPolicy, current, activeDigests),
      current
    );
    config.governance = {
      revision: (current.governance?.revision || 0) + 1,
      published_at: new Date().toISOString(),
      baseline_sha256: FEATURE_BASELINE.sha256
    };
    let historyPreserved = false;
    if (currentRaw && current.governance) {
      const previousRevision = current.governance.revision;
      const historyRecord = {
        schema: 1,
        revision: previousRevision,
        archived_at: config.governance.published_at,
        archived_by_discord_id: String(req.mdpAdmin.discord_id),
        reason: "policy_published",
        policy: current
      };
      const result = Number(await upstashCommand(
        "EVAL",
        PUBLISH_FEATURE_POLICY_SCRIPT,
        2,
        FEATURE_POLICY_KEY,
        featurePolicyHistoryKey(previousRevision),
        currentRaw,
        JSON.stringify(historyRecord),
        JSON.stringify(config)
      ));
      if (result === 0) {
        return res.status(409).json({ success: false, error: "The feature policy changed during publication. Reload and verify it again." });
      }
      if (result === -1) {
        return res.status(409).json({ success: false, error: `Governance revision ${previousRevision} has a conflicting history record.` });
      }
      if (result !== 1) throw new Error("Unexpected feature-policy publication result");
      historyPreserved = true;
    } else {
      await upstashCommand("SET", FEATURE_POLICY_KEY, JSON.stringify(config));
    }
    featurePolicyCache = { value: config, at: Date.now() };
    return res.json({
      success: true,
      config,
      baseline: FEATURE_BASELINE,
      previous_revision: current.governance?.revision || null,
      history_preserved: historyPreserved
    });
  } catch (error) {
    const invalid = /Invalid|Unknown/.test(String(error.message));
    console.error("[FEATURE ACCESS] Publish failed:", error.message);
    return res.status(invalid ? 400 : 503).json({ success: false, error: invalid ? error.message : "Feature configuration could not be saved" });
  }
});

app.post("/admin/features/reaffirm-baseline", requireAdminRunDeletion, async (req, res) => {
  try {
    const currentRaw = await upstashCommand("GET", FEATURE_POLICY_KEY);
    const parsed = parseStoredJson(currentRaw, "feature access policy");
    if (!currentRaw || !parsed) {
      return res.status(409).json({ success: false, error: "A published feature policy is required." });
    }
    const current = validateFeaturePolicy(parsed);
    if (!current.governance) {
      return res.status(409).json({ success: false, error: "The published feature policy has no governance revision." });
    }
    if (secureEqualText(current.governance.baseline_sha256, FEATURE_BASELINE.sha256)) {
      return res.status(409).json({ success: false, error: "The published policy already uses the current baseline fingerprint." });
    }
    if (!allPublishedGlobalDecisionsMatchBaseline(current)) {
      return res.status(409).json({
        success: false,
        error: `Reaffirmation requires all ${FEATURE_GLOBAL_DECISION_COUNT} published global decisions to explicitly match the current baseline.`
      });
    }

    const previousRevision = current.governance.revision;
    const reaffirmedAt = new Date().toISOString();
    const config = JSON.parse(JSON.stringify(current));
    config.governance = {
      revision: previousRevision + 1,
      published_at: reaffirmedAt,
      baseline_sha256: FEATURE_BASELINE.sha256
    };
    const historyRecord = {
      schema: 1,
      revision: previousRevision,
      archived_at: reaffirmedAt,
      archived_by_discord_id: String(req.mdpAdmin.discord_id),
      reason: "baseline_reaffirmed",
      policy: current
    };
    const result = Number(await upstashCommand(
      "EVAL",
      REAFFIRM_FEATURE_BASELINE_SCRIPT,
      2,
      FEATURE_POLICY_KEY,
      featurePolicyHistoryKey(previousRevision),
      currentRaw,
      JSON.stringify(historyRecord),
      JSON.stringify(config)
    ));
    if (result === 0) {
      return res.status(409).json({ success: false, error: "The feature policy changed during reaffirmation. Reload and verify it again." });
    }
    if (result === -1) {
      return res.status(409).json({ success: false, error: `Governance revision ${previousRevision} has a conflicting history record.` });
    }
    if (result !== 1) throw new Error("Unexpected feature-policy reaffirmation result");

    featurePolicyCache = { value: config, at: Date.now() };
    console.log(
      `[FEATURE ACCESS] Baseline reaffirmed as revision ${config.governance.revision} ` +
      `by ${adminAuditIdentity(req.mdpAdmin)}; revision ${previousRevision} archived.`
    );
    return res.json({
      success: true,
      config,
      baseline: FEATURE_BASELINE,
      previous_revision: previousRevision,
      history_preserved: true,
      effective_permissions_changed: false
    });
  } catch (error) {
    console.error("[FEATURE ACCESS] Baseline reaffirmation failed:", error.message);
    return res.status(503).json({ success: false, error: "The baseline could not be reaffirmed." });
  }
});

// Stage 2 updater authorization uses an opaque OAuth state plus a verifier
// held only by the in-game client. The resulting bearer session is short-lived,
// stored hashed in Upstash, and never placed in a browser URL.
app.post("/updates/session/start", requireLinkedIdentity, async (req, res) => {
    noStore(res);
    if (await oauthCooldownGate(res, seconds => res.status(429).json({
        success: false, retry_after_seconds: seconds,
        error: "Discord sign-in temporarily rate limited."
    }))) return;
    const verifier = cleanUpdateVerifier(req.body?.verifier);
    if (!verifier || !CLIENT_ID || !REDIRECT_URI) {
        return res.status(400).json({ success: false, error: "Updater authorization could not be started." });
    }
    const stateToken = crypto.randomBytes(32).toString("base64url");
    const record = {
        status: "pending",
        ac_guid: req.mdpIdentity.acGuid,
        verifier_sha256: sha256Text(verifier),
        created_at: new Date().toISOString()
    };
    await upstashCommand(
        "SET",
        updateAuthStateKey(stateToken),
        JSON.stringify(record),
        "EX",
        UPDATE_AUTH_TTL_SECONDS
    );
    return res.status(200).json({
        success: true,
        state: stateToken,
        authorize_url: discordAuthorizeUrl(`mdp2.${stateToken}`),
        expires_in: UPDATE_AUTH_TTL_SECONDS
    });
});

app.post("/updates/session/complete", async (req, res) => {
    noStore(res);
    const stateToken = cleanText(req.body?.state, 100);
    const verifier = cleanUpdateVerifier(req.body?.verifier);
    const acGuid = normalizeAcGuid(req.body?.ac_guid);
    if (!/^[A-Za-z0-9_-]{40,100}$/.test(stateToken) || !verifier || !acGuid) {
        return res.status(400).json({ success: false, error: "Invalid updater authorization response." });
    }
    const key = updateAuthStateKey(stateToken);
    const stored = await upstashCommand("GET", key);
    const auth = parseStoredJson(stored, "updater OAuth state");
    if (!auth) {
        return res.status(410).json({ success: false, pending: false, error: "Updater authorization expired." });
    }
    if (auth.ac_guid !== acGuid || !secureEqualText(auth.verifier_sha256, sha256Text(verifier))) {
        return res.status(401).json({ success: false, pending: false, error: "Updater authorization did not match this client." });
    }
    if (auth.status === "failed") {
        return res.status(409).json({
            success: false, pending: false,
            retry_after_seconds: Math.max(0, Number(auth.retry_after_seconds) || 0),
            error: "Discord sign-in failed. Start a new updater authorization."
        });
    }
    if (auth.status !== "complete" || !auth.discord_id) {
        return res.status(202).json({ success: false, pending: true });
    }
    const sessionToken = crypto.randomBytes(32).toString("base64url");
    await upstashPipeline([
        ["SET", updateSessionKey(sessionToken), JSON.stringify({
            ac_guid: acGuid,
            discord_id: auth.discord_id,
            created_at: new Date().toISOString()
        }), "EX", UPDATE_SESSION_TTL_SECONDS],
        ["DEL", key]
    ]);
    return res.status(200).json({
        success: true,
        token: sessionToken,
        expires_in: UPDATE_SESSION_TTL_SECONDS
    });
});

// Trusted bot-to-Render handoff. The Discord bot remains authoritative for
// finding release ZIPs and writes a validated snapshot to Upstash.
app.post("/updates/releases", requireDashboardAccess, async (req, res) => {
    noStore(res);
    try {
        const metadata = validateUpdateReleaseMetadata(req.body);
        await upstashCommand(
            "SET",
            UPDATE_RELEASE_KEY,
            JSON.stringify(metadata)
        );
        return res.status(200).json({
            success: true,
            schema_version: metadata.schema_version,
            generated_at: metadata.generated_at,
            pro_version: metadata.pro?.version || null,
            public_version: metadata.public?.version || null
        });
    } catch (error) {
        console.error(
            "[UPDATES] Release metadata write failed:",
            error.response?.status || error.message
        );
        return res.status(400).json({
            success: false,
            error: "Release metadata was rejected."
        });
    }
});

// Stage 1A one-way history handoff. The Gist remains authoritative; this route
// only accepts a complete, validated snapshot from the trusted Discord bot.
// It uses a separate Upstash key and does not touch update/download metadata.
app.post("/updates/history/sync", requireDashboardAccess, async (req, res) => {
    noStore(res);
    let validated;
    try {
        validated = normalizeReleaseHistoryDocument(req.body?.history);
        const rawSuppliedHash = String(req.body?.source_sha256 || "").trim();
        const suppliedHash = cleanHash(rawSuppliedHash);
        if (rawSuppliedHash && !suppliedHash) {
            throw releaseHistoryValidationError("Release-history digest was malformed.");
        }
        if (suppliedHash && !secureEqualText(suppliedHash, validated.sha256)) {
            throw releaseHistoryValidationError("Release-history digest did not match the payload.");
        }
    } catch (error) {
        console.error("[UPDATES] Release-history validation failed:", error.message);
        return res.status(400).json({
            success: false,
            error: "Release history was rejected."
        });
    }
    try {
        const existingRaw = await upstashCommand("GET", UPDATE_RELEASE_HISTORY_KEY);
        let existing = null;
        if (existingRaw) {
            try {
                existing = parseStoredReleaseHistory(existingRaw);
            } catch (error) {
                console.error("[UPDATES] Replacing invalid stored release history:", error.message);
            }
        }
        if (existing?.sha256 && secureEqualText(existing.sha256, validated.sha256)) {
            return res.status(200).json({
                success: true,
                changed: false,
                schema_version: UPDATE_RELEASE_HISTORY_SCHEMA_VERSION,
                entry_count: validated.entryCount,
                sha256: validated.sha256,
                synced_at: existing.synced_at || null
            });
        }
        const record = {
            schema_version: UPDATE_RELEASE_HISTORY_SCHEMA_VERSION,
            source: "github_gist",
            source_url: cleanUpdateUrl(req.body?.source_url),
            source_updated_at: cleanText(req.body?.source_updated_at, 50),
            synced_at: new Date().toISOString(),
            entry_count: validated.entryCount,
            sha256: validated.sha256,
            history: validated.history
        };
        await upstashCommand(
            "SET",
            UPDATE_RELEASE_HISTORY_KEY,
            JSON.stringify(record)
        );
        return res.status(200).json({
            success: true,
            changed: true,
            schema_version: record.schema_version,
            entry_count: record.entry_count,
            sha256: record.sha256,
            synced_at: record.synced_at
        });
    } catch (error) {
        console.error("[UPDATES] Release-history sync failed:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            error: "Release history could not be stored."
        });
    }
});

// Public Stage 1A retrieval endpoint. It intentionally returns the same plain-
// text shape as the Gist so a later client migration can reuse its parser.
app.get("/updates/history", async (req, res) => {
    noStore(res);
    res.set("Access-Control-Allow-Origin", "*");
    try {
        const storedRaw = await upstashCommand("GET", UPDATE_RELEASE_HISTORY_KEY);
        const stored = parseStoredReleaseHistory(storedRaw);
        if (!stored) {
            return res.status(503).type("text/plain").send("Release history is not available yet.\n");
        }
        const etag = `"${stored.sha256}"`;
        res.set("ETag", etag);
        res.set("X-MyDragyPro-History-SHA256", stored.sha256);
        res.set("X-MyDragyPro-History-Entries", String(stored.entry_count));
        if (String(req.get("If-None-Match") || "") === etag) {
            return res.status(304).end();
        }
        return res.status(200).type("text/plain; charset=utf-8").send(stored.history);
    } catch (error) {
        console.error("[UPDATES] Release-history read failed:", error.response?.status || error.message);
        return res.status(503).type("text/plain").send("Release history is temporarily unavailable.\n");
    }
});

// Stage 2 update check. It exposes integrity metadata but never the protected
// Discord attachment URL; package bytes are available only through the
// short-lived authorized proxy route below.
app.get("/updates/check", requireLinkedIdentity, async (req, res) => {
    noStore(res);
    const installedVersion = versionText(req.query.installed_version, "");
    if (!installedVersion) {
        return res.status(400).json({
            success: false,
            error: "Missing or invalid installed version."
        });
    }
    const requestedDeveloperBuild = ["1", "true", "yes"].includes(
        String(req.query.developer_build || "").toLowerCase()
    );
    try {
        const metadata = await getUpdateReleaseMetadata();
        if (!metadata) {
            return res.status(503).json({
                success: false,
                metadata_unavailable: true,
                error: "Update metadata is not available yet."
            });
        }

        const entitlementResult = await updateEntitlementForDiscord(
            req.mdpIdentity.discordId
        );
        const entitlement = entitlementResult.entitlement;
        const entitlementWarning = entitlementResult.warning;

        const channel = entitlement.active === true ? "pro" : "public";
        // Use both the local isDev() signal and the server-side entitlement
        // tier. A missed client flag therefore cannot silently remove the
        // developer guard for a Discord Dev/Pro+Dev account.
        const developerBuild = requestedDeveloperBuild
            || /(^|\+)dev($|\+)/i.test(String(entitlement.tier || ""));
        const selected = metadata[channel];
        if (!selected?.version) {
            return res.status(503).json({
                success: false,
                channel,
                metadata_unavailable: true,
                error: `The ${channel} release channel is not available yet.`
            });
        }

        const comparison = compareVersions(installedVersion, selected.version);
        const updateAvailable = comparison < 0;
        const downgradeBlocked = comparison > 0;
        const minimumVersion = versionText(metadata.minimum_version, "");
        const belowMinimum = Boolean(minimumVersion)
            && compareVersions(installedVersion, minimumVersion) < 0;
        const installBlockReason = developerBuild
            ? "developer_build_protected"
            : downgradeBlocked
                ? "downgrade_blocked"
                : "stage_2_download_only";
        const standardPackage = selectedUpdatePackage(selected, "standard");
        const fullPackage = selectedUpdatePackage(selected, "full");
        const anyIntegrityAvailable = [standardPackage, fullPackage].some(
            (item) => item?.package_available && item.sha256 && item.size_bytes > 0
        );

        return res.status(200).json({
            success: true,
            stage: 2,
            detection_only: false,
            download_only: true,
            installed_version: installedVersion,
            channel,
            entitlement_tier: entitlement.tier,
            entitlement_source: entitlement.source,
            entitlement_warning: entitlementWarning || null,
            latest_version: selected.version,
            update_available: updateAvailable,
            installed_is_newer: downgradeBlocked,
            downgrade_blocked: downgradeBlocked,
            below_minimum: belowMinimum,
            minimum_version: minimumVersion || null,
            download_available: selected.package_available === true,
            download_enabled: updateAvailable && anyIntegrityAvailable,
            integrity_available: anyIntegrityAvailable,
            default_package: "standard",
            packages: {
                standard: publicUpdatePackage(standardPackage),
                full: publicUpdatePackage(fullPackage)
            },
            install_allowed: false,
            install_block_reason: installBlockReason,
            developer_build: developerBuild,
            developer_protected: developerBuild,
            release: {
                version: selected.version,
                date: selected.date || null,
                title: selected.title || null,
                // Legacy Standard aliases for Stage 2 clients deployed before
                // package selection was added.
                filename: standardPackage?.filename || null,
                package_available: standardPackage?.package_available === true,
                sha256: standardPackage?.sha256 || null,
                size_bytes: standardPackage?.size_bytes || 0,
                release_post_url: selected.release_post_url || null
            },
            metadata_generated_at: metadata.generated_at || null,
            server_time: nowUnixSeconds()
        });
    } catch (error) {
        console.error(
            "[UPDATES] Update check failed:",
            error.response?.status || error.message
        );
        return res.status(503).json({
            success: false,
            error: "Update detection is temporarily unavailable."
        });
    }
});

app.get("/updates/package", requireUpdateSession, async (req, res) => {
    const installedVersion = versionText(req.query.installed_version, "");
    const targetVersion = versionText(req.query.target_version, "");
    const packageType = cleanText(req.query.package || "standard", 20).toLowerCase();
    if (!installedVersion || !targetVersion
        || !new Set(["standard", "full"]).has(packageType)) {
        return res.status(400).json({ success: false, error: "Missing or invalid update version or package." });
    }
    if (activeUpdateDownloads >= UPDATE_MAX_CONCURRENT_DOWNLOADS) {
        res.setHeader("Retry-After", "30");
        return res.status(429).json({ success: false, error: "The update service is busy. Try again shortly." });
    }
    activeUpdateDownloads += 1;
    let tempPath = "";
    try {
        const metadata = await getUpdateReleaseMetadata();
        const entitlementResult = await updateEntitlementForDiscord(
            req.mdpUpdateSession.discord_id
        );
        const entitlement = entitlementResult.entitlement;
        const channel = entitlement.active === true ? "pro" : "public";
        const selected = metadata?.[channel];
        if (!selected?.version || selected.version !== targetVersion) {
            return res.status(409).json({ success: false, error: "The authorized release changed; check for updates again." });
        }
        if (compareVersions(installedVersion, selected.version) >= 0) {
            return res.status(409).json({ success: false, error: "Downgrades and same-version downloads are blocked." });
        }
        const packageInfo = selectedUpdatePackage(selected, packageType);
        if (!packageInfo?.package_available || !packageInfo.download_url
            || !packageInfo.sha256 || !(packageInfo.size_bytes > 0)) {
            return res.status(503).json({ success: false, error: "The selected release package is unavailable or lacks integrity metadata." });
        }
        const verified = await fetchVerifiedUpdatePackage(packageInfo);
        tempPath = verified.tempPath;
        noStore(res);
        res.set({
            "Content-Type": "application/zip",
            "Content-Length": String(verified.size),
            "Content-Disposition": `attachment; filename="${packageInfo.filename}"`,
            "X-MyDragyPro-SHA256": packageInfo.sha256,
            "X-MyDragyPro-Package": packageType,
            "X-Content-Type-Options": "nosniff"
        });
        await pipeline(fs.createReadStream(tempPath), res);
        return undefined;
    } catch (error) {
        console.error("[UPDATES] Authorized package download failed:",
            error.response?.status || error.message);
        if (!res.headersSent) {
            return res.status(502).json({ success: false, error: "The authorized package download failed." });
        }
        res.destroy();
        return undefined;
    } finally {
        activeUpdateDownloads = Math.max(0, activeUpdateDownloads - 1);
        if (tempPath) {
            await fs.promises.rm(tempPath, { force: true }).catch(() => { });
        }
    }
});

app.use(["/presence", "/players", "/challenges"], attachOnlineConfig);
// =========================================================
// MyDragyPro online presence
// =========================================================
app.post(
    "/presence",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        try {
            const config = req.mdpOnlineConfig || await getOnlineConfig();
            if (serviceUnavailable(config) || config.features.online_presence !== true) {
                return onlineUnavailableResponse(res, config, "Online presence");
            }
            const {
                driver_name,
                car_id,
                car_name,
                session_type,
                server_hash,
                track_hash,
                mode,
                availability,
                challenge_access,
                app_version
            } = req.body || {};

            const acGuid = req.mdpIdentity.acGuid;
            const discordId = req.mdpIdentity.discordId;
            const updatedAt = nowUnixSeconds();
            const appVersion = cleanText(app_version, 30);
            if (config.client.minimum_online_version
                && compareVersions(appVersion, config.client.minimum_online_version) < 0) {
                return res.status(426).json({
                    success: false,
                    minimum_online_version: config.client.minimum_online_version,
                    recommended_version: config.client.recommended_version,
                    error: `MyDragyPro ${config.client.minimum_online_version} or newer is required for online services.`
                });
            }
            const sessionType = cleanSessionType(session_type);
            const multiplayer = sessionType === "multiplayer";
            const cleanedAvailability = cleanAvailability(availability);
            const cleanedChallengeAccess = cleanChallengeAccess(challenge_access);
            const record = {
                player_id: acGuid,
                discord_id: discordId,
                driver_name: cleanText(driver_name, 100) || "Driver",
                car_id: cleanText(car_id, 100),
                car_name: cleanText(car_name, 150),
                session_type: sessionType,
                can_challenge: multiplayer && cleanedAvailability !== "dnd" && cleanedChallengeAccess !== "off",
                server_hash: multiplayer ? cleanHash(server_hash) : "",
                track_hash: cleanHash(track_hash),
                mode: cleanText(mode, 40),
                availability: cleanedAvailability,
                challenge_access: cleanedChallengeAccess,
                app_version: appVersion,
                updated_at: updatedAt,
                version: 2
            };
            await upstashPipeline([
                [
                    "SET",
                    presenceKeyForAcGuid(acGuid),
                    JSON.stringify(record),
                    "EX",
                    config.network.presence_ttl_seconds
                ],
                [
                    "ZADD",
                    PRESENCE_INDEX_KEY,
                    updatedAt,
                    acGuid
                ]
            ]);
            return res.status(200).json({
                success: true,
                expires_in: config.network.presence_ttl_seconds,
                next_heartbeat_in:
                    config.network.presence_heartbeat_seconds,
                recommended_version: config.client.recommended_version,
                update_available: Boolean(config.client.recommended_version)
                    && compareVersions(appVersion, config.client.recommended_version) < 0,
                server_time: updatedAt
            });
        } catch (error) {
            console.error(
                "[PRESENCE] Heartbeat failed:",
                error.response?.status || error.message,
                error.response?.data || ""
            );
            return res.status(503).json({
                success: false,
                error:
                    "Online presence is temporarily unavailable."
            });
        }
    }
);
app.get(
    "/players",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        const config = req.mdpOnlineConfig || await getOnlineConfig();
        if (serviceUnavailable(config) || config.features.players !== true) {
            return onlineUnavailableResponse(res, config, "Online players");
        }
        const requesterGuid =
            req.mdpIdentity.acGuid;
        const poll = allowPlayerPoll(requesterGuid);
        if (!poll.allowed) {
            res.set("Retry-After", String(poll.retryAfter));
            return res.status(429).json({
                success: false,
                retry_after_seconds: poll.retryAfter,
                error: `Player list refresh is limited to once every ${config.limits.player_poll_min_seconds} seconds.`
            });
        }
        try {
            const requesterPresence =
                await getPresenceRecord(requesterGuid);
            const requesterSessionType = cleanSessionType(requesterPresence?.session_type);
            const requesterMultiplayer = requesterSessionType === "multiplayer";
            const requesterServerHash = requesterMultiplayer ? cleanHash(requesterPresence?.server_hash) : "";
            const now = nowUnixSeconds();
            const cutoff =
                now - config.network.presence_ttl_seconds;
            // Cleanup and lookup are deliberately performed only when a user
            // asks for the roster. Heartbeats never poll the player list.
            const [, indexedIds] = await upstashPipeline([
                [
                    "ZREMRANGEBYSCORE",
                    PRESENCE_INDEX_KEY,
                    0,
                    cutoff
                ],
                [
                    "ZREVRANGEBYSCORE",
                    PRESENCE_INDEX_KEY,
                    now,
                    cutoff,
                    "LIMIT",
                    0,
                    config.limits.max_visible_players
                ]
            ]);
            const playerIds = Array.isArray(indexedIds)
                ? indexedIds
                    .map((value) => normalizeAcGuid(value))
                    .filter((value) =>
                        value && value !== requesterGuid
                    )
                : [];
            let storedRecords = [];
            if (playerIds.length > 0) {
                storedRecords = await upstashCommand(
                    "MGET",
                    ...playerIds.map((playerId) =>
                        presenceKeyForAcGuid(playerId)
                    )
                );
                if (!Array.isArray(storedRecords)) storedRecords = [];
            }
            const players = [];
            for (let index = 0;
                index < playerIds.length;
                index += 1) {
                const storedValue = storedRecords[index];
                if (!storedValue) {
                    continue;
                }
                try {
                    const record =
                        typeof storedValue === "string"
                            ? JSON.parse(storedValue)
                            : storedValue;
                    const updatedAt =
                        Number(record?.updated_at) || 0;
                    // The Discord ID remains server-side. The roster exposes
                    // only the fields needed by the phase-one UI.
                    const sessionType = cleanSessionType(record?.session_type);
                    const targetMultiplayer = sessionType === "multiplayer";
                    const targetAvailability = cleanAvailability(record?.availability);
                    const targetAccess = cleanChallengeAccess(record?.challenge_access);
                    const targetServerHash = targetMultiplayer ? cleanHash(record?.server_hash) : "";
                    const sameServer = requesterMultiplayer && targetMultiplayer && requesterServerHash !== "" && requesterServerHash === targetServerHash;
                    players.push({
                        player_id: cleanText(record?.player_id, 100),
                        driver_name: cleanText(record?.driver_name, 100),
                        car_id: cleanText(record?.car_id, 100),
                        car_name: cleanText(record?.car_name, 150),
                        session_type: sessionType,
                        server_hash: targetServerHash,
                        track_hash: cleanHash(record?.track_hash),
                        mode: cleanText(record?.mode, 40),
                        availability: targetAvailability,
                        challenge_access: targetAccess,
                        can_challenge: requesterMultiplayer && targetMultiplayer && record?.can_challenge === true && (targetAccess === "everyone" || (targetAccess === "friends" && sameServer)),
                        app_version: cleanText(record?.app_version, 30),
                        updated_at: updatedAt,
                        age_seconds: Math.max(0, now - updatedAt)
                    });
                } catch {
                    console.warn(
                        "[PRESENCE] Invalid record skipped:",
                        playerIds[index]
                    );
                }
            }
            return res.status(200).json({
                success: true,
                server_time: now,
                ttl_seconds: config.network.presence_ttl_seconds,
                count: players.length,
                players
            });
        } catch (error) {
            console.error(
                "[PRESENCE] Player-list lookup failed:",
                error.response?.status || error.message,
                error.response?.data || ""
            );
            return res.status(503).json({
                success: false,
                players: [],
                error:
                    "Online players are temporarily unavailable."
            });
        }
    }
);
function dashboardChallenge(challenge) {
    if (!challenge || typeof challenge !== "object") return null;
    const type = cleanChallengeType(challenge.type);
    if (!type) return null;
    let winnerName = "";
    let loserName = "";
    let winnerPlayerId = cleanText(challenge.winner_player_id, 100);
    let loserPlayerId = cleanText(challenge.loser_player_id, 100);
    if (type === "beat_my_time" && challenge.beaten === true) {
        winnerPlayerId ||= cleanText(challenge.to_player_id, 100);
        loserPlayerId ||= cleanText(challenge.from_player_id, 100);
    }
    if (winnerPlayerId === challenge.from_player_id) winnerName = cleanText(challenge.from_driver_name, 100);
    if (winnerPlayerId === challenge.to_player_id) winnerName = cleanText(challenge.to_driver_name, 100);
    if (loserPlayerId === challenge.from_player_id) loserName = cleanText(challenge.from_driver_name, 100);
    if (loserPlayerId === challenge.to_player_id) loserName = cleanText(challenge.to_driver_name, 100);
    const targetMs = Number(challenge.target_ms) || 0;
    const bestMs = Number(challenge.best_ms) || 0;
    return {
        id: cleanText(challenge.id, 64),
        type,
        status: cleanText(challenge.status, 20),
        from_driver_name: cleanText(challenge.from_driver_name, 100) || "Driver",
        to_driver_name: cleanText(challenge.to_driver_name, 100) || "Driver",
        from_car_id: cleanText(challenge.from_car_id, 100),
        to_car_id: cleanText(challenge.to_car_id, 100),
        mode_label: cleanText(challenge.mode_label, 120),
        created_at: Number(challenge.created_at) || 0,
        accepted_at: Number(challenge.accepted_at) || 0,
        completed_at: Number(challenge.completed_at) || 0,
        terminal_at: Number(challenge.terminal_at) || 0,
        expires_at: Number(challenge.expires_at) || 0,
        target_ms: targetMs,
        best_ms: bestMs,
        attempts: Number(challenge.attempts) || 0,
        beaten: challenge.beaten === true,
        winner_name: winnerName,
        loser_name: loserName,
        winner_role: cleanText(challenge.winner_role, 20),
        result_reason: cleanText(challenge.result_reason, 80) || (type === "beat_my_time" && challenge.beaten === true ? "target_beaten" : ""),
        result_elapsed_ms: Number(challenge.result_elapsed_ms) || (type === "beat_my_time" ? bestMs : 0),
        result_delta_ms: Number(challenge.result_delta_ms) || (type === "beat_my_time" && targetMs > bestMs ? targetMs - bestMs : 0),
        difficulty: type === "touge" ? cleanTougeDifficulty(challenge.difficulty) : "",
        gap_limit_m: Number(challenge.gap_limit_m) || 0,
        grace_seconds: Number(challenge.grace_seconds) || 0,
        final_gap_m: Number(challenge.final_gap_m) || 0,
        min_gap_m: Number(challenge.min_gap_m) || 0,
        max_gap_m: Number(challenge.max_gap_m) || 0
    };
}

// Protected read-only dashboard endpoint. This reports MyDragyPro in-game
// presence from active game-client heartbeats, not Discord online status.
app.get(
    "/discord/presence",
    requireDashboardAccess,
    async (_req, res) => {
        noStore(res);
        try {
            const config = await getOnlineConfig();
            if (serviceUnavailable(config)
                || config.features.online_presence !== true) {
                return onlineUnavailableResponse(res, config, "Online presence");
            }
            const now = nowUnixSeconds();
            const cutoff = now - config.network.presence_ttl_seconds;
            const [, indexedIds] = await upstashPipeline([
                ["ZREMRANGEBYSCORE", PRESENCE_INDEX_KEY, 0, cutoff],
                [
                    "ZREVRANGEBYSCORE",
                    PRESENCE_INDEX_KEY,
                    now,
                    cutoff,
                    "LIMIT",
                    0,
                    config.limits.max_visible_players
                ]
            ]);
            const playerIds = Array.isArray(indexedIds)
                ? indexedIds.map((value) => normalizeAcGuid(value)).filter(Boolean)
                : [];
            let storedRecords = [];
            if (playerIds.length > 0) {
                storedRecords = await upstashCommand(
                    "MGET",
                    ...playerIds.map((playerId) => presenceKeyForAcGuid(playerId))
                );
                if (!Array.isArray(storedRecords)) storedRecords = [];
            }
            const players = [];
            for (let index = 0; index < playerIds.length; index += 1) {
                const storedValue = storedRecords[index];
                if (!storedValue) continue;
                try {
                    const record = typeof storedValue === "string"
                        ? JSON.parse(storedValue)
                        : storedValue;
                    const updatedAt = Number(record?.updated_at) || 0;
                    const ageSeconds = Math.max(0, now - updatedAt);
                    if (!updatedAt || ageSeconds > config.network.presence_ttl_seconds) continue;
                    players.push({
                        driver_name: cleanText(record?.driver_name, 100) || "Driver",
                        car_id: cleanText(record?.car_id, 100),
                        car_name: cleanText(record?.car_name, 150),
                        session_type: cleanSessionType(record?.session_type),
                        mode: cleanText(record?.mode, 40),
                        availability: cleanAvailability(record?.availability),
                        challenge_access: cleanChallengeAccess(record?.challenge_access),
                        can_challenge: record?.can_challenge === true,
                        app_version: cleanText(record?.app_version, 30),
                        updated_at: updatedAt,
                        age_seconds: ageSeconds
                    });
                } catch {
                    console.warn("[DASHBOARD] Invalid presence record skipped:", playerIds[index]);
                }
            }
            const multiplayer = players.filter((player) => player.session_type === "multiplayer").length;
            const retentionSeconds = Math.min(config.challenges.ttl_seconds, config.experience.results_retention_seconds);
            const challengeCutoff = now - retentionSeconds;
            const [, challengeIdsRaw] = await upstashPipeline([
                ["ZREMRANGEBYSCORE", CHALLENGE_INDEX_KEY, 0, challengeCutoff - 1],
                ["ZREVRANGEBYSCORE", CHALLENGE_INDEX_KEY, now, challengeCutoff, "LIMIT", 0, 50]
            ]);
            const challengeIds = Array.isArray(challengeIdsRaw)
                ? challengeIdsRaw.map((value) => cleanText(value, 64)).filter((value) => /^[a-f0-9]{32}$/.test(value))
                : [];
            let challengeRecords = [];
            if (challengeIds.length > 0) {
                challengeRecords = await upstashPipeline(challengeIds.map((id) => ["GET", challengeKey(id)]));
            }
            const challenges = [];
            const results = [];
            for (let index = 0; index < challengeIds.length; index += 1) {
                try {
                    const parsed = parseStoredJson(challengeRecords[index], "challenge record");
                    const item = dashboardChallenge(parsed);
                    if (!item) continue;
                    if (["pending", "accepted"].includes(item.status) && item.expires_at > now) challenges.push(item);
                    else if (["completed", "forfeited"].includes(item.status)) results.push(item);
                } catch {
                    console.warn("[DASHBOARD] Invalid challenge record skipped:", challengeIds[index]);
                }
            }
            challenges.sort((a, b) => b.created_at - a.created_at);
            results.sort((a, b) => (b.terminal_at || b.completed_at) - (a.terminal_at || a.completed_at));
            return res.status(200).json({
                success: true,
                source: "mydragypro_game_heartbeat",
                server_time: now,
                heartbeat_seconds: config.network.presence_heartbeat_seconds,
                ttl_seconds: config.network.presence_ttl_seconds,
                refresh_after_seconds: config.network.players_refresh_seconds,
                count: players.length,
                multiplayer_count: multiplayer,
                singleplayer_count: players.length - multiplayer,
                challenge_count: challenges.length,
                result_count: results.length,
                players,
                challenges: challenges.slice(0, 5),
                results: results.slice(0, 5)
            });
        } catch (error) {
            console.error(
                "[DASHBOARD] Presence lookup failed:",
                error.response?.status || error.message,
                error.response?.data || ""
            );
            return res.status(503).json({
                success: false,
                players: [],
                error: "Online presence is temporarily unavailable."
            });
        }
    }
);

app.post(
    "/presence/offline",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        try {
            const acGuid = req.mdpIdentity.acGuid;
            await upstashPipeline([
                ["DEL", presenceKeyForAcGuid(acGuid)],
                ["ZREM", PRESENCE_INDEX_KEY, acGuid]
            ]);
            return res.status(200).json({
                success: true,
                server_time: nowUnixSeconds()
            });
        } catch (error) {
            console.error(
                "[PRESENCE] Offline update failed:",
                error.response?.status || error.message,
                error.response?.data || ""
            );
            return res.status(503).json({
                success: false,
                error:
                    "Presence removal is temporarily unavailable."
            });
        }
    }
);
// =========================================================
// Beat My Time challenges (phase two)
// =========================================================
app.post(
    "/challenges",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        try {
            const config = req.mdpOnlineConfig || await getOnlineConfig();
            if (serviceUnavailable(config) || config.features.challenges !== true) {
                return onlineUnavailableResponse(res, config, "Online challenges");
            }
            const fromPlayerId = req.mdpIdentity.acGuid;
            const toPlayerId = normalizeAcGuid(
                req.body?.target_player_id
            );
            const type = cleanChallengeType(req.body?.type);
            let modeKey = cleanModeKey(req.body?.mode_key);
            let modeLabel = cleanText(req.body?.mode_label, 120);
            let targetMs = Math.round(Number(req.body?.target_ms));
            const liveRaceType = cleanLiveRaceType(req.body?.race_type);
            const rollSpeedKmh = 0;
            const requestedDragModeIndex = Math.round(Number(req.body?.drag_mode_index) || 0);
            let dragModeIndex = 0;
            let finishType = "";
            let finishValue = 0;
            const sourceRunRef = cleanText(req.body?.source_run_ref, 100);
            const sourceRunTimestamp = Math.floor(
                Number(req.body?.source_run_timestamp) || 0
            );
            if (!toPlayerId || toPlayerId === fromPlayerId) {
                return res.status(400).json({
                    success: false,
                    error: "Select another online player."
                });
            }
            if (!["beat_my_time", "touge", "live_race"].includes(type)) {
                return res.status(400).json({
                    success: false,
                    error: "Unsupported challenge type."
                });
            }
            if (type === "beat_my_time" && config.features.beat_my_time !== true) {
                return onlineUnavailableResponse(res, config, "Beat My Time");
            }
            if (type === "touge" && config.features.touge !== true) {
                return onlineUnavailableResponse(res, config, "Touge Battles");
            }
            if (type === "live_race" && config.features.live_race !== true) {
                return onlineUnavailableResponse(res, config, "Live Race");
            }
            if (type === "touge") {
                modeKey = "touge:basic";
                modeLabel = "Basic Touge";
                targetMs = 0;
            }
            if (type === "live_race") {
                if (liveRaceType === "roll") {
                    modeKey = "live:roll";
                    modeLabel = "Live Roll ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¢ 50ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œ120 km/h formation ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¢ Finish 200 km/h";
                    finishType = "speed_kmh";
                    finishValue = 200;
                } else {
                    dragModeIndex = requestedDragModeIndex;
                    if (dragModeIndex !== 2 && dragModeIndex !== 3) {
                        return res.status(400).json({
                            success: false,
                            error: "Live Drag requires a 1/4 mile or 1/2 mile challenge distance."
                        });
                    }
                    modeKey = dragModeIndex === 2 ? "distance:1320" : "distance:2640";
                    modeLabel = dragModeIndex === 2 ? "Live Drag ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¢ 1/4 Mile" : "Live Drag ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€šÃ‚Â¢ 1/2 Mile";
                    finishType = "distance_m";
                    finishValue = dragModeIndex === 2 ? 402.336 : 804.672;
                }
                targetMs = 0;
            }
            if (!modeKey || !modeLabel) {
                return res.status(400).json({
                    success: false,
                    error: "A valid challenge mode is required."
                });
            }
            if (type === "beat_my_time"
                && (!Number.isFinite(targetMs) || targetMs < 100 || targetMs > 3600000)) {
                return res.status(400).json({
                    success: false,
                    error: "Target time is outside the supported range."
                });
            }
            const now = nowUnixSeconds();
            const [fromPresence, toPresence] = await Promise.all([
                getPresenceRecord(fromPlayerId),
                getPresenceRecord(toPlayerId)
            ]);
            if (!toPresence
                || now - Number(toPresence.updated_at || 0) > config.network.presence_ttl_seconds) {
                return res.status(404).json({
                    success: false,
                    error: "That player is no longer online."
                });
            }
            if (!fromPresence || now - Number(fromPresence.updated_at || 0) > config.network.presence_ttl_seconds) {
                return res.status(409).json({
                    success: false,
                    error: "Your online presence is no longer active."
                });
            }
            const fromMultiplayer = cleanSessionType(fromPresence.session_type) === "multiplayer";
            const toMultiplayer = cleanSessionType(toPresence.session_type) === "multiplayer";
            if (!fromMultiplayer || !toMultiplayer) {
                return res.status(409).json({
                    success: false,
                    error: "Challenges require both players to be in multiplayer."
                });
            }
            const targetAccess = cleanChallengeAccess(
                toPresence.challenge_access
            );
            const targetAvailability = cleanAvailability(
                toPresence.availability
            );
            const sameServer = fromMultiplayer && toMultiplayer && cleanHash(fromPresence.server_hash) !== "" && cleanHash(fromPresence.server_hash) === cleanHash(toPresence.server_hash);
            if ((type === "touge" || type === "live_race") && !sameServer) {
                return res.status(409).json({
                    success: false,
                    error: type === "live_race"
                        ? "Live Race requires both players on the same server."
                        : "Basic Touge requires both players on the same server."
                });
            }
            if (targetAvailability === "dnd" || targetAccess === "off") {
                return res.status(403).json({
                    success: false,
                    error: "That player is not accepting challenges."
                });
            }
            // Phase-two "Friends" is intentionally conservative until a real
            // friend graph exists: only players in the same AC server qualify.
            if (targetAccess === "friends" && !sameServer) {
                return res.status(403).json({
                    success: false,
                    error: "Friends access currently allows same-server players only."
                });
            }
            const pairKey = challengePairKey(fromPlayerId, toPlayerId);
            const existingId = cleanText(
                await upstashCommand("GET", pairKey),
                64
            );
            if (existingId) {
                const existing = await getChallengeRecord(existingId);
                if (challengeIsActive(existing, now)) {
                    return res.status(409).json({
                        success: false,
                        error: "An active challenge already exists between these players.",
                        challenge: publicChallenge(existing)
                    });
                }
                await upstashCommand("DEL", pairKey);
            }
            const challengeId = crypto.randomBytes(16).toString("hex");
            const challengeTtl = config.challenges.ttl_seconds;
            const pendingTimeout = type === "live_race"
                ? config.challenges.live_race.pending_timeout_seconds
                : type === "touge"
                    ? config.challenges.touge.pending_timeout_seconds
                    : config.challenges.beat_my_time.pending_timeout_seconds;
            const expiresAt = now + pendingTimeout;
            const tougeDifficulty = cleanTougeDifficulty(req.body?.difficulty);
            const tougeRules = config.touge_rules[tougeDifficulty];
            const challengerRole = cleanTougeRole(req.body?.challenger_role);
            const challenge = {
                id: challengeId,
                type,
                from_player_id: fromPlayerId,
                from_driver_name: cleanText(fromPresence?.driver_name, 100) || "Driver",
                to_player_id: toPlayerId,
                to_driver_name: cleanText(toPresence.driver_name, 100) || "Driver",
                from_car_id: cleanText(fromPresence?.car_id, 100),
                to_car_id: cleanText(toPresence.car_id, 100),
                server_hash: (type === "touge" || type === "live_race")
                    ? cleanHash(toPresence.server_hash) : "",
                track_hash: (type === "touge" || type === "live_race")
                    ? cleanHash(toPresence.track_hash) : "",
                challenger_role: type === "touge" ? challengerRole : "",
                difficulty: type === "touge" ? tougeDifficulty : "",
                gap_limit_m: type === "touge" ? tougeRules.gap_limit_m : 0,
                grace_seconds: type === "touge" ? tougeRules.grace_seconds : 0,
                duration_seconds: type === "live_race"
                    ? config.challenges.live_race.duration_seconds
                    : type === "touge" ? config.challenges.touge.duration_seconds : 0,
                mode_key: modeKey,
                mode_label: modeLabel,
                target_ms: targetMs,
                source_run_ref: sourceRunRef,
                source_run_timestamp: sourceRunTimestamp,
                status: "pending",
                created_at: now,
                accepted_at: 0,
                expires_at: expiresAt,
                attempts: 0,
                best_ms: 0,
                last_attempt_ms: 0,
                last_attempt_at: 0,
                beaten: false,
                completed_at: 0,
                terminal_at: 0,
                result_ids: [],
                winner_player_id: "",
                winner_role: "",
                forfeited_by: "",
                result_reason: "",
                result_elapsed_ms: 0,
                final_gap_m: 0,
                min_gap_m: 0,
                max_gap_m: 0,
                race_type: type === "live_race" ? liveRaceType : "",
                roll_speed_kmh: 0,
                pace_driver_id: type === "live_race" && liveRaceType === "roll" ? fromPlayerId : "",
                chase_driver_id: type === "live_race" && liveRaceType === "roll" ? toPlayerId : "",
                drag_mode_index: type === "live_race" ? dragModeIndex : 0,
                finish_type: type === "live_race" ? finishType : "",
                finish_value: type === "live_race" ? finishValue : 0,
                loser_player_id: "",
                result_tie: false,
                result_delta_ms: 0,
                result_first_at_ms: 0,
                result_deadline_at_ms: 0,
                version: type === "live_race" ? 5 : type === "touge" ? 2 : 1
            };
            await upstashPipeline([
                [
                    "SET",
                    challengeKey(challengeId),
                    JSON.stringify(challenge),
                    "EX",
                    challengeTtl
                ],
                ["ZADD", CHALLENGE_INDEX_KEY, now, challengeId],
                ["ZADD", challengeInboxKey(toPlayerId), expiresAt, challengeId],
                ["ZADD", challengeOutboxKey(fromPlayerId), expiresAt, challengeId],
                ["EXPIRE", challengeInboxKey(toPlayerId), challengeTtl],
                ["EXPIRE", challengeOutboxKey(fromPlayerId), challengeTtl],
                ["SET", pairKey, challengeId, "EX", pendingTimeout]
            ]);
            resetChallengePollGuard(fromPlayerId);
            return res.status(201).json({
                success: true,
                server_time: now,
                challenge: publicChallenge(challenge)
            });
        } catch (error) {
            console.error(
                "[CHALLENGE] Create failed:",
                error.response?.status || error.message,
                error.response?.data || ""
            );
            return res.status(503).json({
                success: false,
                error: "The challenge could not be created."
            });
        }
    }
);
app.get(
    "/challenges",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        const config = req.mdpOnlineConfig || await getOnlineConfig();
        if (serviceUnavailable(config) || config.features.challenges !== true) {
            return onlineUnavailableResponse(res, config, "Online challenges");
        }
        const playerId = req.mdpIdentity.acGuid;
        // Missing type preserves the phase-two contract for older Beat My Time clients.
        const requestedType = cleanChallengeType(req.query?.type) || "beat_my_time";
        if (requestedType === "beat_my_time" && config.features.beat_my_time !== true) {
            return onlineUnavailableResponse(res, config, "Beat My Time");
        }
        if (requestedType === "touge" && config.features.touge !== true) {
            return onlineUnavailableResponse(res, config, "Touge Battles");
        }
        if (requestedType === "live_race" && config.features.live_race !== true) {
            return onlineUnavailableResponse(res, config, "Live Race");
        }
        const poll = allowChallengePoll(playerId, requestedType);
        if (!poll.allowed) {
            res.set("Retry-After", String(poll.retryAfter));
            return res.status(429).json({
                success: false,
                rate_limited: true,
                retry_after: poll.retryAfter,
                error: "Challenge updates were requested too quickly."
            });
        }
        try {
            const now = nowUnixSeconds();
            const inboxKey = challengeInboxKey(playerId);
            const outboxKey = challengeOutboxKey(playerId);
            const [, , incomingIds, outgoingIds] = await upstashPipeline([
                ["ZREMRANGEBYSCORE", inboxKey, 0, now - 1],
                ["ZREMRANGEBYSCORE", outboxKey, 0, now - 1],
                [
                    "ZRANGEBYSCORE", inboxKey, now, "+inf",
                    "LIMIT", 0, config.limits.max_challenges_per_list
                ],
                [
                    "ZRANGEBYSCORE", outboxKey, now, "+inf",
                    "LIMIT", 0, config.limits.max_challenges_per_list
                ]
            ]);
            const incoming = Array.isArray(incomingIds) ? incomingIds : [];
            const outgoing = Array.isArray(outgoingIds) ? outgoingIds : [];
            const uniqueIds = [...new Set([...incoming, ...outgoing])]
                .map((value) => cleanText(value, 64))
                .filter((value) => /^[a-f0-9]{32}$/.test(value));
            let stored = [];
            if (uniqueIds.length > 0) {
                stored = await upstashPipeline(
                    uniqueIds.map((id) => ["GET", challengeKey(id)])
                );
            }
            const byId = new Map();
            uniqueIds.forEach((id, index) => {
                const parsed = parseStoredJson(stored[index], "challenge record");
                const parsedType = cleanChallengeType(parsed?.type) || "beat_my_time";
                if (parsed && Number(parsed.expires_at || 0) >= now
                    && (requestedType === "all" || parsedType === requestedType)) {
                    byId.set(id, publicChallenge(parsed));
                }
            });
            const newestFirst = (a, b) =>
                Number(b.created_at || 0) - Number(a.created_at || 0);
            const incomingChallenges = incoming
                .map((id) => byId.get(String(id)))
                .filter(Boolean)
                .sort(newestFirst);
            const outgoingChallenges = outgoing
                .map((id) => byId.get(String(id)))
                .filter(Boolean)
                .sort(newestFirst);
            return res.status(200).json({
                success: true,
                server_time: now,
                expires_in: config.challenges.ttl_seconds,
                incoming: incomingChallenges,
                outgoing: outgoingChallenges
            });
        } catch (error) {
            console.error(
                "[CHALLENGE] List failed:",
                error.response?.status || error.message,
                error.response?.data || ""
            );
            return res.status(503).json({
                success: false,
                incoming: [],
                outgoing: [],
                error: "Challenges are temporarily unavailable."
            });
        }
    }
);
app.post(
    "/challenges/:id/respond",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        try {
            const config = req.mdpOnlineConfig || await getOnlineConfig();
            const challenge = await getChallengeRecord(req.params.id);
            const playerId = req.mdpIdentity.acGuid;
            const action = cleanText(req.body?.action, 20).toLowerCase();
            const now = nowUnixSeconds();
            if (!challenge || Number(challenge.expires_at || 0) <= now) {
                return res.status(404).json({ success: false, error: "Challenge expired or not found." });
            }
            if (challenge.to_player_id !== playerId) {
                return res.status(403).json({ success: false, error: "Only the recipient can respond." });
            }
            if (challenge.status !== "pending") {
                return res.status(409).json({ success: false, error: "Challenge has already been answered." });
            }
            if (action !== "accept" && action !== "decline") {
                return res.status(400).json({ success: false, error: "Choose accept or decline." });
            }
            challenge.status = action === "accept" ? "accepted" : "declined";
            challenge.accepted_at = action === "accept" ? now : 0;
            challenge.terminal_at = action === "decline" ? now : 0;
            if (action === "accept") {
                challenge.expires_at = now + config.challenges.ttl_seconds;
            }
            const ttl = challengeTtlRemaining(challenge, now);
            const commands = [[
                "SET", challengeKey(challenge.id), JSON.stringify(challenge), "EX", ttl
            ]];
            if (action === "decline") {
                commands.push(["DEL", challengePairKey(challenge.from_player_id, challenge.to_player_id)]);
                commands.push(["DEL", tougeSyncKey(challenge.id)]);
                commands.push(["DEL", liveRaceSyncKey(challenge.id)]);
            } else {
                commands.push(["ZADD", challengeInboxKey(challenge.to_player_id), challenge.expires_at, challenge.id]);
                commands.push(["ZADD", challengeOutboxKey(challenge.from_player_id), challenge.expires_at, challenge.id]);
                commands.push(["EXPIRE", challengeInboxKey(challenge.to_player_id), ttl]);
                commands.push(["EXPIRE", challengeOutboxKey(challenge.from_player_id), ttl]);
                commands.push([
                    "SET",
                    challengePairKey(challenge.from_player_id, challenge.to_player_id),
                    challenge.id,
                    "EX",
                    ttl
                ]);
            }
            await upstashPipeline(commands);
            resetChallengePollGuard(playerId);
            return res.status(200).json({
                success: true,
                server_time: now,
                challenge: publicChallenge(challenge)
            });
        } catch (error) {
            console.error("[CHALLENGE] Response failed:", error.response?.status || error.message);
            return res.status(503).json({ success: false, error: "The response could not be saved." });
        }
    }
);
app.post(
    "/challenges/:id/cancel",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        try {
            const challenge = await getChallengeRecord(req.params.id);
            const playerId = req.mdpIdentity.acGuid;
            const now = nowUnixSeconds();

            if (!challenge || Number(challenge.expires_at || 0) <= now) {
                return res.status(404).json({ success: false, error: "Challenge expired or not found." });
            }

            const isChallenger = challenge.from_player_id === playerId;
            const isRecipient = challenge.to_player_id === playerId;
            const challengeType = cleanChallengeType(challenge.type);
            const isAcceptedLive = ["touge", "live_race"].includes(challengeType)
                && challenge.status === "accepted";

            if (!isChallenger && !(isRecipient && isAcceptedLive)) {
                return res.status(403).json({
                    success: false,
                    error: isAcceptedLive
                        ? "Only a participant can cancel this live challenge."
                        : "Only the challenger can cancel."
                });
            }

            if (!["pending", "accepted"].includes(challenge.status)) {
                return res.status(409).json({ success: false, error: "Challenge is already closed." });
            }

            challenge.status = "cancelled";
            challenge.terminal_at = now;
            challenge.result_reason = cleanText(req.body?.reason, 80).toLowerCase()
                || (isAcceptedLive ? "opponent_missing_before_start" : "cancelled");

            await upstashPipeline([
                ["SET", challengeKey(challenge.id), JSON.stringify(challenge), "EX", challengeTtlRemaining(challenge, now)],
                ["DEL", challengePairKey(challenge.from_player_id, challenge.to_player_id)],
                ["DEL", tougeSyncKey(challenge.id)],
                ["DEL", liveRaceSyncKey(challenge.id)]
            ]);

            resetChallengePollGuard(challenge.from_player_id);
            resetChallengePollGuard(challenge.to_player_id);

            return res.status(200).json({
                success: true,
                server_time: now,
                challenge: publicChallenge(challenge)
            });
        } catch (error) {
            console.error("[CHALLENGE] Cancel failed:", error.response?.status || error.message);
            return res.status(503).json({ success: false, error: "The challenge could not be cancelled." });
        }
    }
);
app.post("/challenges/:id/forfeit", requireLinkedIdentity, async (req, res) => {
    noStore(res);
    try {
        const config = req.mdpOnlineConfig || await getOnlineConfig();
        if (serviceUnavailable(config) || config.features.challenges !== true || config.features.beat_my_time !== true) return onlineUnavailableResponse(res, config, "Beat My Time");

        const challenge = await getChallengeRecord(req.params.id);
        const playerId = req.mdpIdentity.acGuid;
        const now = nowUnixSeconds();

        if (!challenge || Number(challenge.expires_at || 0) <= now) return res.status(404).json({ success: false, error: "Challenge expired or not found." });
        if (cleanChallengeType(challenge.type) !== "beat_my_time") return res.status(400).json({ success: false, error: "Only Beat My Time challenges can be forfeited here." });
        if (challenge.status !== "accepted") return res.status(409).json({ success: false, error: "Only an accepted challenge can be forfeited." });

        const isChallenger = challenge.from_player_id === playerId;
        const isRecipient = challenge.to_player_id === playerId;
        if (!isChallenger && !isRecipient) return res.status(403).json({ success: false, error: "Only a challenge participant can forfeit." });

        challenge.status = "forfeited";
        challenge.terminal_at = now;
        challenge.completed_at = now;
        challenge.forfeited_by = playerId;
        challenge.winner_player_id = isChallenger ? challenge.to_player_id : challenge.from_player_id;
        challenge.result_reason = "forfeit";

        const ttl = challengeTtlRemaining(challenge, now);
        await upstashPipeline([
            ["SET", challengeKey(challenge.id), JSON.stringify(challenge), "EX", ttl],
            ["DEL", challengePairKey(challenge.from_player_id, challenge.to_player_id)]
        ]);

        resetChallengePollGuard(challenge.from_player_id);
        resetChallengePollGuard(challenge.to_player_id);

        return res.status(200).json({ success: true, server_time: now, challenge: publicChallenge(challenge) });
    } catch (error) {
        console.error("[CHALLENGE] Forfeit failed:", error.response?.status || error.message);
        return res.status(503).json({ success: false, error: "The challenge could not be forfeited." });
    }
});
app.post(
    "/challenges/:id/touge-sync",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        try {
            const config = req.mdpOnlineConfig || await getOnlineConfig();
            if (serviceUnavailable(config)
                || config.features.challenges !== true
                || config.features.touge !== true
                || config.features.touge_sync !== true) {
                return onlineUnavailableResponse(res, config, "Touge synchronization");
            }
            const challenge = await getChallengeRecord(req.params.id);
            const playerId = req.mdpIdentity.acGuid;
            const nowSeconds = nowUnixSeconds();
            const nowMs = Date.now();
            if (!challenge || Number(challenge.expires_at || 0) <= nowSeconds) {
                return res.status(404).json({ success: false, error: "Challenge expired or not found." });
            }
            if (cleanChallengeType(challenge.type) !== "touge") {
                return res.status(400).json({ success: false, error: "Touge synchronization is only available for Touge challenges." });
            }
            if (challenge.status !== "accepted") {
                return res.status(409).json({ success: false, error: "Touge challenge is not active." });
            }
            let actor = "";
            if (challenge.from_player_id === playerId) actor = "from";
            if (challenge.to_player_id === playerId) actor = "to";
            if (!actor) {
                return res.status(403).json({ success: false, error: "Only a Touge participant can synchronize this start." });
            }
            const ready = req.body?.ready === true;
            const ttlMs = Math.max(1000, challengeTtlRemaining(challenge, nowSeconds) * 1000);
            const raw = await upstashCommand(
                "EVAL",
                TOUGE_SYNC_SCRIPT,
                1,
                tougeSyncKey(challenge.id),
                actor,
                ready ? 1 : 0,
                nowMs,
                config.challenges.touge.ready_stale_ms,
                config.challenges.touge.start_lead_ms,
                ttlMs
            );
            if (!Array.isArray(raw) || raw.length < 6) {
                throw new Error("Touge synchronization returned an invalid response.");
            }
            const fromReady = Number(raw[0]) === 1;
            const toReady = Number(raw[1]) === 1;
            const startAtMs = Math.max(0, Number(raw[2]) || 0);
            const generation = Math.max(0, Number(raw[3]) || 0);
            const peerReady = actor === "from" ? toReady : fromReady;
            const ownReady = actor === "from" ? fromReady : toReady;
            return res.status(200).json({
                success: true,
                server_time_ms: nowMs,
                ready: ownReady,
                peer_ready: peerReady,
                both_ready: fromReady && toReady,
                start_at_ms: startAtMs,
                generation,
                countdown_seconds: Math.ceil(config.challenges.touge.start_lead_ms / 1000)
            });
        } catch (error) {
            console.error("[TOUGE] Synchronization failed:", error.response?.status || error.message);
            return res.status(503).json({ success: false, error: "Touge start synchronization is temporarily unavailable." });
        }
    }
);
app.post(
    "/challenges/:id/result",
    requireLinkedIdentity,
    async (req, res) => {
        noStore(res);
        try {
            const config = req.mdpOnlineConfig || await getOnlineConfig();
            if (serviceUnavailable(config) || config.features.challenges !== true) {
                return onlineUnavailableResponse(res, config, "Online challenges");
            }
            const challenge = await getChallengeRecord(req.params.id);
            const playerId = req.mdpIdentity.acGuid;
            const now = nowUnixSeconds();
            const elapsedMs = Math.round(Number(req.body?.elapsed_ms));
            const modeKey = cleanModeKey(req.body?.mode_key);
            const resultId = cleanText(req.body?.result_id, 100);
            const completedAt = Math.floor(Number(req.body?.completed_at) || now);
            const valid = req.body?.valid === true;
            if (!challenge || Number(challenge.expires_at || 0) <= now) {
                return res.status(404).json({ success: false, error: "Challenge expired or not found." });
            }
            const challengeType = cleanChallengeType(challenge.type) || "beat_my_time";
            const isParticipant = challenge.from_player_id === playerId
                || challenge.to_player_id === playerId;
            if (challengeType === "live_race") {
                return res.status(400).json({
                    success: false,
                    error: "Use the synchronized Live Race result endpoint for Live Race results."
                });
            }
            if ((challengeType === "beat_my_time" && challenge.to_player_id !== playerId)
                || (challengeType === "touge" && !isParticipant)) {
                return res.status(403).json({ success: false, error: "Only a challenge participant can submit this result." });
            }
            if (challenge.status !== "accepted") {
                return res.status(409).json({ success: false, error: "Challenge is not active." });
            }
            if (!valid) {
                return res.status(400).json({ success: false, error: "Only valid completed runs are accepted." });
            }
            if (challengeType === "touge") {
                const winnerPlayerId = normalizeAcGuid(req.body?.winner_player_id);
                const winnerRole = cleanText(req.body?.winner_role, 20).toLowerCase();
                const resultReason = cleanText(req.body?.reason, 80).toLowerCase();
                const finalGapM = Number(req.body?.final_gap_m);
                const minGapM = Number(req.body?.min_gap_m);
                const maxGapM = Number(req.body?.max_gap_m);
                const participants = [challenge.from_player_id, challenge.to_player_id];
                const allowedReasons = new Set([
                    "escape_sustained", "duration_survived",
                    "local_reset_or_teleport", "opponent_reset_or_teleport",
                    "opponent_lost_or_disconnected", "local_stopped_forfeit",
                    "opponent_stopped_forfeit"
                ]);
                if (!resultId || !participants.includes(winnerPlayerId)
                    || !["leader", "follower"].includes(winnerRole)
                    || !allowedReasons.has(resultReason)
                    || !Number.isFinite(elapsedMs) || elapsedMs < 0 || elapsedMs > 300000
                    || completedAt + 2 < Number(challenge.accepted_at || 0)) {
                    return res.status(400).json({ success: false, error: "Completed Touge result data is invalid." });
                }
                const resultIds = Array.isArray(challenge.result_ids)
                    ? challenge.result_ids.map((value) => cleanText(value, 100)) : [];
                if (resultIds.includes(resultId)) {
                    return res.status(409).json({
                        success: false,
                        duplicate: true,
                        error: "This Touge result was already submitted."
                    });
                }
                challenge.result_ids = [resultId, ...resultIds].slice(0, 20);
                challenge.status = "completed";
                challenge.completed_at = now;
                challenge.terminal_at = now;
                challenge.winner_player_id = winnerPlayerId;
                challenge.winner_role = winnerRole;
                challenge.result_reason = resultReason;
                challenge.result_elapsed_ms = elapsedMs;
                challenge.final_gap_m = Number.isFinite(finalGapM) ? Math.max(0, finalGapM) : 0;
                challenge.min_gap_m = Number.isFinite(minGapM) ? Math.max(0, minGapM) : 0;
                challenge.max_gap_m = Number.isFinite(maxGapM) ? Math.max(0, maxGapM) : 0;
                const ttl = challengeTtlRemaining(challenge, now);
                await upstashPipeline([
                    ["SET", challengeKey(challenge.id), JSON.stringify(challenge), "EX", ttl],
                    ["DEL", challengePairKey(challenge.from_player_id, challenge.to_player_id)],
                    ["DEL", tougeSyncKey(challenge.id)]
                ]);
                resetChallengePollGuard(challenge.from_player_id);
                resetChallengePollGuard(challenge.to_player_id);
                return res.status(200).json({
                    success: true,
                    server_time: now,
                    challenge: publicChallenge(challenge)
                });
            }
            if (!modeKey || modeKey !== challenge.mode_key) {
                return res.status(400).json({ success: false, error: "Completed run does not match the challenge mode." });
            }
            if (!Number.isFinite(elapsedMs) || elapsedMs < 100 || elapsedMs > 3600000 || !resultId) {
                return res.status(400).json({ success: false, error: "Completed result data is invalid." });
            }
            if (completedAt + 2 < Number(challenge.accepted_at || 0)) {
                return res.status(400).json({ success: false, error: "Run was completed before the challenge was accepted." });
            }
            const ttl = challengeTtlRemaining(challenge, now);
            const resultIds = Array.isArray(challenge.result_ids)
                ? challenge.result_ids.map((value) => cleanText(value, 100))
                : [];
            if (resultIds.includes(resultId)) {
                return res.status(409).json({
                    success: false,
                    duplicate: true,
                    error: "This completed run was already submitted."
                });
            }
            challenge.result_ids = [resultId, ...resultIds].slice(0, 20);
            challenge.attempts = Number(challenge.attempts || 0) + 1;
            challenge.last_attempt_ms = elapsedMs;
            challenge.last_attempt_at = completedAt;
            const previousBest = Number(challenge.best_ms || 0);
            challenge.best_ms = previousBest > 0
                ? Math.min(previousBest, elapsedMs)
                : elapsedMs;
            const beaten = elapsedMs < Number(challenge.target_ms || 0);
            if (beaten) {
                challenge.beaten = true;
                challenge.status = "completed";
                challenge.completed_at = now;
                challenge.terminal_at = now;
            }
            const commands = [[
                "SET", challengeKey(challenge.id), JSON.stringify(challenge), "EX", ttl
            ]];
            if (beaten) {
                commands.push(["DEL", challengePairKey(challenge.from_player_id, challenge.to_player_id)]);
            }
            await upstashPipeline(commands);
            resetChallengePollGuard(playerId);
            return res.status(200).json({
                success: true,
                beaten,
                server_time: now,
                challenge: publicChallenge(challenge)
            });
        } catch (error) {
            console.error("[CHALLENGE] Result failed:", error.response?.status || error.message);
            return res.status(503).json({ success: false, error: "The completed result could not be saved." });
        }
    }
);
// =========================================================
// Persistent run storage and durable Discord outbox
// =========================================================
const RUN_KEY_PREFIX = "mydragypro:run:";
const RUN_GRAPH_KEY_PREFIX = "mydragypro:run-graph:";
const RUN_OUTBOX_KEY_PREFIX = "mydragypro:discord:outbox:";
const RUN_ALL_INDEX_KEY = "mydragypro:runs:all";
const RUN_PLAYER_INDEX_PREFIX = "mydragypro:runs:player:";
const RUN_KIND_INDEX_PREFIX = "mydragypro:runs:kind:";
const RUN_TELEPORT_INDEX_PREFIX = "mydragypro:runs:teleport:";
const RUN_LEADERBOARD_PREFIX = "mydragypro:leaderboard:";
const RUN_RECORD_CACHE_VERSION_KEY = "mydragypro:runs:record-cache-version";
const RUN_PENDING_INDEX_KEY = "mydragypro:discord:pending";
const RUN_PROCESSING_INDEX_KEY = "mydragypro:discord:processing";
const RUN_FAILED_INDEX_KEY = "mydragypro:discord:failed";
const RUN_RATE_KEY_PREFIX = "mydragypro:runs:rate:";
// Linked Accounts totals are derived from the existing per-player sorted-set
// indexes. The short process cache avoids repeating the same ZCARD commands on
// every dashboard refresh without adding another Redis structure.
const LINKED_RUN_TOTAL_CACHE_MS = 5 * 60 * 1000;
const linkedRunTotalCache = new Map();

const RUN_STORAGE_ENABLED = /^(1|true|yes|on)$/i.test(String(process.env.RUN_STORAGE_ENABLED || "false"));
const RUN_SCHEMA_VERSION = Math.max(1, Math.min(10, Number(process.env.RUN_SCHEMA_VERSION) || 1));
const RUN_GRAPH_TTL_SECONDS = Math.max(60, Math.min(604800, Number(process.env.RUN_GRAPH_TTL_SECONDS) || 250560));
const RUN_PENDING_RETENTION_DAYS = Math.max(1, Math.min(30, Number(process.env.RUN_PENDING_RETENTION_DAYS) || 7));
const RUN_DISCORD_MODE = ["disabled", "audit", "fallback", "bot"].includes(String(process.env.RUN_DISCORD_MODE || "disabled").toLowerCase())
    ? String(process.env.RUN_DISCORD_MODE || "disabled").toLowerCase()
    : "disabled";
const RUN_FALLBACK_GRACE_SECONDS = Math.max(15, Math.min(3600, Number(process.env.RUN_FALLBACK_GRACE_SECONDS) || 120));
const RUN_QUEUE_MAX_ATTEMPTS = Math.max(1, Math.min(50, Number(process.env.RUN_QUEUE_MAX_ATTEMPTS) || 10));
const RUN_BOT_API_KEY = process.env.RUN_BOT_API_KEY || DISCORD_DASHBOARD_SECRET || "";
const RUN_ACCEPTED_TYPES = new Set(["0-60", "0-100", "60-130", "100-150", "100-200", "200-250", "1320", "2640", "teleport"]);
const RUN_FORBIDDEN_GRAPH_FIELDS = new Set([
    "graphSm", "gGraphSm", "slopeGraphSm", "graphData", "gGraphData",
    "slopeGraphData", "telemetry", "chart", "chart_config", "graph_payload"
]);

function runKey(runId) { return `${RUN_KEY_PREFIX}${runId}`; }
function runGraphKey(runId) { return `${RUN_GRAPH_KEY_PREFIX}${runId}`; }
function runOutboxKey(runId) { return `${RUN_OUTBOX_KEY_PREFIX}${runId}`; }
function runPlayerIndexKey(playerKey) { return `${RUN_PLAYER_INDEX_PREFIX}${playerKey}`; }
function runKindIndexKey(kind) { return `${RUN_KIND_INDEX_PREFIX}${kind}`; }
function runLeaderboardKey(kind, game = "ac") { return game === "evo" ? `${RUN_LEADERBOARD_PREFIX}evo:${kind}` : `${RUN_LEADERBOARD_PREFIX}${kind}`; }
function cleanRunGame(value) { const game = String(value ?? "ac").trim().toLowerCase(); return game === "ac" || game === "evo" ? game : ""; }
function storedRunGame(record) { return record?.game === "evo" ? "evo" : "ac"; }
function runTeleportIndexKey(routeKey) { return `${RUN_TELEPORT_INDEX_PREFIX}${routeKey}`; }
function isPlainObject(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }
function runDigest(value) { return crypto.createHash("sha256").update(String(value || "")).digest("hex"); }
function finiteRunNumber(value, name, minimum, maximum, optional = false) {
    if ((value === undefined || value === null || value === "") && optional) return null;
    const parsed = Number(value);
    if (!Number.isFinite(parsed) || parsed < minimum || parsed > maximum) {
        throw new Error(`${name} is outside the accepted range.`);
    }
    return parsed;
}
function runBoolean(value, fallback = false) { return typeof value === "boolean" ? value : fallback; }
function cleanRunId(value) {
    const runId = String(value || "").trim();
    return /^[A-Za-z0-9_-]{16,80}$/.test(runId) ? runId : "";
}
function cleanRunType(value) {
    const kind = cleanText(value, 30).toLowerCase();
    return RUN_ACCEPTED_TYPES.has(kind) ? kind : "";
}
function cleanRunObjectText(value, maximum = 120) { return cleanText(value, maximum); }
function rejectGraphPayload(value, path = "run", depth = 0) {
    if (depth > 6 || value === null || value === undefined) return;
    if (Array.isArray(value)) {
        if (value.length > 128) throw new Error(`${path} contains an oversized collection.`);
        value.forEach((item, index) => rejectGraphPayload(item, `${path}[${index}]`, depth + 1));
        return;
    }
    if (!isPlainObject(value)) return;
    for (const [key, item] of Object.entries(value)) {
        if (RUN_FORBIDDEN_GRAPH_FIELDS.has(key)) {
            throw new Error("Graph telemetry is not accepted by the permanent run endpoint.");
        }
        rejectGraphPayload(item, `${path}.${key}`, depth + 1);
    }
}
function normalizeRunSplits(value) {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value) || value.length > 48) throw new Error("splits must be an array with at most 48 entries.");
    return value.map((entry, index) => {
        if (!isPlainObject(entry)) throw new Error(`splits[${index}] is invalid.`);
        const name = cleanRunObjectText(entry.name, 40);
        if (!name) throw new Error(`splits[${index}].name is required.`);
        return {
            name,
            time_s: finiteRunNumber(entry.time_s, `splits[${index}].time_s`, 0, 3600),
            trap_mph: finiteRunNumber(entry.trap_mph, `splits[${index}].trap_mph`, 0, 500, true)
        };
    });
}
function normalizeTeleportSection(value) {
    if (value === undefined || value === null) return null;
    if (!isPlainObject(value)) throw new Error("teleport must be an object.");
    const startPoint = cleanRunObjectText(value.start_point, 100);
    const endPoint = cleanRunObjectText(value.end_point, 100);
    if (!startPoint || !endPoint) throw new Error("Teleport start and end points are required.");
    const routeKey = runDigest(`${startPoint.toLowerCase()}\n${endPoint.toLowerCase()}`).slice(0, 32);
    return {
        start_group: cleanRunObjectText(value.start_group, 80),
        start_point: startPoint,
        start_index: finiteRunNumber(value.start_index, "teleport.start_index", -1000000, 1000000, true),
        end_group: cleanRunObjectText(value.end_group, 80),
        end_point: endPoint,
        end_index: finiteRunNumber(value.end_index, "teleport.end_index", -1000000, 1000000, true),
        route_name: cleanRunObjectText(value.route_name, 220) || `${startPoint} ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â€šÂ¬ ÃƒÂ¢Ã¢â€šÂ¬Ã¢â€žÂ¢ ${endPoint}`,
        loop_id: cleanRunObjectText(value.loop_id, 80),
        leg_number: finiteRunNumber(value.leg_number, "teleport.leg_number", 0, 10000, true),
        personal_best: runBoolean(value.personal_best),
        personal_best_delta_s: finiteRunNumber(value.personal_best_delta_s, "teleport.personal_best_delta_s", -3600, 3600, true),
        route_key: routeKey
    };
}
function normalizeRunSubmission(body, identity) {
    const source = isPlainObject(body?.run) ? body.run : null;
    if (!source) throw new Error("run must be an object.");
    rejectGraphPayload(source);
    const allowed = new Set([
        "schema_version", "run_id", "created_at_client", "driver", "app_version", "run_type", "game",
        "elapsed_time_s", "distance_m", "slope_pct", "elevation_delta_m", "unit_system",
        "splits", "car", "track", "server", "session", "integrity", "validity",
        "verification_level", "leaderboard_eligible", "discord", "teleport", "sponsored_track"
    ]);
    for (const key of Object.keys(source)) {
        if (!allowed.has(key)) throw new Error(`Unexpected run field: ${key}`);
    }
    const runId = cleanRunId(source.run_id);
    if (!runId) throw new Error("run_id is invalid.");
    const runType = cleanRunType(source.run_type);
    if (!runType) throw new Error("run_type is invalid.");
    const game = cleanRunGame(source.game);
    if (!game) throw new Error("game must be ac or evo.");
    const driver = isPlainObject(source.driver) ? source.driver : {};
    const car = isPlainObject(source.car) ? source.car : {};
    const track = isPlainObject(source.track) ? source.track : {};
    const server = isPlainObject(source.server) ? source.server : {};
    const session = isPlainObject(source.session) ? source.session : {};
    const integrity = isPlainObject(source.integrity) ? source.integrity : {};
    const validity = isPlainObject(source.validity) ? source.validity : {};
    const discord = isPlainObject(source.discord) ? source.discord : {};
    const teleport = runType === "teleport" ? normalizeTeleportSection(source.teleport) : null;
    if (runType === "teleport" && !teleport) throw new Error("teleport metadata is required for Teleport runs.");
    const online = runBoolean(session.online);
    const integrityOk = runBoolean(integrity.self_hash_ok);
    const slope = finiteRunNumber(source.slope_pct, "slope_pct", -100, 100, true);
    const clientValid = runBoolean(validity.valid, true);
    const valid = runType === "teleport" ? clientValid : clientValid && (slope === null || slope >= -1.0);
    const verificationLevel = online
        ? (integrityOk ? "online_integrity" : "online_unverified")
        : "offline";
    const createdAtServer = nowUnixSeconds();
    const createdAtClient = Math.round(finiteRunNumber(source.created_at_client, "created_at_client", 1, 4102444800));
    const playerKey = runDigest(identity.acGuid);
    const accountId = cleanAccountId(identity.accountId);
    const discordRequested = runBoolean(discord.requested);
    const record = {
        schema_version: RUN_SCHEMA_VERSION,
        game,
        run_id: runId,
        created_at_client: createdAtClient,
        created_at_server: createdAtServer,
        player_key: playerKey,
        // player_key remains the original per-AC-identity ownership/index key.
        // leaderboard_key is present only for a backend-verified external account.
        leaderboard_key: accountId,
        discord_id: cleanText(identity.discordId, 30),
        steam_id: cleanSteamId(identity.steamId),
        identity: {
            version: 1,
            account_id: accountId,
            verified: Boolean(accountId),
            discord_linked: Boolean(identity.discordId),
            steam_linked: Boolean(identity.steamId)
        },
        driver: {
            display_name: cleanRunObjectText(driver.display_name, 100) || "Driver",
            country: cleanRunObjectText(driver.country, 12),
            role: cleanRunObjectText(driver.role, 30) || "Guest",
            pro: runBoolean(driver.pro),
            entitlement_source: "client"
        },
        app_version: cleanRunObjectText(source.app_version, 30),
        run_type: runType,
        elapsed_time_s: finiteRunNumber(source.elapsed_time_s, "elapsed_time_s", 0.001, 3600),
        distance_m: finiteRunNumber(source.distance_m, "distance_m", 0, 10000000, true),
        slope_pct: slope,
        elevation_delta_m: finiteRunNumber(source.elevation_delta_m, "elevation_delta_m", -100000, 100000, true),
        unit_system: source.unit_system === "metric" ? "metric" : "imperial",
        splits: normalizeRunSplits(source.splits),
        car: {
            id: cleanRunObjectText(car.id, 120),
            display_name: cleanRunObjectText(car.display_name, 160) || "Unknown"
        },
        track: {
            id: cleanRunObjectText(track.id, 200),
            configuration: cleanRunObjectText(track.configuration, 120),
            display_name: cleanRunObjectText(track.display_name, 200) || "Unknown"
        },
        server: {
            id: cleanRunObjectText(server.id, 200),
            display_name: cleanRunObjectText(server.display_name, 200) || (online ? "Unknown" : "N/A (Offline)")
        },
        session: { online },
        integrity: {
            self_hash_ok: integrityOk,
            update_level: cleanRunObjectText(integrity.update_level, 20) || "unknown"
        },
        validity: {
            valid,
            reason: valid ? "" : (cleanRunObjectText(validity.reason, 160) || "Run did not pass validation")
        },
        verification_level: verificationLevel,
        leaderboard_eligible: valid && online && integrityOk && runBoolean(source.leaderboard_eligible, true),
        discord: {
            requested: discordRequested,
            post_type: runType === "teleport" ? "teleport" : "timing",
            target: runType === "teleport" ? "teleport" : "run",
            direct_webhook_enabled: runBoolean(discord.direct_webhook_enabled)
        },
        teleport,
        sponsored_track: runBoolean(source.sponsored_track)
    };
    return record;
}

const STORE_RUN_SCRIPT = String.raw`
local run_key = KEYS[1]
if redis.call('EXISTS', run_key) == 1 then return 0 end
redis.call('SET', run_key, ARGV[1])
redis.call('ZADD', KEYS[2], ARGV[2], ARGV[3])
redis.call('ZADD', KEYS[3], ARGV[2], ARGV[3])
redis.call('ZADD', KEYS[4], ARGV[2], ARGV[3])
if KEYS[5] ~= '' and ARGV[4] ~= '' then redis.call('ZADD', KEYS[5], ARGV[5], ARGV[3]) end
if KEYS[6] ~= '' then redis.call('ZADD', KEYS[6], ARGV[2], ARGV[3]) end
redis.call('SET', KEYS[7], ARGV[6])
if ARGV[7] == '1' then redis.call('ZADD', KEYS[8], ARGV[8], ARGV[3]) end
return 1
`;

// Permanently remove the run bundle and every exact sorted-set reference in a
// single Redis operation. KEYS[1..3] are the run, graph, and Discord outbox
// records; KEYS[4] is a cross-instance cache generation; the remaining keys
// are indexes whose member is ARGV[1] (run_id).
const DELETE_RUN_SCRIPT = String.raw`
local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
redis.call('DEL', KEYS[1], KEYS[2], KEYS[3])
redis.call('INCR', KEYS[4])
for index = 5, #KEYS do
  redis.call('ZREM', KEYS[index], ARGV[1])
end
return 1
`;

const CLAIM_RUN_SCRIPT = String.raw`
if not redis.call('ZSCORE', KEYS[1], ARGV[1]) then return '' end
local raw = redis.call('GET', KEYS[2])
if not raw then redis.call('ZREM', KEYS[1], ARGV[1]); return '' end
local item = cjson.decode(raw)
if item.state == 'posted' or item.state == 'posted_by_webhook' or item.state == 'stored_only' or item.state == 'failed' then
  redis.call('ZREM', KEYS[1], ARGV[1]); return ''
end
if tonumber(item.attempts or 0) >= tonumber(ARGV[5]) then
  item.state = 'failed'; item.last_error = 'maximum attempts exceeded'; item.updated_at = tonumber(ARGV[2])
  redis.call('SET', KEYS[2], cjson.encode(item)); redis.call('ZREM', KEYS[1], ARGV[1]); redis.call('ZADD', KEYS[4], ARGV[2], ARGV[1]); return ''
end
redis.call('ZREM', KEYS[1], ARGV[1])
item.state = 'processing'; item.attempts = tonumber(item.attempts or 0) + 1; item.lease_token = ARGV[3]
item.lease_expires_at = tonumber(ARGV[4]); item.worker_id = ARGV[6]; item.updated_at = tonumber(ARGV[2])
local encoded = cjson.encode(item)
redis.call('SET', KEYS[2], encoded); redis.call('ZADD', KEYS[3], ARGV[4], ARGV[1])
return encoded
`;

const RECOVER_RUN_SCRIPT = String.raw`
local raw = redis.call('GET', KEYS[2])
redis.call('ZREM', KEYS[1], ARGV[1])
if not raw then return 0 end
local item = cjson.decode(raw)
if item.state ~= 'processing' or tonumber(item.lease_expires_at or 0) > tonumber(ARGV[2]) then return 0 end
item.state = 'pending'; item.lease_token = ''; item.lease_expires_at = 0; item.worker_id = ''; item.updated_at = tonumber(ARGV[2])
redis.call('SET', KEYS[2], cjson.encode(item)); redis.call('ZADD', KEYS[3], ARGV[2], ARGV[1]); return 1
`;

const COMPLETE_RUN_SCRIPT = String.raw`
local raw = redis.call('GET', KEYS[1])
if not raw then return -1 end
local item = cjson.decode(raw)
if item.state == 'posted' then return 0 end
if item.state ~= 'processing' or tostring(item.lease_token or '') ~= ARGV[2] then return -2 end
item.state = 'posted'; item.discord_message_id = ARGV[3]; item.discord_channel_id = ARGV[4]
item.posted_at = tonumber(ARGV[5]); item.updated_at = tonumber(ARGV[5]); item.lease_token = ''; item.lease_expires_at = 0; item.worker_id = ''
redis.call('SET', KEYS[1], cjson.encode(item)); redis.call('ZREM', KEYS[2], ARGV[1]); redis.call('ZREM', KEYS[3], ARGV[1]); return 1
`;

const FAIL_RUN_SCRIPT = String.raw`
local raw = redis.call('GET', KEYS[1])
if not raw then return -1 end
local item = cjson.decode(raw)
if item.state == 'posted' then return 0 end
if item.state ~= 'processing' or tostring(item.lease_token or '') ~= ARGV[2] then return -2 end
item.last_error = ARGV[3]; item.updated_at = tonumber(ARGV[4]); item.lease_token = ''; item.lease_expires_at = 0; item.worker_id = ''
redis.call('ZREM', KEYS[2], ARGV[1])
if ARGV[5] == '1' and tonumber(item.attempts or 0) < tonumber(ARGV[7]) then
  item.state = 'pending'; redis.call('SET', KEYS[1], cjson.encode(item)); redis.call('ZADD', KEYS[3], ARGV[6], ARGV[1]); return 1
end
item.state = 'failed'; redis.call('SET', KEYS[1], cjson.encode(item)); redis.call('ZADD', KEYS[4], ARGV[4], ARGV[1]); return 2
`;

function requireRunStorage(req, res, next) {
    if (!RUN_STORAGE_ENABLED) return res.status(503).json({ success: false, disabled: true, error: "Run storage is disabled." });
    return next();
}
function requireRunBotAccess(req, res, next) {
    const supplied = String(req.get("Authorization") || "");
    const expected = RUN_BOT_API_KEY ? `Bearer ${RUN_BOT_API_KEY}` : "";
    if (!expected) return res.status(503).json({ success: false, error: "Run bot access is not configured." });
    const suppliedBuffer = Buffer.from(supplied);
    const expectedBuffer = Buffer.from(expected);
    if (suppliedBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(suppliedBuffer, expectedBuffer)) {
        return res.status(401).json({ success: false, error: "Unauthorized." });
    }
    return next();
}
async function checkRunRateLimit(playerKey) {
    const key = `${RUN_RATE_KEY_PREFIX}${playerKey}`;
    const [count] = await upstashPipeline([["INCR", key], ["EXPIRE", key, 60]]);
    return Number(count) <= 120;
}
async function loadRunBundle(runId) {
    const [runRaw, graphRaw, outboxRaw] = await upstashPipeline([
        ["GET", runKey(runId)], ["GET", runGraphKey(runId)], ["GET", runOutboxKey(runId)]
    ]);
    return {
        run: parseStoredJson(runRaw, "run"),
        graph: parseStoredJson(graphRaw, "run graph"),
        outbox: parseStoredJson(outboxRaw, "run outbox")
    };
}
async function recoverExpiredRunClaims(limit = 100) {
    const now = nowUnixSeconds();
    const ids = await upstashCommand("ZRANGEBYSCORE", RUN_PROCESSING_INDEX_KEY, "-inf", now, "LIMIT", 0, Math.max(1, Math.min(500, limit)));
    let recovered = 0;
    for (const runId of Array.isArray(ids) ? ids : []) {
        recovered += Number(await upstashCommand("EVAL", RECOVER_RUN_SCRIPT, 3,
            RUN_PROCESSING_INDEX_KEY, runOutboxKey(runId), RUN_PENDING_INDEX_KEY,
            runId, now)) || 0;
    }
    return recovered;
}
function approvedQuickChartUrl(value) {
    try {
        const url = new URL(String(value || ""));
        if (url.protocol !== "https:") return "";
        if (!["quickchart.io", "www.quickchart.io"].includes(url.hostname.toLowerCase())) return "";
        if (!url.pathname.startsWith("/chart/render/")) return "";
        return url.toString().slice(0, 2048);
    } catch { return ""; }
}

// Public run responses are intentionally built field-by-field. Do not return
// the stored record directly: it also contains private linkage fields such as
// player_key, discord_id, and Discord delivery preferences.
function publicRunRecord(record) {
    if (!isPlainObject(record)) return null;
    const runId = cleanRunId(record.run_id);
    const runType = cleanRunType(record.run_type);
    if (!runId || !runType) return null;
    const driver = isPlainObject(record.driver) ? record.driver : {};
    const car = isPlainObject(record.car) ? record.car : {};
    const track = isPlainObject(record.track) ? record.track : {};
    const server = isPlainObject(record.server) ? record.server : {};
    const session = isPlainObject(record.session) ? record.session : {};
    const integrity = isPlainObject(record.integrity) ? record.integrity : {};
    const validity = isPlainObject(record.validity) ? record.validity : {};
    const teleport = isPlainObject(record.teleport) ? record.teleport : null;
    const numberOrNull = (value) => {
        if (value === null || value === undefined || value === "") return null;
        const parsed = Number(value);
        return Number.isFinite(parsed) ? parsed : null;
    };
    const splits = Array.isArray(record.splits)
        ? record.splits.slice(0, 48).map((split) => ({
            name: cleanRunObjectText(split?.name, 40),
            time_s: numberOrNull(split?.time_s),
            trap_mph: numberOrNull(split?.trap_mph)
        })).filter((split) => split.name && split.time_s !== null)
        : [];
    return {
        schema_version: Number(record.schema_version) || 1,
        game: storedRunGame(record),
        run_id: runId,
        created_at_client: numberOrNull(record.created_at_client),
        created_at_server: numberOrNull(record.created_at_server),
        driver: {
            display_name: cleanRunObjectText(driver.display_name, 100) || "Driver",
            country: cleanRunObjectText(driver.country, 12),
            role: cleanRunObjectText(driver.role, 30) || "Guest",
            pro: driver.pro === true
        },
        app_version: cleanRunObjectText(record.app_version, 30),
        run_type: runType,
        elapsed_time_s: numberOrNull(record.elapsed_time_s),
        distance_m: numberOrNull(record.distance_m),
        slope_pct: numberOrNull(record.slope_pct),
        elevation_delta_m: numberOrNull(record.elevation_delta_m),
        unit_system: record.unit_system === "metric" ? "metric" : "imperial",
        splits,
        car: {
            display_name: cleanRunObjectText(car.display_name, 160) || "Unknown"
        },
        track: {
            configuration: cleanRunObjectText(track.configuration, 120),
            display_name: cleanRunObjectText(track.display_name, 200) || "Unknown"
        },
        server: {
            display_name: cleanRunObjectText(server.display_name, 200) || "Unknown"
        },
        session: { online: session.online === true },
        integrity: {
            self_hash_ok: integrity.self_hash_ok === true,
            update_level: cleanRunObjectText(integrity.update_level, 20) || "unknown"
        },
        validity: {
            valid: validity.valid === true,
            reason: validity.valid === true ? "" : cleanRunObjectText(validity.reason, 160)
        },
        verification_level: cleanRunObjectText(record.verification_level, 40) || "unverified",
        leaderboard_eligible: record.leaderboard_eligible === true,
        teleport: teleport ? {
            start_group: cleanRunObjectText(teleport.start_group, 80),
            start_point: cleanRunObjectText(teleport.start_point, 100),
            end_group: cleanRunObjectText(teleport.end_group, 80),
            end_point: cleanRunObjectText(teleport.end_point, 100),
            route_name: cleanRunObjectText(teleport.route_name, 220),
            loop_id: cleanRunObjectText(teleport.loop_id, 80),
            leg_number: numberOrNull(teleport.leg_number),
            personal_best: teleport.personal_best === true,
            personal_best_delta_s: numberOrNull(teleport.personal_best_delta_s)
        } : null,
        sponsored_track: record.sponsored_track === true
    };
}
function publicRunGraph(graph) {
    if (!isPlainObject(graph)) return null;
    const url = approvedQuickChartUrl(graph.url);
    if (!url) return null;
    return {
        url,
        expires_at: Number(graph.expires_at) || 0
    };
}
function preparePublicRunResponse(_req, res, next) {
    noStore(res);
    // These routes contain only deliberately public fields and may be read by
    // runs.html when it is hosted separately from the Render service.
    res.set("Access-Control-Allow-Origin", "*");
    res.set("X-Content-Type-Options", "nosniff");
    return next();
}

// All-history History, Personal Bests, and Records leaderboard helpers.
const RUN_HISTORY_PAGE_MAX = 100;
const RUN_HISTORY_SCAN_CHUNK = 250;
const RUN_HISTORY_SCAN_MAX = 5000;
const RUN_RECORD_SCAN_CHUNK = 500;
const RUN_RECORD_CACHE_SECONDS = (() => {
    const configured = Number(process.env.RUN_RECORD_CACHE_SECONDS);
    return Number.isFinite(configured) ? Math.max(0, Math.min(120, configured)) : 10;
})();
const RUN_RECORD_TYPE_ORDER = [...RUN_ACCEPTED_TYPES];
const runRecordResponseCache = new Map();

function cleanRunFilter(value, maximum = 200) {
    return cleanText(value, maximum).toLocaleLowerCase();
}
function runRecordCreatedAt(record) {
    return Number(record?.created_at_server) || Number(record?.created_at_client) || 0;
}
function runRecordDriverName(record) {
    return cleanRunObjectText(record?.driver?.display_name, 100) || "Driver";
}
function runRecordCarName(record) {
    return cleanRunObjectText(record?.car?.display_name, 160) || "Unknown";
}
function runRecordTrackText(record) {
    return [record?.track?.display_name, record?.track?.configuration]
        .map((value) => cleanRunObjectText(value, 200))
        .filter(Boolean)
        .join(" ");
}
function runRecordRouteText(record) {
    return [
        record?.teleport?.route_name,
        record?.teleport?.start_group,
        record?.teleport?.start_point,
        record?.teleport?.end_group,
        record?.teleport?.end_point
    ].map((value) => cleanRunObjectText(value, 220)).filter(Boolean).join(" ");
}
function runRecordContains(value, query) {
    return !query || String(value || "").toLocaleLowerCase().includes(query);
}
function runRecordElapsed(record) {
    const elapsed = Number(record?.elapsed_time_s);
    return Number.isFinite(elapsed) && elapsed > 0 ? elapsed : Number.POSITIVE_INFINITY;
}
function runRecordDriverKey(record) {
    const resolved = cleanAccountId(record?._resolved_identity_account);
    if (resolved) return `account:${resolved}`;
    const storedAccount = cleanAccountId(record?.identity?.account_id || record?.leaderboard_key);
    if (storedAccount) return `account:${storedAccount}`;
    const historicalDiscord = cleanText(record?.discord_id, 30);
    if (/^\d{5,30}$/.test(historicalDiscord)) {
        return `account:${derivedAccountId("discord", historicalDiscord)}`;
    }
    const historicalSteam = cleanSteamId(record?.steam_id);
    if (historicalSteam) return `account:${derivedAccountId("steam", historicalSteam)}`;
    const playerKey = cleanRunObjectText(record?.player_key, 128);
    if (playerKey) return `player:${playerKey}`;
    return `name:${runRecordDriverName(record).toLocaleLowerCase()}`;
}
function runRecordTrackKey(record) {
    const id = cleanRunObjectText(record?.track?.id, 200).toLocaleLowerCase();
    const name = cleanRunObjectText(record?.track?.display_name, 200).toLocaleLowerCase();
    const configuration = cleanRunObjectText(record?.track?.configuration, 120).toLocaleLowerCase();
    const identity = id || name;
    return identity ? `${identity}\n${configuration}` : "";
}
function runRecordRouteKey(record) {
    const start = cleanRunObjectText(record?.teleport?.start_point, 100).toLocaleLowerCase();
    const end = cleanRunObjectText(record?.teleport?.end_point, 100).toLocaleLowerCase();
    const track = runRecordTrackKey(record);
    if (track && start && end) return runDigest(`${track}\n${start}\n${end}`).slice(0, 32);
    const stored = cleanRunObjectText(record?.teleport?.route_key, 80).toLowerCase();
    if (/^[a-f0-9]{32}$/.test(stored)) return stored;
    return start && end ? runDigest(`${start}\n${end}`).slice(0, 32) : "";
}
function publicRunRoute(record) {
    if (record?.run_type !== "teleport" || !isPlainObject(record.teleport)) return null;
    return {
        route_key: runRecordRouteKey(record),
        route_name: cleanRunObjectText(record.teleport.route_name, 220),
        start_point: cleanRunObjectText(record.teleport.start_point, 100),
        end_point: cleanRunObjectText(record.teleport.end_point, 100),
        track_name: cleanRunObjectText(record?.track?.display_name, 200),
        track_configuration: cleanRunObjectText(record?.track?.configuration, 120)
    };
}
function betterRunRecord(candidate, current) {
    if (!current) return true;
    const timeDifference = runRecordElapsed(candidate) - runRecordElapsed(current);
    if (timeDifference !== 0) return timeDifference < 0;
    const dateDifference = runRecordCreatedAt(candidate) - runRecordCreatedAt(current);
    if (dateDifference !== 0) return dateDifference > 0;
    return String(candidate?.run_id || "").localeCompare(String(current?.run_id || "")) < 0;
}
function recordsCacheKey(prefix, query) {
    const values = Object.entries(query || {})
        .filter(([, value]) => value !== undefined && value !== null && value !== "")
        .sort(([left], [right]) => left.localeCompare(right));
    return `${prefix}:${JSON.stringify(values)}`;
}
function getRecordsCache(key) {
    if (!RUN_RECORD_CACHE_SECONDS) return null;
    const cached = runRecordResponseCache.get(key);
    if (!cached || cached.expiresAt <= Date.now()) {
        if (cached) runRecordResponseCache.delete(key);
        return null;
    }
    return cached.payload;
}
function setRecordsCache(key, payload) {
    if (!RUN_RECORD_CACHE_SECONDS) return;
    if (runRecordResponseCache.size >= 100) {
        const oldestKey = runRecordResponseCache.keys().next().value;
        if (oldestKey !== undefined) runRecordResponseCache.delete(oldestKey);
    }
    runRecordResponseCache.set(key, {
        expiresAt: Date.now() + RUN_RECORD_CACHE_SECONDS * 1000,
        payload
    });
}
function parseHistoryDate(value, endOfDay = false) {
    const text = String(value || "").trim();
    if (!text) return null;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(text)) throw new Error("History dates must use YYYY-MM-DD.");
    const milliseconds = Date.parse(`${text}T${endOfDay ? "23:59:59.999" : "00:00:00.000"}Z`);
    if (!Number.isFinite(milliseconds)) throw new Error("A history date is invalid.");
    return Math.floor(milliseconds / 1000);
}
function encodeHistoryCursor(offset) {
    return Buffer.from(JSON.stringify({ v: 1, offset }), "utf8").toString("base64url");
}
function decodeHistoryCursor(value) {
    if (!value) return 0;
    try {
        const parsed = JSON.parse(Buffer.from(String(value), "base64url").toString("utf8"));
        const offset = Number(parsed?.offset);
        if (parsed?.v !== 1 || !Number.isSafeInteger(offset) || offset < 0 || offset > 100000000) throw new Error("bad cursor");
        return offset;
    } catch {
        throw new Error("The history cursor is invalid. Start a new search.");
    }
}
async function loadStoredRuns(runIds) {
    const ids = (Array.isArray(runIds) ? runIds : []).map(cleanRunId).filter(Boolean);
    if (!ids.length) return [];
    const rawRecords = await upstashCommand("MGET", ...ids.map((runId) => runKey(runId)));
    return (Array.isArray(rawRecords) ? rawRecords : [])
        .map((raw) => parseStoredJson(raw, "indexed run"));
}
async function hydrateRunRecordIdentities(records) {
    const rows = (Array.isArray(records) ? records : []).filter(Boolean);
    const lookups = [];
    const lookupMeta = [];
    const seen = new Set();
    for (const record of rows) {
        if (cleanAccountId(record?.identity?.account_id || record?.leaderboard_key)) continue;
        const discordId = cleanText(record?.discord_id, 30);
        const steamId = cleanSteamId(record?.steam_id);
        const descriptor = /^\d{5,30}$/.test(discordId)
            ? { kind: "discord", value: discordId, key: identityDiscordKey(discordId) }
            : steamId
                ? { kind: "steam", value: steamId, key: identitySteamKey(steamId) }
                : null;
        if (!descriptor || seen.has(descriptor.key)) continue;
        seen.add(descriptor.key);
        lookups.push(["GET", descriptor.key]);
        lookupMeta.push(descriptor);
    }
    const resolvedByExternal = new Map();
    if (lookups.length) {
        const values = await upstashPipeline(lookups);
        lookupMeta.forEach((item, index) => {
            const accountId = cleanAccountId(values[index]);
            if (accountId) resolvedByExternal.set(`${item.kind}:${item.value}`, accountId);
        });
    }
    for (const record of rows) {
        const stored = cleanAccountId(record?.identity?.account_id || record?.leaderboard_key);
        if (stored) {
            record._resolved_identity_account = stored;
            continue;
        }
        const discordId = cleanText(record?.discord_id, 30);
        const steamId = cleanSteamId(record?.steam_id);
        const mapped = (/^\d{5,30}$/.test(discordId) && resolvedByExternal.get(`discord:${discordId}`))
            || (steamId && resolvedByExternal.get(`steam:${steamId}`));
        if (mapped) record._resolved_identity_account = mapped;
    }
    return rows;
}
async function scanEligibleRunRecords(runTypes, visit, game = "ac") {
    let scanned = 0;
    let eligibleConsidered = 0;
    for (const runType of runTypes) {
        let offset = 0;
        while (true) {
            const ids = await upstashCommand("ZRANGE", runLeaderboardKey(runType, game), offset, offset + RUN_RECORD_SCAN_CHUNK - 1);
            const pageIds = Array.isArray(ids) ? ids.map(cleanRunId).filter(Boolean) : [];
            if (!pageIds.length) break;
            const records = await loadStoredRuns(pageIds);
            await hydrateRunRecordIdentities(records);
            scanned += pageIds.length;
            for (const record of records) {
                if (!record || storedRunGame(record) !== game || record.leaderboard_eligible !== true || record.run_type !== runType || !Number.isFinite(runRecordElapsed(record))) continue;
                eligibleConsidered += 1;
                visit(record);
            }
            offset += pageIds.length;
            if (pageIds.length < RUN_RECORD_SCAN_CHUNK) break;
        }
    }
    return { scanned, eligibleConsidered };
}
async function scanStoredRunRecordsForType(runType, visit) {
    let offset = 0;
    let scanned = 0;
    let storedConsidered = 0;
    while (true) {
        const ids = await upstashCommand("ZRANGE", runKindIndexKey(runType), offset, offset + RUN_RECORD_SCAN_CHUNK - 1);
        const pageIds = Array.isArray(ids) ? ids.map(cleanRunId).filter(Boolean) : [];
        if (!pageIds.length) break;
        const records = await loadStoredRuns(pageIds);
        await hydrateRunRecordIdentities(records);
        scanned += pageIds.length;
        for (const record of records) {
            if (!record || record.run_type !== runType) continue;
            storedConsidered += 1;
            visit(record);
        }
        offset += pageIds.length;
        if (pageIds.length < RUN_RECORD_SCAN_CHUNK) break;
    }
    return { scanned, storedConsidered };
}
function runRecordMatchesCommonFilters(record, filters) {
    if (filters.car && !runRecordContains(runRecordCarName(record), filters.car)) return false;
    if (filters.track && !runRecordContains(runRecordTrackText(record), filters.track)) return false;
    if (filters.route && !runRecordContains(runRecordRouteText(record), filters.route)) return false;
    return true;
}
function recordTypeOrder(runType) {
    const index = RUN_RECORD_TYPE_ORDER.indexOf(runType);
    return index < 0 ? RUN_RECORD_TYPE_ORDER.length : index;
}

async function permanentlyDeleteStoredRun(runId) {
    const record = parseStoredJson(
        await upstashCommand("GET", runKey(runId)),
        "run selected for permanent deletion"
    );
    if (!record) {
        return { run_id: runId, status: "not_found", error: "Run not found or already deleted." };
    }
    if (cleanRunId(record.run_id) !== runId) {
        throw new Error("Stored run identity does not match the requested run ID.");
    }

    const playerKey = cleanRunObjectText(record.player_key, 128);
    const runType = cleanRunType(record.run_type);
    if (!playerKey || !runType) {
        throw new Error("Stored run is missing required deletion index metadata.");
    }

    const indexKeys = [
        RUN_ALL_INDEX_KEY,
        runPlayerIndexKey(playerKey),
        runKindIndexKey(runType),
        RUN_PENDING_INDEX_KEY,
        RUN_PROCESSING_INDEX_KEY,
        RUN_FAILED_INDEX_KEY,
        // Remove this member defensively even if an old record's eligibility
        // flag is inconsistent with its leaderboard index.
        runLeaderboardKey(runType, storedRunGame(record))
    ];
    const teleportRouteKey = runRecordRouteKey(record);
    if (teleportRouteKey) indexKeys.push(runTeleportIndexKey(teleportRouteKey));

    const keys = [
        runKey(runId),
        runGraphKey(runId),
        runOutboxKey(runId),
        RUN_RECORD_CACHE_VERSION_KEY,
        ...indexKeys
    ];
    const deleted = Number(await upstashCommand(
        "EVAL",
        DELETE_RUN_SCRIPT,
        keys.length,
        ...keys,
        runId
    )) === 1;
    if (deleted) {
        linkedRunTotalCache.clear();
        return { run_id: runId, status: "deleted" };
    }
    return { run_id: runId, status: "not_found", error: "Run not found or already deleted." };
}


// Application-open reporting is best-effort telemetry from the installed CSP
// app. The server owns the timestamp, validates that the supplied driver label
// hashes to the exact identity digest, and applies small process-local guards
// before performing durable writes. No run or presence record is consulted.
const appOpenedDigestGuard = new Map();
const appOpenedIpGuard = new Map();
function allowAppOpenedReport(req, digest) {
    const now = Date.now();
    const priorDigest = Number(appOpenedDigestGuard.get(digest)) || 0;
    const digestWaitMs = 15000 - (now - priorDigest);
    if (digestWaitMs > 0) {
        return { allowed: false, retryAfter: Math.max(1, Math.ceil(digestWaitMs / 1000)) };
    }
    const ip = cleanText(req.ip || req.socket?.remoteAddress || "unknown", 100) || "unknown";
    let window = appOpenedIpGuard.get(ip);
    if (!window || now - window.startedAt >= 60000) window = { startedAt: now, count: 0 };
    if (window.count >= 60) {
        return { allowed: false, retryAfter: Math.max(1, Math.ceil((60000 - (now - window.startedAt)) / 1000)) };
    }
    window.count += 1;
    appOpenedIpGuard.set(ip, window);
    appOpenedDigestGuard.set(digest, now);
    if (appOpenedDigestGuard.size > 10000) {
        const staleBefore = now - 60000;
        for (const [key, timestamp] of appOpenedDigestGuard) {
            if (Number(timestamp) < staleBefore) appOpenedDigestGuard.delete(key);
        }
    }
    if (appOpenedIpGuard.size > 5000) {
        const staleBefore = now - 120000;
        for (const [key, value] of appOpenedIpGuard) {
            if (Number(value?.startedAt) < staleBefore) appOpenedIpGuard.delete(key);
        }
    }
    return { allowed: true, retryAfter: 0 };
}

app.post("/app-opened", async (req, res) => {
    noStore(res);
    const digest = String(req.body?.ac_guid || "").trim().toLowerCase();
    const rawDriverName = String(req.body?.driver_name || "").trim().slice(0, 100);
    const rawNation = String(req.body?.nation || "").trim().slice(0, 12);
    if (!/^[a-f0-9]{64}$/.test(digest) || !rawDriverName) {
        return res.status(400).json({ success: false, error: "A valid driver identity and name are required." });
    }
    // The Lua client derives this digest from the exact driver name and nation.
    // Reject inconsistent labels instead of attaching an unrelated name to a
    // durable identity record.
    if (!secureEqualText(digest, sha256Text(rawDriverName + rawNation))) {
        return res.status(422).json({ success: false, error: "Driver identity does not match the supplied name and nation." });
    }
    const allowance = allowAppOpenedReport(req, digest);
    if (!allowance.allowed) {
        res.set("Retry-After", String(allowance.retryAfter));
        return res.status(429).json({
            success: false,
            retryable: true,
            retry_after_seconds: allowance.retryAfter,
            error: "Application-open activity was reported too recently."
        });
    }
    try {
        const linked = await getDiscordLink(digest);
        const openedAtMs = Date.now();
        const record = {
            version: 1,
            identity: digest,
            discord_id: /^\d{5,30}$/.test(String(linked?.discord_id || ""))
                ? String(linked.discord_id)
                : null,
            driver_name: cleanText(rawDriverName, 100) || "Driver",
            nation: cleanText(rawNation, 12) || null,
            app_version: cleanText(req.body?.app_version, 40) || null,
            opened_at: new Date(openedAtMs).toISOString(),
            opened_at_ms: openedAtMs
        };
        await upstashPipeline([
            ["SET", appActivityKeyForDigest(digest), JSON.stringify(record)],
            ["ZADD", APP_ACTIVITY_INDEX_KEY, openedAtMs, digest]
        ]);
        return res.json({
            success: true,
            linked: Boolean(record.discord_id),
            opened_at: record.opened_at
        });
    } catch (error) {
        console.error("[APP-ACTIVITY] Open report failed:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            retryable: true,
            error: "Application activity storage is temporarily unavailable."
        });
    }
});

async function loadAppActivityRecords() {
    const keys = [];
    const seen = new Set();
    let cursor = "0";
    let pages = 0;
    do {
        const result = await upstashCommand("SCAN", cursor, "MATCH", APP_ACTIVITY_KEY_PREFIX + "*", "COUNT", 250);
        if (!Array.isArray(result) || result.length < 2) throw new Error("Invalid app activity scan response");
        cursor = String(result[0]);
        for (const key of result[1] || []) {
            if (key === APP_ACTIVITY_INDEX_KEY || seen.has(key)) continue;
            seen.add(key);
            keys.push(key);
        }
        if (++pages > 1000 || keys.length > 100000) throw new Error("App activity inventory exceeds safe scan limit");
    } while (cursor !== "0");
    const records = new Map();
    for (let offset = 0; offset < keys.length; offset += 100) {
        const chunk = keys.slice(offset, offset + 100);
        const values = chunk.length ? await upstashCommand("MGET", ...chunk) : [];
        for (let index = 0; index < chunk.length; index += 1) {
            const digest = chunk[index].slice(APP_ACTIVITY_KEY_PREFIX.length).toLowerCase();
            if (!/^[a-f0-9]{64}$/.test(digest)) continue;
            try {
                const record = parseStoredJson(Array.isArray(values) ? values[index] : null, "app activity");
                if (!record || record.version !== 1 || !record.opened_at) continue;
                records.set(digest, {
                    identity: digest,
                    driver_name: cleanText(record.driver_name, 100) || null,
                    nation: cleanText(record.nation, 12) || null,
                    app_version: cleanText(record.app_version, 40) || null,
                    opened_at: String(record.opened_at)
                });
            } catch (error) {
                console.warn("[APP-ACTIVITY] Invalid record skipped:", digest, error.message);
            }
        }
    }
    return records;
}

async function populateLinkedRunTotals(groups) {
    const now = Date.now();
    const pendingGroups = [];
    const commands = [];

    for (const group of Array.isArray(groups) ? groups : []) {
        // A run is written to exactly one per-player index. Deduplicating these
        // keys prevents an identity repeated in OAuth and hybrid-account data
        // from being counted twice.
        const playerKeys = [...new Set(
            (Array.isArray(group._run_player_keys) ? group._run_player_keys : [])
                .map((value) => String(value || "").trim())
                .filter((value) => /^[a-f0-9]{64}$/.test(value))
        )].sort();
        const fingerprint = runDigest(playerKeys.join("\n"));
        const cacheKey = `${group.account_key}:${fingerprint}`;
        const cached = linkedRunTotalCache.get(cacheKey);
        if (cached && cached.expires_at > now) {
            group.total_runs = cached.total_runs;
            continue;
        }

        const pending = { group, cacheKey, total: 0 };
        pendingGroups.push(pending);
        for (const playerKey of playerKeys) {
            commands.push({ pending, command: ["ZCARD", runPlayerIndexKey(playerKey)] });
        }
    }

    // Keep pipeline payloads bounded while still reducing the Redis operation to
    // a small number of HTTP round trips. ZCARD covers every member in each
    // historical index; no 200-run display limit or run-record scan is involved.
    for (let offset = 0; offset < commands.length; offset += 200) {
        const chunk = commands.slice(offset, offset + 200);
        const results = await upstashPipeline(chunk.map((item) => item.command));
        chunk.forEach((item, index) => {
            const count = Number(results[index]);
            if (!Number.isSafeInteger(count) || count < 0) {
                throw new Error("Invalid run index count");
            }
            item.pending.total += count;
        });
    }

    for (const pending of pendingGroups) {
        pending.group.total_runs = pending.total;
        linkedRunTotalCache.set(pending.cacheKey, {
            total_runs: pending.total,
            expires_at: now + LINKED_RUN_TOTAL_CACHE_MS
        });
    }

    // Opportunistic cleanup bounds process memory if identities change often.
    if (linkedRunTotalCache.size > 1000) {
        for (const [key, value] of linkedRunTotalCache) {
            if (!value || value.expires_at <= now) linkedRunTotalCache.delete(key);
        }
    }
}

// Linked Accounts Discord enrichment is DISPLAY-ONLY. It must never be used
// for EVO, CSP, Driver or administrator authentication/authorization.
// Persist successful observations without an expiry so an outage cannot erase
// the last verified name or role labels. Freshness is checked per field.
const LINKED_GUILD_ID = "794666568591867905";
const LINKED_DISCORD_DISPLAY_PREFIX = "mydragypro:linked-accounts:discord-display:v1:";
const LINKED_DISCORD_ROLES_KEY = "mydragypro:linked-accounts:guild-role-definitions:v1";
const LINKED_DISCORD_COOLDOWN_KEY = "mydragypro:linked-accounts:discord:cooldown";
const LINKED_DISCORD_ENRICH_LOCK_KEY = "mydragypro:linked-accounts:discord:enrich-lock";
const LINKED_PROFILE_FRESH_MS = 24 * 60 * 60 * 1000;
const LINKED_ROLES_FRESH_MS = 6 * 60 * 60 * 1000;
const LINKED_COOLDOWN_SECONDS = 30 * 60;
const LINKED_MAX_REFRESH_ACCOUNTS = 4;
let linkedLocalCooldownUntil = 0;
const linkedDisplayKey = id => LINKED_DISCORD_DISPLAY_PREFIX + id;
const linkedValidId = id => /^\d{5,30}$/.test(String(id || ""));
const linkedFresh = (time, maxAge) => Number.isFinite(Number(time)) &&
    Number(time) > 0 && Number(time) <= Date.now() && Date.now() - Number(time) < maxAge;
const linkedDisplayRecord = async (id, strict = false) => {
    if (!linkedValidId(id)) return null;
    try {
        const record = parseStoredJson(await upstashCommand("GET", linkedDisplayKey(id)), "linked Discord display");
        if (!record || record.version !== 1 || record.discord_id !== id) return null;
        return record;
    } catch (error) {
        // During refresh, never overwrite a cached value we failed to read.
        if (strict) throw error;
        console.warn("[LINKED-ACCOUNTS] Display cache unavailable:", error.message);
        return null;
    }
};
function linkedSafeProfile(record) {
    const p = record?.profile;
    return p && typeof p === "object" && typeof p.username === "string" &&
        typeof p.display_name === "string" ? {
            username: p.username.slice(0, 100), display_name: p.display_name.slice(0, 100)
        } : null;
}
function linkedSafeRoles(record) {
    if (!Array.isArray(record?.roles)) return null;
    return record.roles.slice(0, 250).filter(r => r && linkedValidId(r.id) && typeof r.name === "string")
        .map(r => ({ id: String(r.id), name: r.name.slice(0, 100), color: Number(r.color) || 0 }));
}
async function linkedDiscordProfile(discordId) {
    return linkedSafeProfile(await linkedDisplayRecord(discordId));
}
async function linkedGuildRoleDefinitions() {
    try {
        const data = parseStoredJson(await upstashCommand("GET", LINKED_DISCORD_ROLES_KEY), "linked guild roles");
        return data?.version === 1 && Array.isArray(data.roles)
            ? new Map(data.roles.filter(r => linkedValidId(r?.id)).map(r => [String(r.id), r])) : null;
    } catch { return null; }
}
async function linkedMemberRoles(discordId) {
    return linkedSafeRoles(await linkedDisplayRecord(discordId));
}
function linkedRetryAfterSeconds(error) {
    const headers = error?.response?.headers || {};
    const header = typeof headers.get === "function" ? headers.get("retry-after") : headers["retry-after"];
    const body = error?.response?.data?.retry_after;
    const parse = value => {
        if (value == null || value === "") return 0;
        const n = Number(value);
        const seconds = Number.isFinite(n) ? n : (Date.parse(String(value)) - Date.now()) / 1000;
        return Number.isFinite(seconds) && seconds > 0 ? Math.ceil(seconds) : 0;
    };
    return Math.max(parse(header), parse(body));
}
async function linkedCooldownActive() {
    if (linkedLocalCooldownUntil > Date.now()) return true;
    // Fail closed: when Redis is unavailable, do not emit uncoordinated Discord requests.
    const remaining = Number(await upstashCommand("PTTL", LINKED_DISCORD_COOLDOWN_KEY));
    if (!Number.isFinite(remaining)) throw new Error("Invalid Discord cooldown response");
    if (remaining > 0) {
        linkedLocalCooldownUntil = Math.max(linkedLocalCooldownUntil, Date.now() + remaining);
        return true;
    }
    return false;
}
async function linkedRemember429(error) {
    const seconds = Math.max(LINKED_COOLDOWN_SECONDS, linkedRetryAfterSeconds(error));
    linkedLocalCooldownUntil = Math.max(linkedLocalCooldownUntil, Date.now() + seconds * 1000);
    try {
        // Never shorten an existing cooldown held by another instance.
        await upstashCommand("EVAL", String.raw`
local current = redis.call('PTTL', KEYS[1])
local desired = tonumber(ARGV[1])
if current < desired then redis.call('PSETEX', KEYS[1], desired, '1') end
return 1`, 1, LINKED_DISCORD_COOLDOWN_KEY, seconds * 1000);
    } catch {
        console.warn("[LINKED-ACCOUNTS] Shared cooldown write unavailable; local cooldown active.");
    }
    console.warn("[LINKED-ACCOUNTS] Discord 429: enrichment paused for at least", seconds, "seconds.");
}
async function linkedSafeDiscordGet(url, allow404 = false) {
    if (await linkedCooldownActive()) return { blocked: true };
    try {
        const response = await axios.get(url, {
            headers: { Authorization: `Bot ${String(process.env.DISCORD_BOT_TOKEN || "").trim()}`,
                "User-Agent": "MyDragyPro-LinkedDisplay/1.0", Accept: "application/json" },
            timeout: 7000, maxRedirects: 0,
            validateStatus: s => s === 200 || (allow404 && s === 404)
        });
        return { response };
    } catch (error) {
        if (Number(error?.response?.status) === 429) {
            await linkedRemember429(error);
            return { blocked: true };
        }
        // A failed endpoint ends the current batch; the cached display survives.
        console.warn("[LINKED-ACCOUNTS] Discord display refresh deferred:",
            Number(error?.response?.status) || error.code || "network_error");
        return { blocked: true };
    }
}
async function linkedStoreDisplay(discordId, record) {
    // Called only while holding the cross-instance enrichment lock.
    await upstashCommand("SET", linkedDisplayKey(discordId), JSON.stringify(record));
}
async function linkedRefreshOne(discordId, onlyRoles = false) {
    if (!linkedValidId(discordId) || !String(process.env.DISCORD_BOT_TOKEN || "").trim()) return false;
    // One global Redis lease serializes live display enrichment across Render
    // workers and prevents four parallel 429s before a cooldown is published.
    if (await linkedCooldownActive()) return false;
    const lease = crypto.randomBytes(16).toString("hex");
    const acquired = await upstashCommand("SET", LINKED_DISCORD_ENRICH_LOCK_KEY, lease, "NX", "EX", 120);
    if (acquired !== "OK") return false;
    try {
        if (await linkedCooldownActive()) return false; // close acquire/cooldown race
        let record = await linkedDisplayRecord(discordId, true) || { version: 1, discord_id: discordId };
        const profileStale = !onlyRoles && (!linkedSafeProfile(record) || !linkedFresh(record.profile_at, LINKED_PROFILE_FRESH_MS));
        const rolesStale = !linkedSafeRoles(record) || !linkedFresh(record.roles_at, LINKED_ROLES_FRESH_MS);
        if (!profileStale && !rolesStale) return true;
        if (profileStale) {
            const result = await linkedSafeDiscordGet(`https://discord.com/api/v10/users/${encodeURIComponent(discordId)}`);
            if (result.blocked) return false;
            const data = result.response.data;
            if (String(data?.id) !== discordId || typeof data.username !== "string") return false;
            record = { ...record, profile: { username: data.username.slice(0, 100),
                display_name: String(data.global_name || "").slice(0, 100) }, profile_at: Date.now() };
            await linkedStoreDisplay(discordId, record);
        }
        if (rolesStale) {
            let definitionsRaw = parseStoredJson(await upstashCommand("GET", LINKED_DISCORD_ROLES_KEY), "linked guild roles");
            if (!definitionsRaw || definitionsRaw.version !== 1 || !Array.isArray(definitionsRaw.roles) ||
                !linkedFresh(definitionsRaw.fetched_at, LINKED_ROLES_FRESH_MS)) {
                const result = await linkedSafeDiscordGet(`https://discord.com/api/v10/guilds/${LINKED_GUILD_ID}/roles`);
                if (result.blocked) return false;
                if (!Array.isArray(result.response.data)) return false;
                definitionsRaw = { version: 1, fetched_at: Date.now(), roles: result.response.data
                    .filter(r => linkedValidId(r?.id))
                    .map(r => ({ id: String(r.id), name: String(r.name || "").slice(0, 100),
                        color: Number(r.color) || 0, position: Number(r.position) || 0 })) };
                await upstashCommand("SET", LINKED_DISCORD_ROLES_KEY, JSON.stringify(definitionsRaw));
            }
            const result = await linkedSafeDiscordGet(`https://discord.com/api/v10/guilds/${LINKED_GUILD_ID}/members/${encodeURIComponent(discordId)}`, true);
            if (result.blocked) return false;
            const definitions = new Map(definitionsRaw.roles.map(r => [r.id, r]));
            const roles = result.response.status === 404 ? [] :
                (Array.isArray(result.response.data?.roles) ? result.response.data.roles : [])
                    .map(id => definitions.get(String(id))).filter(Boolean)
                    .sort((a, b) => b.position - a.position)
                    .map(({ id, name, color }) => ({ id, name, color }));
            record = { ...record, roles, roles_at: Date.now() };
            await linkedStoreDisplay(discordId, record);
        }
        return true;
    } finally {
        // Only the holder can release the lease (a timed-out lease may have been replaced).
        await upstashCommand("EVAL", String.raw`
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0`, 1, LINKED_DISCORD_ENRICH_LOCK_KEY, lease).catch(() => {});
    }
}
async function linkedRefreshBatch(discordGroups) {
    let attempted = 0;
    for (const group of discordGroups) {
        if (attempted >= LINKED_MAX_REFRESH_ACCOUNTS) break;
        const record = await linkedDisplayRecord(group.discord_id);
        if (linkedSafeProfile(record) && linkedFresh(record.profile_at, LINKED_PROFILE_FRESH_MS) &&
            linkedSafeRoles(record) && linkedFresh(record.roles_at, LINKED_ROLES_FRESH_MS)) continue;
        attempted++;
        try {
            if (!await linkedRefreshOne(group.discord_id)) break;
        } catch (error) {
            console.warn("[LINKED-ACCOUNTS] Display refresh deferred:", error.message);
            break;
        }
    }
    return attempted;
}
// Linked Accounts administration: isolated from run storage and hybrid identity graph.
app.get("/admin/linked-accounts", async (req, res) => {
    noStore(res);
    try {
        const { session } = await readAdminSession(req);
        if (!session) return res.status(401).json({ success: false, error: "Administrator sign-in required." });
        const activityByDigest = await loadAppActivityRecords();
        const linkedDigests = new Set();
        const keys = [], seen = new Set(); let cursor = "0", pages = 0;
        do {
            const result = await upstashCommand("SCAN", cursor, "MATCH", DISCORD_LINK_KEY_PREFIX + "*", "COUNT", 250);
            if (!Array.isArray(result) || result.length < 2) throw new Error("Invalid OAuth scan response");
            cursor = String(result[0]);
            for (const key of result[1] || []) if (!seen.has(key)) { seen.add(key); keys.push(key); }
            if (++pages > 1000 || keys.length > 100000) throw new Error("OAuth inventory exceeds safe scan limit");
        } while (cursor !== "0");
        const grouped = new Map();
        for (const key of keys) {
            const digest = key.slice(DISCORD_LINK_KEY_PREFIX.length);
            const raw = await upstashCommand("GET", key);
            const record = parseStoredJson(raw, "Discord OAuth link");
            const discordId = String(record?.discord_id || "");
            if (!/^\d{5,30}$/.test(discordId)) continue;
            linkedDigests.add(digest.toLowerCase());
            if (!grouped.has(discordId)) grouped.set(discordId, {
                account_key: `discord:${discordId}`,
                identity_type: "discord",
                discord_id: discordId,
                links: [],
                _run_player_keys: [],
                latest_linked_at: null,
                last_app_opened_at: null
            });
            const group = grouped.get(discordId);
            // The OAuth digest is the exact AC identity used by run submission,
            // so its existing per-player index is a reliable ownership source.
            group._run_player_keys.push(runDigest(digest));
            const activity = activityByDigest.get(digest.toLowerCase()) || null;
            group.links.push({
                digest,
                linked_at: record.linked_at || null,
                driver_name: activity?.driver_name || null,
                driver_name_source: activity?.driver_name ? "app_opened" : null,
                nation: activity?.nation || null,
                last_app_opened_at: activity?.opened_at || null,
                app_version: activity?.app_version || null
            });
            if (record.linked_at && (!group.latest_linked_at || record.linked_at > group.latest_linked_at)) group.latest_linked_at = record.linked_at;
            if (activity?.opened_at && (!group.last_app_opened_at || activity.opened_at > group.last_app_opened_at)) group.last_app_opened_at = activity.opened_at;
        }
        // Resolve driver labels from exact AC identities in the existing hybrid graph.
        // An OAuth digest is a one-way identifier; never infer a name from a Discord
        // account's other runs or from another linked digest.
        const identityGroups = [...grouped.values()];
        for (const group of identityGroups) {
            const playerKeys = new Set(group._run_player_keys || []);
            const pointer = cleanAccountId(await upstashCommand("GET", identityDiscordKey(group.discord_id)));
            if (!pointer) continue;
            const account = await loadIdentityAccount(pointer);
            if (!account || !(account.discord_ids || []).includes(group.discord_id)) continue;
            const guids = boundedUnique(account.ac_guids || [], 64);
            // Verified hybrid-account AC identities include pre-link runs because
            // those runs use the same immutable per-player index key.
            for (const acGuid of guids) playerKeys.add(runDigest(acGuid));
            group._run_player_keys = [...playerKeys];
            const digestMap = new Map(group.links.map(link => [link.digest.toLowerCase(), link]));
            for (const acGuid of guids) {
                const link = digestMap.get(acGuid.toLowerCase());
                if (!link) continue;
                try {
                    const ids = await upstashCommand("ZREVRANGE", runPlayerIndexKey(runDigest(acGuid)), 0, 9);
                    if (!Array.isArray(ids) || !ids.length) continue;
                    const rawRuns = await upstashCommand("MGET", ...ids.map(id => runKey(id)));
                    for (const rawRun of Array.isArray(rawRuns) ? rawRuns : []) {
                        const run = parseStoredJson(rawRun, "driver name lookup");
                        if (!run || run.player_key !== runDigest(acGuid)) continue;
                        const name = cleanRunObjectText(run.driver?.display_name, 100);
                        if (!name || name === "Driver") continue;
                        link.driver_name = name;
                        link.driver_name_source = "stored_run";
                        link.nation = cleanRunObjectText(run.driver?.country, 12) || null;
                        break;
                    }
                } catch (error) { console.warn("[LINKED-ACCOUNTS] Driver lookup unavailable:", error.message); }
            }
        }
        // Activity from a digest without a current OAuth mapping is still useful,
        // but it is not a verified person/account relationship. Surface each one
        // as an independent Guest identity and never merge guests by name.
        for (const [digest, activity] of activityByDigest) {
            if (linkedDigests.has(digest)) continue;
            grouped.set(`guest:${digest}`, {
                account_key: `guest:${digest}`,
                identity_type: "guest",
                discord_id: null,
                discord_username: null,
                discord_display_name: null,
                links: [{
                    digest,
                    linked_at: null,
                    driver_name: activity.driver_name,
                    driver_name_source: activity.driver_name ? "app_opened" : null,
                    nation: activity.nation,
                    last_app_opened_at: activity.opened_at,
                    app_version: activity.app_version
                }],
                _run_player_keys: [runDigest(digest)],
                latest_linked_at: null,
                last_app_opened_at: activity.opened_at
            });
        }
        const groups = [...grouped.values()];
        try {
            await populateLinkedRunTotals(groups);
        } catch (error) {
            // Run totals are useful administration data, but a temporary count
            // failure must not take down OAuth management or app activity.
            console.warn("[LINKED-ACCOUNTS] Run totals unavailable:", error.response?.status || error.message);
            for (const group of groups) group.total_runs = null;
        } finally {
            for (const group of groups) delete group._run_player_keys;
        }
        const discordGroups = groups.filter(group => group.identity_type === "discord");
        // Normal page load only reads Upstash. The explicit Refresh query makes
        // a bounded, serialized attempt to update up to four stale accounts.
        // Both paths reload the latest persisted display after any updates.
        const enrich = req.query.refresh === "1";
        if (enrich) await linkedRefreshBatch(discordGroups);
        for (const group of discordGroups) {
            const record = await linkedDisplayRecord(group.discord_id);
            const profile = linkedSafeProfile(record);
            group.discord_username = profile?.username || null;
            group.discord_display_name = profile?.display_name || null;
            group.discord_roles = linkedSafeRoles(record);
            group.discord_profile_status = !profile ? "unavailable" :
                linkedFresh(record.profile_at, LINKED_PROFILE_FRESH_MS) ? "live" : "cached";
            group.discord_roles_status = !group.discord_roles ? "unavailable" :
                linkedFresh(record.roles_at, LINKED_ROLES_FRESH_MS) ? "live" : "cached";
            group.discord_profile_verified_at = record?.profile_at ? new Date(record.profile_at).toISOString() : null;
            group.discord_roles_verified_at = record?.roles_at ? new Date(record.roles_at).toISOString() : null;
        }
        const accounts = [...grouped.values()].sort((a, b) => {
            if (a.identity_type !== b.identity_type) return a.identity_type === "discord" ? -1 : 1;
            const aDate = a.identity_type === "discord" ? a.latest_linked_at : a.last_app_opened_at;
            const bDate = b.identity_type === "discord" ? b.latest_linked_at : b.last_app_opened_at;
            return (bDate || "").localeCompare(aDate || "");
        });
        for (const account of accounts) account.links.sort((a,b) => ((b.linked_at || b.last_app_opened_at) || "").localeCompare((a.linked_at || a.last_app_opened_at) || ""));
        return res.json({
            success: true,
            accounts,
            linked_account_count: accounts.filter(account => account.identity_type === "discord").length,
            unlinked_guest_count: accounts.filter(account => account.identity_type === "guest").length
        });
    } catch (error) { console.error("[LINKED-ACCOUNTS] List failed:", error); return res.status(503).json({ success: false, error: "Unable to enumerate OAuth links." }); }
});
app.delete("/admin/linked-accounts/:digest", requireAdminRunDeletion, express.json({ limit: "4kb" }), async (req, res) => {
    const digest = String(req.params.digest || "");
    const discordId = String(req.body?.discord_id || "");
    if (!/^[a-f0-9]{64}$/i.test(digest) || !/^\d{5,30}$/.test(discordId)) return res.status(400).json({ success: false, error: "Invalid digest or Discord ID." });
    try {
        const key = DISCORD_LINK_KEY_PREFIX + digest;
        const existing = parseStoredJson(await upstashCommand("GET", key), "Discord OAuth link");
        if (!existing) return res.status(404).json({ success: false, error: "OAuth link no longer exists." });
        if (String(existing.discord_id) !== discordId) return res.status(409).json({ success: false, error: "OAuth link changed. Refresh before deleting." });
        // Recheck the stored Discord ID before deletion; concurrent writes still require caution.
        // Do not alter run records or hybrid identity pointers.
        const raw = await upstashCommand("GET", key);
        if (!raw || String(parseStoredJson(raw, "Discord OAuth link")?.discord_id || "") !== discordId) return res.status(409).json({ success: false, error: "OAuth link changed. Refresh first." });
        const deleted = Number(await upstashCommand("EVAL", "if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end return redis.call('DEL', KEYS[1])", 1, key, raw));
        if (deleted !== 1) return res.status(409).json({ success: false, error: "OAuth link changed. Refresh first." });
        delete authenticatedUsers[digest];
        console.info("[LINKED-ACCOUNTS] OAuth mapping deleted", { digest, discord_id: discordId });
        return res.json({ success: true, digest, discord_id: discordId });
    } catch (error) { console.error("[LINKED-ACCOUNTS] Delete failed:", error); return res.status(503).json({ success: false, error: "Unable to delete OAuth link." }); }
});

app.delete("/admin/runs/:runId", requireRunStorage, requireAdminRunDeletion, async (req, res) => {
    try {
        const runId = cleanRunId(req.params.runId);
        if (!runId) {
            return res.status(400).json({ success: false, error: "Invalid run ID." });
        }
        const result = await permanentlyDeleteStoredRun(runId);
        if (result.status !== "deleted") {
            return res.status(404).json({ success: false, error: result.error });
        }

        // PB and leaderboard responses are process-local caches over Redis
        // indexes. Clearing them makes any replacement best run visible on the
        // next request immediately.
        runRecordResponseCache.clear();
        console.warn(
            `[ADMIN RUNS] Permanently deleted run ${runId} by ${adminAuditIdentity(req.mdpAdmin)}.`
        );
        return res.status(200).json({
            success: true,
            permanently_deleted: true,
            run_id: runId,
            server_time: nowUnixSeconds()
        });
    } catch (error) {
        console.error("[ADMIN RUNS] Permanent deletion failed:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            error: "The run could not be permanently deleted. No success was reported; verify the record before retrying."
        });
    }
});

app.post("/admin/runs/bulk-delete", requireRunStorage, requireAdminRunDeletion, async (req, res) => {
    const supplied = req.body?.run_ids;
    if (!Array.isArray(supplied) || supplied.length < 1 || supplied.length > ADMIN_BULK_DELETE_MAX) {
        return res.status(400).json({
            success: false,
            error: `run_ids must contain between 1 and ${ADMIN_BULK_DELETE_MAX} run IDs.`
        });
    }
    const runIds = supplied.map(cleanRunId);
    if (runIds.some((runId) => !runId)) {
        return res.status(400).json({ success: false, error: "One or more run IDs are invalid." });
    }
    if (new Set(runIds).size !== runIds.length) {
        return res.status(400).json({ success: false, error: "Duplicate run IDs are not allowed." });
    }

    const results = [];
    // Keep requests sequential: each record is removed atomically by Redis, and
    // bounded sequencing avoids burst pressure on Upstash. A failure for one run
    // is reported without hiding or rolling back successful deletions.
    for (const runId of runIds) {
        try {
            results.push(await permanentlyDeleteStoredRun(runId));
        } catch (error) {
            console.error(
                `[ADMIN RUNS] Bulk deletion failed for ${runId}:`,
                error.response?.status || error.message
            );
            results.push({
                run_id: runId,
                status: "failed",
                error: "This run could not be deleted. Verify it before retrying."
            });
        }
    }

    const deletedCount = results.filter((item) => item.status === "deleted").length;
    const notFoundCount = results.filter((item) => item.status === "not_found").length;
    const failedCount = results.length - deletedCount - notFoundCount;
    if (deletedCount) runRecordResponseCache.clear();
    console.warn(
        `[ADMIN RUNS] Bulk permanent deletion by ${adminAuditIdentity(req.mdpAdmin)}: `
        + `${deletedCount} deleted, ${notFoundCount} not found, ${failedCount} failed.`
    );
    return res.status(deletedCount === results.length ? 200 : 207).json({
        success: deletedCount === results.length,
        complete: deletedCount === results.length,
        permanently_deleted: deletedCount,
        not_found: notFoundCount,
        failed: failedCount,
        requested: results.length,
        results,
        server_time: nowUnixSeconds()
    });
});

async function requireVerifiedEvoRun(req, res, next) {
    noStore(res);
    try {
        const session = await verifyEvoRunSession(req, upstashCommand);
        if (!session) return res.status(401).json({success:false, error:"EVO session expired or invalid."});
        if (!isPlainObject(req.body?.run) || req.body.run.game !== "evo")
            return res.status(400).json({success:false, error:"EVO run.game must be evo."});
        // Separate namespace: never infer an AC GUID or merge unlinked identities.
        const owner = `evo:${session.provider}:${session.id}`;
        req.mdpIdentity = {acGuid:owner, accountId:"", discordId:session.provider === "discord" ? session.id : "", steamId:session.provider === "steam" ? session.id : ""};
        // Discord delivery is explicitly off until independently tested.
        req.body.run.discord = {requested:false, direct_webhook_enabled:false};
        return next();
    } catch (error) {
        console.error("[EVO RUNS] Session lookup failed:", error.message);
        return res.status(503).json({success:false, retryable:true, error:"EVO session verification unavailable."});
    }
}

async function storeRunHandler(req, res) {
    noStore(res);
    try {
        if (req.body?.developer_preview === true) return res.status(422).json({ success: false, error: "Developer preview runs are not stored." });
        const record = normalizeRunSubmission(req.body, req.mdpIdentity);
        if (!await checkRunRateLimit(record.player_key)) return res.status(429).json({ success: false, retryable: true, retry_after_seconds: 60, error: "Run submission rate limit reached." });
        const outboxRequested = record.discord.requested === true;
        const queueEnabled = outboxRequested && RUN_DISCORD_MODE !== "disabled";
        const dueAt = record.created_at_server + (RUN_DISCORD_MODE === "fallback" ? RUN_FALLBACK_GRACE_SECONDS : 0);
        const outbox = {
            schema_version: 1, run_id: record.run_id,
            state: queueEnabled ? "pending" : "stored_only",
            requested: outboxRequested, post_type: record.discord.post_type, target: record.discord.target,
            mode_at_creation: RUN_DISCORD_MODE, attempts: 0, created_at: record.created_at_server,
            updated_at: record.created_at_server, next_attempt_at: queueEnabled ? dueAt : 0,
            webhook_status: record.discord.direct_webhook_enabled ? "awaiting" : "not_requested",
            lease_token: "", lease_expires_at: 0, worker_id: "", last_error: "",
            discord_message_id: "", discord_channel_id: ""
        };
        const teleportKey = record.teleport?.route_key ? runTeleportIndexKey(record.teleport.route_key) : "";
        const leaderboardKey = record.leaderboard_eligible ? runLeaderboardKey(record.run_type, record.game) : "";
        const created = Number(await upstashCommand("EVAL", STORE_RUN_SCRIPT, 8,
            runKey(record.run_id), RUN_ALL_INDEX_KEY, runPlayerIndexKey(record.player_key), runKindIndexKey(record.run_type),
            leaderboardKey, teleportKey, runOutboxKey(record.run_id), RUN_PENDING_INDEX_KEY,
            JSON.stringify(record), record.created_at_server, record.run_id,
            record.leaderboard_eligible ? "1" : "", record.elapsed_time_s,
            JSON.stringify(outbox), queueEnabled ? "1" : "0", dueAt)) === 1;
        if (created) linkedRunTotalCache.clear();
        if (created && (record.leaderboard_eligible === true || record.run_type === "teleport")) {
            runRecordResponseCache.clear();
            try {
                await upstashCommand("INCR", RUN_RECORD_CACHE_VERSION_KEY);
            } catch (cacheError) {
                // The run is already durably stored. Cache invalidation is
                // best-effort and must never turn a successful submission into
                // a client-visible failure.
                console.warn("[RUNS] Record cache version update failed:", cacheError.response?.status || cacheError.message);
            }
        }
        return res.status(created ? 201 : 200).json({ success: true, status: created ? "stored" : "already_stored", run_id: record.run_id, server_time: nowUnixSeconds() });
    } catch (error) {
        const validation = !error.response && /invalid|required|accepted|outside|Unexpected|oversized|Graph telemetry|splits|teleport/i.test(String(error.message));
        console.error("[RUNS] Submission failed:", error.response?.status || error.message);
        return res.status(validation ? 400 : 503).json({ success: false, retryable: !validation, error: validation ? error.message : "The run could not be stored." });
    }
}

app.post("/runs", requireRunStorage, resolveRunIdentity, storeRunHandler);
app.post("/evo/runs", requireRunStorage, requireVerifiedEvoRun, storeRunHandler);

async function requireVerifiedEvoRunGraph(req, res, next) {
    noStore(res);
    try {
        const session = await verifyEvoRunSession(req, upstashCommand);
        if (!session) return res.status(401).json({ success: false, error: "EVO session expired or invalid." });
        const owner = `evo:${session.provider}:${session.id}`;
        req.mdpIdentity = { acGuid: owner, accountId: "", discordId: session.provider === "discord" ? session.id : "", steamId: session.provider === "steam" ? session.id : "" };
        return next();
    } catch (error) {
        console.error("[EVO GRAPH] Session verification failed:", error.message);
        return res.status(503).json({ success: false, retryable: true, error: "EVO session verification unavailable." });
    }
}

async function storeRunGraphHandler(req, res) {
    noStore(res);
    try {
        const runId = cleanRunId(req.params.runId);
        const graphUrl = approvedQuickChartUrl(req.body?.graph_url);
        if (!runId || !graphUrl) return res.status(400).json({ success: false, error: "Invalid run ID or QuickChart URL." });
        const record = parseStoredJson(await upstashCommand("GET", runKey(runId)), "run");
        if (!record) return res.status(404).json({ success: false, retryable: true, error: "Run not found." });
        if (record.player_key !== runDigest(req.mdpIdentity.acGuid)) return res.status(403).json({ success: false, error: "Run ownership mismatch." });
        const graph = { schema_version: 1, run_id: runId, url: graphUrl, stored_at: nowUnixSeconds(), expires_at: nowUnixSeconds() + RUN_GRAPH_TTL_SECONDS };
        await upstashCommand("SET", runGraphKey(runId), JSON.stringify(graph), "EX", RUN_GRAPH_TTL_SECONDS);
        return res.json({ success: true, status: "stored", run_id: runId, expires_at: graph.expires_at });
    } catch (error) {
        console.error("[RUNS] Graph attachment failed:", error.response?.status || error.message);
        return res.status(503).json({ success: false, retryable: true, error: "The graph URL could not be stored." });
    }
}

app.put("/runs/:runId/graph", requireRunStorage, resolveRunIdentity, storeRunGraphHandler);
app.put("/evo/runs/:runId/graph", requireRunStorage, requireVerifiedEvoRunGraph, storeRunGraphHandler);

// Narrow, owner-authenticated correction for legacy EVO records missing route measurements.
// Does not change timing, identity, validity, indexes, or AC records.
app.patch("/evo/runs/:runId/measurements", requireRunStorage, requireVerifiedEvoRunGraph, async (req, res) => {
    noStore(res);
    try {
        const runId = cleanRunId(req.params.runId);
        if (!runId) return res.status(400).json({success:false, error:"Invalid run ID."});
        if (!isPlainObject(req.body) || Object.keys(req.body).some(k => !["distance_m","elevation_delta_m","slope_pct"].includes(k)))
            return res.status(400).json({success:false, error:"Only distance, elevation and slope may be updated."});
        const distance = finiteRunNumber(req.body.distance_m, "distance_m", 0.01, 10000000);
        const elevation = finiteRunNumber(req.body.elevation_delta_m, "elevation_delta_m", -100000, 100000);
        const slope = finiteRunNumber(req.body.slope_pct, "slope_pct", -100, 100);
        if (Math.abs((100 * elevation / distance) - slope) > 0.02)
            return res.status(400).json({success:false, error:"Inconsistent distance/elevation/slope."});
        const key = runKey(runId);
        const record = parseStoredJson(await upstashCommand("GET", key), "run");
        if (!record) return res.status(404).json({success:false, error:"Run not found."});
        if (storedRunGame(record) !== "evo" || record.player_key !== runDigest(req.mdpIdentity.acGuid))
            return res.status(403).json({success:false, error:"Run ownership mismatch."});
        // Refuse to overwrite measurements already populated, except identical repeats.
        const existing = [record.distance_m, record.elevation_delta_m, record.slope_pct];
        const proposed = [distance, elevation, slope];
        if (existing.some((v,i) => v !== null && v !== undefined && Number(v) !== 0 && Math.abs(Number(v)-proposed[i]) > 0.0001))
            return res.status(409).json({success:false, error:"Existing measurements differ; manual review required."});
        record.distance_m = distance;
        record.elevation_delta_m = elevation;
        record.slope_pct = slope;
        // Preserve original leaderboard eligibility and unverified integrity status.
        await upstashCommand("SET", key, JSON.stringify(record));
        try { await upstashCommand("INCR", RUN_RECORD_CACHE_VERSION_KEY); } catch (cacheError) {
            console.warn("[EVO MEASUREMENTS] Cache invalidation failed:", cacheError.message);
        }
        return res.json({success:true, run_id:runId, distance_m:distance, elevation_delta_m:elevation, slope_pct:slope});
    } catch (error) {
        const bad = !error.response && /outside|invalid|required|accepted/i.test(String(error.message));
        console.error("[EVO MEASUREMENTS] Update failed:", error.response?.status || error.message);
        return res.status(bad ? 400 : 503).json({success:false, error:bad ? error.message : "Measurement update unavailable."});
    }
});


app.post("/runs/:runId/webhook-status", requireRunStorage, resolveRunIdentity, async (req, res) => {
    noStore(res);
    try {
        const runId = cleanRunId(req.params.runId);
        if (!runId) return res.status(400).json({ success: false, error: "Invalid run ID." });
        const [runRaw, outboxRaw] = await upstashPipeline([["GET", runKey(runId)], ["GET", runOutboxKey(runId)]]);
        const record = parseStoredJson(runRaw, "run");
        const outbox = parseStoredJson(outboxRaw, "run outbox");
        if (!record || !outbox) return res.status(404).json({ success: false, retryable: true, error: "Run not found." });
        if (record.player_key !== runDigest(req.mdpIdentity.acGuid)) return res.status(403).json({ success: false, error: "Run ownership mismatch." });
        const posted = req.body?.posted === true;
        outbox.webhook_status = posted ? "posted" : "failed";
        outbox.webhook_http_status = Math.max(0, Math.min(999, Number(req.body?.http_status) || 0));
        outbox.webhook_updated_at = nowUnixSeconds();
        outbox.updated_at = outbox.webhook_updated_at;
        const commands = [["SET", runOutboxKey(runId), JSON.stringify(outbox)]];
        if (posted) {
            outbox.state = "posted_by_webhook";
            commands[0] = ["SET", runOutboxKey(runId), JSON.stringify(outbox)];
            commands.push(["ZREM", RUN_PENDING_INDEX_KEY, runId], ["ZREM", RUN_PROCESSING_INDEX_KEY, runId]);
        } else if (outbox.requested && RUN_DISCORD_MODE !== "disabled" && outbox.state !== "processing") {
            outbox.state = "pending";
            outbox.next_attempt_at = nowUnixSeconds();
            commands[0] = ["SET", runOutboxKey(runId), JSON.stringify(outbox)];
            commands.push(["ZADD", RUN_PENDING_INDEX_KEY, outbox.next_attempt_at, runId]);
        }
        await upstashPipeline(commands);
        return res.json({ success: true, run_id: runId, webhook_status: outbox.webhook_status, outbox_state: outbox.state });
    } catch (error) {
        console.error("[RUNS] Webhook status failed:", error.response?.status || error.message);
        return res.status(503).json({ success: false, retryable: true, error: "Webhook status could not be saved." });
    }
});

// =========================================================
// Driver HQ: ordinary-user OAuth. Never reuse admin cookies or privileges.
// Only Discord-verified identities may enter the personal inventory.
// =========================================================
const DRIVER_CALLBACK_URI = String(process.env.MYDRAGYPRO_DRIVER_REDIRECT_URI || "https://runs.mydragypro.com/driver/auth/callback").trim();
const DRIVER_STATE_PREFIX = "mydragypro:driver:oauth-state:";
const DRIVER_SESSION_PREFIX = "mydragypro:driver:session:";
const DRIVER_SESSION_COOKIE = "__Secure-mdp_driver_session";
const DRIVER_SESSION_SECONDS = 60 * 60 * 12;
const DRIVER_STATE_SECONDS = 600;
const DRIVER_SCAN_CHUNK = 250;
function driverConfigured() {
    return Boolean(CLIENT_ID && CLIENT_SECRET && /^https:\/\//.test(DRIVER_CALLBACK_URI)
        && UPSTASH_REDIS_REST_URL && UPSTASH_REDIS_REST_TOKEN);
}
function driverCookieToken(req) {
    const token = parseRequestCookies(req)[DRIVER_SESSION_COOKIE] || "";
    return /^[A-Za-z0-9_-]{43}$/.test(token) ? token : "";
}
function driverSessionKey(token) { return `${DRIVER_SESSION_PREFIX}${sha256Text(token)}`; }
function driverStateKey(token) { return `${DRIVER_STATE_PREFIX}${sha256Text(token)}`; }
function driverSetStateCookie(res, state) {
    res.append("Set-Cookie", `__Secure-mdp_driver_state=${encodeURIComponent(state)}; Path=/driver/auth; Max-Age=${DRIVER_STATE_SECONDS}; HttpOnly; Secure; SameSite=Lax`);
}
function driverClearStateCookie(res) {
    res.append("Set-Cookie", "__Secure-mdp_driver_state=; Path=/driver/auth; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
}
function driverSetCookie(res, token) {
    res.append("Set-Cookie", `${DRIVER_SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/driver; Max-Age=${DRIVER_SESSION_SECONDS}; HttpOnly; Secure; SameSite=Lax`);
}
function driverClearCookie(res) {
    res.append("Set-Cookie", `${DRIVER_SESSION_COOKIE}=; Path=/driver; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Lax`);
}
async function driverReadSession(req) {
    const token = driverCookieToken(req);
    if (!token) return { token, session: null };
    const session = parseStoredJson(await upstashCommand("GET", driverSessionKey(token)), "driver session");
    return { token, session: session?.version === 1 && /^\d{5,30}$/.test(String(session.discord_id || ""))
        && Number(session.expires_at) > Date.now() ? session : null };
}
app.use("/driver", prepareAdminAuthResponse);
app.get("/driver/auth/login", async (req, res) => {
    if (!driverConfigured()) return sendDriverAuthPage(res, 503, false, "Driver sign-in unavailable", "Configure Discord OAuth and Upstash for Driver HQ.");
    if (await oauthCooldownGate(res, seconds => sendDriverAuthPage(res, 429, false,
        "Discord rate limited", `Start a new sign-in after about ${seconds} seconds.`))) return;
    try {
        const state = randomUrlToken();
        await upstashCommand("SET", driverStateKey(state), JSON.stringify({
            v: 1, callback: DRIVER_CALLBACK_URI, agent: sha256Text(req.get("User-Agent") || "")
        }), "EX", DRIVER_STATE_SECONDS);
        driverSetStateCookie(res, state);
        const params = new URLSearchParams({ client_id: CLIENT_ID, redirect_uri: DRIVER_CALLBACK_URI,
            response_type: "code", scope: "identify", state });
        return res.redirect(302, `https://discord.com/oauth2/authorize?${params}`);
    } catch (error) {
        console.error("[DRIVER] OAuth start failed:", error.message);
        return sendDriverAuthPage(res, 503, false, "Sign-in unavailable", "Unable to initiate secure Discord sign-in.");
    }
});
function sendDriverAuthPage(res, status, success, title, message) {
    const nonce = crypto.randomBytes(16).toString("base64");
    res.set("Content-Security-Policy", `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'`);
    const result = JSON.stringify({ type: "mydragypro-driver-auth-complete", success });
    return res.status(status).type("html").send(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${htmlEscape(title)}</title><style nonce="${nonce}">body{font:16px system-ui;background:#080e14;color:#effff6;display:grid;place-items:center;min-height:90vh;text-align:center;padding:20px}main{border:1px solid #34615c;border-radius:16px;padding:38px;max-width:420px}h1{color:#46f58b}p{line-height:1.6;color:#b4c8c7}button{background:#193f37;border:1px solid #46f58b;color:white;border-radius:8px;padding:12px 20px;cursor:pointer}</style><main><h1>${htmlEscape(title)}</h1><p>${htmlEscape(message)}</p><button id="close">Close window</button></main><script nonce="${nonce}">try{window.opener?.postMessage(${result},location.origin)}catch{}document.getElementById('close').onclick=()=>window.close()</script></html>`);
}
app.get("/driver/auth/callback", async (req, res) => {
    const browserState = parseRequestCookies(req)["__Secure-mdp_driver_state"] || "";
    driverClearStateCookie(res);
    if (req.query.error) return sendDriverAuthPage(res, 400, false, "Sign-in cancelled", "Discord authorization was declined.");
    const state = cleanText(req.query.state, 100), code = cleanText(req.query.code, 500);
    if (!driverConfigured() || !/^[A-Za-z0-9_-]{43}$/.test(state) || !secureEqualText(state, browserState) || !code)
        return sendDriverAuthPage(res, 400, false, "Invalid sign-in", "Missing or invalid OAuth response.");
    if (await oauthCooldownGate(res, seconds => sendDriverAuthPage(res, 429, false,
        "Discord rate limited", `Start a new sign-in after about ${seconds} seconds.`))) return;
    try {
        const stored = parseStoredJson(await upstashCommand("GETDEL", driverStateKey(state)), "driver OAuth state");
        if (stored?.v !== 1 || stored.callback !== DRIVER_CALLBACK_URI || !secureEqualText(stored.agent, sha256Text(req.get("User-Agent") || "")))
            return sendDriverAuthPage(res, 400, false, "Sign-in expired", "Start a new Discord sign-in from Driver HQ.");
        if (!await claimDiscordOAuthCode(code)) {
            return sendDriverAuthPage(res, 409, false, "Sign-in already used",
                "This Discord authorization response was already processed. Start a new sign-in.");
        }
        const accessToken = await exchangeDiscordOAuthCode(code, DRIVER_CALLBACK_URI);
        const user = await fetchDiscordOAuthProfile(accessToken);
        if (!/^\d{5,30}$/.test(String(user.id || ""))) throw new Error("Invalid Discord identity");
        const now = Date.now(), token = randomUrlToken();
        const session = {
            version: 1, discord_id: String(user.id), username: cleanText(user.username, 80),
            display_name: cleanText(user.global_name || user.username, 100),
            avatar: /^[a-f0-9_]{1,100}$/.test(String(user.avatar || "")) ? String(user.avatar) : null,
            created_at: now, expires_at: now + DRIVER_SESSION_SECONDS * 1000,
            csrf: randomUrlToken()
        };
        const prior = driverCookieToken(req);
        const commands = [["SET", driverSessionKey(token), JSON.stringify(session), "EX", DRIVER_SESSION_SECONDS]];
        if (prior) commands.push(["DEL", driverSessionKey(prior)]);
        await upstashPipeline(commands);
        driverSetCookie(res, token);
        return sendDriverAuthPage(res, 200, true, "Welcome to Driver HQ", "Your Discord session is ready. Return to My Runs.");
    } catch (error) {
        return respondToOAuthFailure(error, "driver", res, (seconds, status = 429) =>
            sendDriverAuthPage(res, status, false, seconds ? "Discord rate limited" : "Sign-in failed",
                seconds ? `Start a new sign-in after about ${seconds} seconds.` : "Discord verification could not be completed."));
    }
});
async function driverRequire(req, res, next) {
    if (!driverConfigured()) return res.status(503).json({ success: false, error: "Driver sign-in is not configured." });
    try {
        const { token, session } = await driverReadSession(req);
        if (!session) {
            if (token) { await upstashCommand("DEL", driverSessionKey(token)).catch(() => {}); driverClearCookie(res); }
            return res.status(401).json({ success: false, error: "Sign in to Driver HQ with Discord." });
        }
        req.driverSession = session;
        next();
    } catch (error) {
        console.error("[DRIVER] Session verification failed:", error.message);
        return res.status(503).json({ success: false, error: "Driver session temporarily unavailable." });
    }
}
app.get("/driver/session", async (req, res) => {
    if (!driverConfigured()) return res.status(503).json({ success: false, configured: false, authenticated: false });
    try {
        const { token, session } = await driverReadSession(req);
        if (!session && token) { await upstashCommand("DEL", driverSessionKey(token)).catch(() => {}); driverClearCookie(res); }
        return res.json({ success: true, configured: true, authenticated: Boolean(session),
            profile: session ? driverProfile(session) : null,
            csrf_token: session?.csrf || null,
            expires_at: session ? new Date(session.expires_at).toISOString() : null });
    } catch (error) { return res.status(503).json({ success: false, authenticated: false, error: "Driver session unavailable." }); }
});
function driverProfile(session) {
    const id = session.discord_id;
    return { id, username: session.username, display_name: session.display_name,
        avatar_url: session.avatar ? `https://cdn.discordapp.com/avatars/${id}/${session.avatar}.${session.avatar.startsWith("a_") ? "gif" : "png"}?size=128`
            : `https://cdn.discordapp.com/embed/avatars/${(Number(BigInt(id) >> 22n) % 6)}.png` };
}
app.post("/driver/auth/logout", driverRequire, async (req, res) => {
    if (!requestOriginMatchesHost(req) || !secureEqualText(req.get("X-CSRF-Token") || "", req.driverSession.csrf))
        return res.status(403).json({ success: false, error: "Invalid sign-out request." });
    try {
        await upstashCommand("DEL", driverSessionKey(driverCookieToken(req)));
        driverClearCookie(res);
        return res.json({ success: true, authenticated: false });
    } catch (error) { return res.status(503).json({ success: false, error: "Sign-out unavailable." }); }
});
// Build the authorization set from the immutable verified identity graph plus
// current OAuth links. Never match by display name, country, or arbitrary ID.
async function driverAuthorizedIdentities(discordId) {
    const guids = new Set();
    const accountId = cleanAccountId(await upstashCommand("GET", identityDiscordKey(discordId)));
    let account = null;
    if (accountId) {
        const candidate = await loadIdentityAccount(accountId);
        if (candidate && boundedUnique(candidate.discord_ids).includes(discordId)) {
            account = candidate;
            const candidateGuids = boundedUnique(candidate.ac_guids);
            for (const acGuid of candidateGuids) {
                const guid = normalizeAcGuid(acGuid);
                if (!guid) continue;
                if (cleanAccountId(await upstashCommand("GET", identityAcKey(guid))) === accountId) guids.add(guid);
            }
        }
    }
    // Legacy links have no per-Discord reverse index. Enumerate until SCAN
    // completes and verify the stored Discord account, not a client parameter.
    let cursor = "0", scans = 0;
    do {
        const result = await upstashCommand("SCAN", cursor, "MATCH", DISCORD_LINK_KEY_PREFIX + "*", "COUNT", 250);
        if (!Array.isArray(result) || result.length < 2) throw new Error("Invalid legacy OAuth index");
        cursor = String(result[0]);
        const keys = (result[1] || []).filter(key => key.startsWith(DISCORD_LINK_KEY_PREFIX));
        for (let index = 0; index < keys.length; index += 100) {
            const chunk = keys.slice(index, index + 100);
            const values = await upstashCommand("MGET", ...chunk);
            chunk.forEach((key, item) => {
                const entry = parseStoredJson(values?.[item], "verified Discord link");
                const guid = normalizeAcGuid(key.slice(DISCORD_LINK_KEY_PREFIX.length));
                if (guid && String(entry?.discord_id || "") === discordId) guids.add(guid);
            });
        }
        if (++scans > 1000) throw new Error("Legacy OAuth index exceeds safety limit");
    } while (cursor !== "0");
    for (const guid of [...guids]) {
        const pointer = cleanAccountId(await upstashCommand("GET", identityAcKey(guid)));
        if (!pointer) continue;
        if (pointer === account?.account_id) continue;
        const ownerAccount = await loadIdentityAccount(pointer);
        if (!ownerAccount || !boundedUnique(ownerAccount.discord_ids).includes(discordId)) guids.delete(guid);
    }
    const digests = [...guids].map(guid => ({ guid, player_key: runDigest(guid) }));
    return { account_id: account?.account_id || null, steam_ids: boundedUnique(account?.steam_ids), digests,
        playerKeys: new Set(digests.map(entry => entry.player_key)) };
}
async function driverRunIds(identities, maximumPerIndex = null) {
    const ids = new Set();
    for (const playerKey of identities.playerKeys) {
        let offset = 0;
        while (true) {
            const count = maximumPerIndex ? Math.min(DRIVER_SCAN_CHUNK, maximumPerIndex - offset) : DRIVER_SCAN_CHUNK;
            if (count <= 0) break;
            const batch = await upstashCommand("ZREVRANGE", runPlayerIndexKey(playerKey), offset, offset + count - 1);
            if (!Array.isArray(batch) || !batch.length) break;
            for (const id of batch) { const runId = cleanRunId(id); if (runId) ids.add(runId); }
            offset += batch.length;
            if (batch.length < count) break;
        }
    }
    return [...ids];
}
async function driverLoadOwnedRuns(ids, identities) {
    const results = [];
    for (let offset = 0; offset < ids.length; offset += DRIVER_SCAN_CHUNK) {
        const records = await loadStoredRuns(ids.slice(offset, offset + DRIVER_SCAN_CHUNK));
        for (const record of records) {
            if (record && identities.playerKeys.has(String(record.player_key || "")) && cleanRunId(record.run_id)) results.push(record);
        }
    }
    return results;
}
function driverGroups(records) {
    const garage = new Map(), tracks = new Map(), routes = new Map(), bests = new Map();
    const days = new Map(), types = new Map(), progression = [];
    let valid = 0, invalid = 0, eligible = 0;
    const sorted = records.slice().sort((a,b) => runRecordCreatedAt(a) - runRecordCreatedAt(b) || a.run_id.localeCompare(b.run_id));
    const monthStart = Math.floor((Date.now() - 30 * 86400000) / 1000), month = [];
    for (const record of sorted) {
        const kind = cleanRunType(record.run_type), time = runRecordCreatedAt(record);
        if (!kind) continue;
        const good = record.validity?.valid === true;
        if (good) valid++; else invalid++;
        if (record.leaderboard_eligible === true) eligible++;
        types.set(kind, (types.get(kind) || 0) + 1);
        const day = new Date(time * 1000).toISOString().slice(0,10);
        days.set(day, (days.get(day) || 0) + 1);
        if (time >= monthStart) month.push(record);
        const carKey = cleanRunObjectText(record.car?.id, 120) || runRecordCarName(record);
        const trackKey = runRecordTrackKey(record) || runRecordTrackText(record) || "Unknown";
        const routeKey = kind === "teleport" ? runRecordRouteKey(record) : "";
        const car = garage.get(carKey) || { id: carKey, name: runRecordCarName(record), runs: 0, valid: 0, latest_at: 0, best_time_s: null };
        car.runs++; if (good) car.valid++; car.latest_at = Math.max(car.latest_at, time);
        if (good && (car.best_time_s === null || runRecordElapsed(record) < car.best_time_s)) car.best_time_s = record.elapsed_time_s;
        garage.set(carKey, car);
        const track = tracks.get(trackKey) || { key: trackKey, name: runRecordTrackText(record) || "Unknown", runs: 0, valid: 0 };
        track.runs++; if (good) track.valid++; tracks.set(trackKey, track);
        if (kind === "teleport" && routeKey) {
            const route = routes.get(routeKey) || { key: routeKey, ...publicRunRoute(record), runs: 0, valid: 0, best_time_s: null };
            route.runs++; if (good) route.valid++;
            if (good && (route.best_time_s === null || runRecordElapsed(record) < route.best_time_s)) route.best_time_s = record.elapsed_time_s;
            routes.set(routeKey, route);
        }
        // Category leaderboard/PB: timed type + car + exact track (or directional route).
        if (record.leaderboard_eligible === true && Number.isFinite(runRecordElapsed(record))) {
            const key = JSON.stringify([storedRunGame(record), kind, carKey, trackKey, routeKey]);
            const prior = bests.get(key);
            if (!prior || betterRunRecord(record, prior.record)) {
                bests.set(key, { key, record, game: storedRunGame(record), run_type: kind, car: runRecordCarName(record), track: runRecordTrackText(record), route: publicRunRoute(record), rank: null });
                progression.push({ day, recorded_at: time, improved: Boolean(prior), run_type: kind, car: runRecordCarName(record), track: runRecordTrackText(record), route_key: routeKey, time_s: record.elapsed_time_s, run_id: record.run_id });
            }
        }
    }
    const monthDays = new Map(), monthNames = new Set(), monthRoutes = new Set();
    const previousCars = new Set(), previousRoutes = new Set();
    for (const run of sorted) {
        if (runRecordCreatedAt(run) >= monthStart) continue;
        previousCars.add(cleanRunObjectText(run.car?.id, 120) || runRecordCarName(run));
        const oldRoute = run.run_type === "teleport" ? runRecordRouteKey(run) : "";
        if (oldRoute) previousRoutes.add(oldRoute);
    }
    for (const run of month) {
        const date = new Date(runRecordCreatedAt(run) * 1000).toISOString().slice(0,10);
        monthDays.set(date, (monthDays.get(date) || 0) + 1);
        monthNames.add(cleanRunObjectText(run.car?.id, 120) || runRecordCarName(run));
        const route = run.run_type === "teleport" ? runRecordRouteKey(run) : "";
        if (route) monthRoutes.add(route);
    }
    const bestDay = [...monthDays].sort((a,b)=>b[1]-a[1] || a[0].localeCompare(b[0]))[0] || null;
    const recent = records.slice().sort((a,b)=>runRecordCreatedAt(b)-runRecordCreatedAt(a)).slice(0,20);
    return {
        summary: { total_runs: records.length, valid_runs: valid, invalid_runs: invalid, leaderboard_eligible: eligible,
            cars: garage.size, tracks: tracks.size, routes: routes.size, personal_records: bests.size },
        by_type: [...types].map(([type,count])=>({type,count})).sort((a,b)=>b.count-a.count),
        daily: [...days].sort(([a],[b])=>a.localeCompare(b)).map(([day,count])=>({day,count})),
        garage: [...garage.values()].sort((a,b)=>b.runs-a.runs || a.name.localeCompare(b.name)),
        tracks: [...tracks.values()].sort((a,b)=>b.runs-a.runs || a.name.localeCompare(b.name)),
        routes: [...routes.values()].sort((a,b)=>b.runs-a.runs),
        bests: [...bests.values()], progression,
        recap: { window_days: 30, runs: month.length, valid_runs: month.filter(r=>r.validity?.valid===true).length,
            cars_driven: monthNames.size, routes_driven: monthRoutes.size,
            new_cars: [...monthNames].filter(car=>!previousCars.has(car)).length,
            new_routes: [...monthRoutes].filter(route=>!previousRoutes.has(route)).length,
            pb_improvements: progression.filter(item=>item.improved && item.recorded_at >= monthStart).length,
            busiest_day: bestDay ? { date: bestDay[0], runs: bestDay[1] } : null },
        recent_runs: recent.map(publicRunRecord).filter(Boolean)
    };
}
async function driverRankBests(bests) {
    // Compute ranks only for the user's exact PB categories, not approximate
    // public top-10 positions or client-reported rank values.
    const relevant = new Map(bests.map(best => [best.key, best]));
    const types = [...new Set(bests.map(best=>best.run_type))];
    if (!types.length) return;
    const rivals = new Map();
    for (const game of ["ac", "evo"]) await scanEligibleRunRecords(types, record => {
        const key = JSON.stringify([storedRunGame(record), record.run_type, cleanRunObjectText(record.car?.id, 120) || runRecordCarName(record),
            runRecordTrackKey(record) || runRecordTrackText(record) || "Unknown",
            record.run_type === "teleport" ? runRecordRouteKey(record) : ""]);
        if (!relevant.has(key)) return;
        const identity = runRecordDriverKey(record);
        const matchKey = `${key}\n${identity}`;
        const previous = rivals.get(matchKey);
        if (betterRunRecord(record, previous)) rivals.set(matchKey, record);
    }, game);
    for (const best of bests) {
        const own = runRecordElapsed(best.record);
        let faster = 0, total = 0;
        for (const [key, record] of rivals) {
            if (!key.startsWith(best.key + "\n")) continue;
            total++;
            if (runRecordElapsed(record) < own) faster++;
        }
        best.rank = faster + 1;
        best.total_drivers = total;
    }
}
app.get("/driver/hq", driverRequire, requireRunStorage, async (req, res) => {
    try {
        const discordId = req.driverSession.discord_id;
        const identities = await driverAuthorizedIdentities(discordId);
        const ids = await driverRunIds(identities);
        const runs = await driverLoadOwnedRuns(ids, identities);
        const computed = driverGroups(runs);
        // Rankings may depend on a large public leaderboard inventory. If this
        // calculation fails, keep verified personal metrics and mark rank unknown.
        let rankings_available = true;
        try { await driverRankBests(computed.bests); }
        catch (error) { rankings_available = false; console.warn("[DRIVER] Rankings unavailable:", error.message); }
        const bests = computed.bests.map(({ record, ...item }) => ({ ...item, run: publicRunRecord(record) }));
        const activities = await Promise.all(identities.digests.map(async ({ guid }) => {
            const raw = await upstashCommand("GET", appActivityKeyForDigest(guid));
            const activity = parseStoredJson(raw, "driver app activity");
            return activity?.identity === guid ? {
                guid, driver_name: cleanText(activity.driver_name, 100),
                nation: cleanText(activity.nation, 12), app_version: cleanText(activity.app_version, 40),
                opened_at: String(activity.opened_at || "")
            } : { guid, driver_name: null, nation: null, app_version: null, opened_at: null };
        }));
        const last = activities.filter(a=>a.opened_at).sort((a,b)=>b.opened_at.localeCompare(a.opened_at))[0] || null;
        const latestRun = runs.sort((a,b)=>runRecordCreatedAt(b)-runRecordCreatedAt(a))[0] || null;
        // Driver HQ keeps refreshing its own display roles when stale, but must
        // obey the same cross-instance cooldown/lease as Linked Accounts.
        try { await linkedRefreshOne(discordId, true); }
        catch (error) { console.warn("[DRIVER] Discord role display refresh deferred:", error.message); }
        const roleDefinitions = await linkedGuildRoleDefinitions();
        const roles = await linkedMemberRoles(discordId, roleDefinitions);
        let entitlement = null;
        try { if (PROSUBSCRIBER_DISCORD_URL) entitlement = await getDiscordUpdateEntitlement(discordId); }
        catch (error) { console.warn("[DRIVER] Membership unavailable:", error.message); }
        const identityLabels = activities.map(({ guid, ...activity }) => ({
            // Only expose a compact public-facing fingerprint of a verified identity.
            fingerprint: sha256Text(guid).slice(0,12), ...activity
        }));
        const payload = { success: true, profile: driverProfile(req.driverSession),
            membership: { active: entitlement?.active ?? null, tier: entitlement?.tier || "Unknown",
                source: entitlement?.source || "unavailable", roles, roles_available: roles !== null },
            connections: { verified: identities.digests.length > 0, count: identities.digests.length,
                steam_connected: identities.steam_ids.length > 0, identities: identityLabels },
            activity: { last_app_opened_at: last?.opened_at || null, last_reported_client_version: last?.app_version || null,
                latest_run_client_version: latestRun?.app_version || null, latest_run_at: latestRun ? new Date(runRecordCreatedAt(latestRun)*1000).toISOString() : null },
            summary: computed.summary, by_type: computed.by_type, daily: computed.daily,
            garage: computed.garage, tracks: computed.tracks, routes: computed.routes,
            bests, progression: computed.progression, recap: computed.recap, recent_runs: computed.recent_runs,
            rankings_available, server_time: nowUnixSeconds() };
        return res.json(payload);
    } catch (error) {
        console.error("[DRIVER] Dashboard unavailable:", error.response?.status || error.message);
        return res.status(503).json({ success: false, error: "Your verified racing history is temporarily unavailable." });
    }
});
app.get("/driver/runs", driverRequire, requireRunStorage, async (req, res) => {
    try {
        const page = Math.floor(Number(req.query.page) || 1), size = Math.floor(Number(req.query.limit) || 50);
        if (!Number.isSafeInteger(page) || page < 1 || page > 4000 || !Number.isSafeInteger(size) || size < 1 || size > 100)
            return res.status(400).json({ success: false, error: "Invalid run page or size." });
        const identities = await driverAuthorizedIdentities(req.driverSession.discord_id);
        const counts = await Promise.all([...identities.playerKeys].map(key => upstashCommand("ZCARD", runPlayerIndexKey(key))));
        const total = counts.reduce((sum,value)=>sum+(Number(value)||0),0);
        const upto = page * size;
        const ids = await driverRunIds(identities, upto);
        const runs = await driverLoadOwnedRuns(ids, identities);
        runs.sort((a,b)=>runRecordCreatedAt(b)-runRecordCreatedAt(a) || b.run_id.localeCompare(a.run_id));
        return res.json({ success: true, page, limit: size, total, has_more: upto < total,
            runs: runs.slice((page-1)*size, upto).map(publicRunRecord).filter(Boolean) });
    } catch (error) {
        console.error("[DRIVER] Runs unavailable:", error.message);
        return res.status(503).json({ success: false, error: "Personal run history temporarily unavailable." });
    }
});

// MyDragyPro Live Runs dashboard.
// Redirect only the custom-domain homepage to /runs.
app.get("/", (req, res, next) => {
    if (req.hostname === "runs.mydragypro.com") {
        return res.redirect(302, "/runs");
    }
    return next();
});

app.get("/runs", (req, res) => {
    res.sendFile(path.resolve("runs.html"));
});

// Public, read-only API used by runs.html. Keep these routes separate from the
// authenticated /bot/runs endpoints so browser clients never receive outbox,
// lease, worker, Discord identity, or private player-linkage data.
app.get("/runs/public/recent", preparePublicRunResponse, requireRunStorage, async (req, res) => {
    try {
        const limit = Math.max(1, Math.min(200, Math.floor(Number(req.query.limit) || 100)));
        const ids = await upstashCommand("ZREVRANGE", RUN_ALL_INDEX_KEY, 0, limit - 1);
        const runIds = (Array.isArray(ids) ? ids : [])
            .map((value) => cleanRunId(value))
            .filter(Boolean);
        let storedRecords = [];
        if (runIds.length > 0) {
            const result = await upstashCommand("MGET", ...runIds.map((runId) => runKey(runId)));
            storedRecords = Array.isArray(result) ? result : [];
        }
        const runs = storedRecords
            .map((raw) => publicRunRecord(parseStoredJson(raw, "public run")))
            .filter(Boolean);
        return res.json({
            success: true,
            runs,
            count: runs.length,
            limit,
            server_time: nowUnixSeconds()
        });
    } catch (error) {
        console.error("[RUNS] Public recent lookup failed:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            error: "Recent runs are temporarily unavailable."
        });
    }
});


app.get("/runs/public/history", preparePublicRunResponse, requireRunStorage, async (req, res) => {
    try {
        const limit = Math.max(1, Math.min(RUN_HISTORY_PAGE_MAX, Math.floor(Number(req.query.limit) || 50)));
        const runTypeQuery = String(req.query.run_type || "").trim().toLowerCase();
        const runType = runTypeQuery && runTypeQuery !== "all" ? cleanRunType(runTypeQuery) : "";
        if (runTypeQuery && runTypeQuery !== "all" && !runType) return res.status(400).json({ success: false, error: "The requested run type is invalid." });
        const gameFilter = String(req.query.game || "all").toLowerCase();
        if (!["all", "ac", "evo"].includes(gameFilter)) return res.status(400).json({ success: false, error: "Invalid game filter." });
        const validity = ["valid", "invalid"].includes(String(req.query.validity || "").toLowerCase())
            ? String(req.query.validity).toLowerCase()
            : "all";
        const from = parseHistoryDate(req.query.from, false);
        const to = parseHistoryDate(req.query.to, true);
        if (from !== null && to !== null && from > to) return res.status(400).json({ success: false, error: "The history start date must not be after the end date." });
        const filters = {
            driver: cleanRunFilter(req.query.driver, 100),
            car: cleanRunFilter(req.query.car, 160),
            track: cleanRunFilter(req.query.track, 200)
        };
        const indexKey = runType ? runKindIndexKey(runType) : RUN_ALL_INDEX_KEY;
        const maximum = to === null ? "+inf" : to;
        const minimum = from === null ? "-inf" : from;
        const candidateCount = Number(await upstashCommand("ZCOUNT", indexKey, minimum, maximum)) || 0;
        let offset = decodeHistoryCursor(req.query.cursor);
        if (offset > candidateCount) offset = candidateCount;
        const runs = [];
        let scanned = 0;
        let exhausted = offset >= candidateCount;
        while (runs.length < limit && !exhausted && scanned < RUN_HISTORY_SCAN_MAX) {
            const batchSize = Math.min(RUN_HISTORY_SCAN_CHUNK, RUN_HISTORY_SCAN_MAX - scanned);
            const ids = await upstashCommand("ZREVRANGEBYSCORE", indexKey, maximum, minimum, "LIMIT", offset, batchSize);
            const pageIds = Array.isArray(ids) ? ids.map(cleanRunId).filter(Boolean) : [];
            if (!pageIds.length) { exhausted = true; break; }
            const records = await loadStoredRuns(pageIds);
            let consumed = 0;
            for (const record of records) {
                consumed += 1;
                scanned += 1;
                if (!record) continue;
                if (runType && record.run_type !== runType) continue;
                if (gameFilter !== "all" && storedRunGame(record) !== gameFilter) continue;
                if (validity === "valid" && record.validity?.valid !== true) continue;
                if (validity === "invalid" && record.validity?.valid === true) continue;
                if (filters.driver && !runRecordContains(runRecordDriverName(record), filters.driver)) continue;
                if (filters.car && !runRecordContains(runRecordCarName(record), filters.car)) continue;
                if (filters.track && !runRecordContains(runRecordTrackText(record), filters.track)) continue;
                const publicRecord = publicRunRecord(record);
                if (publicRecord) runs.push(publicRecord);
                if (runs.length >= limit) break;
            }
            offset += consumed;
            if (consumed < pageIds.length) break;
            if (pageIds.length < batchSize || offset >= candidateCount) exhausted = true;
        }
        const hasMore = !exhausted && offset < candidateCount;
        return res.json({
            success: true,
            runs,
            count: runs.length,
            scanned,
            candidate_count: candidateCount,
            next_cursor: hasMore ? encodeHistoryCursor(offset) : null,
            has_more: hasMore,
            limit,
            order: "newest_first",
            server_time: nowUnixSeconds()
        });
    } catch (error) {
        const validation = /history|cursor|date|run type/i.test(String(error.message));
        console.error("[RUNS] Public history lookup failed:", error.response?.status || error.message);
        return res.status(validation ? 400 : 503).json({ success: false, error: validation ? error.message : "Historical runs are temporarily unavailable." });
    }
});

app.get("/runs/public/personal-bests", preparePublicRunResponse, requireRunStorage, async (req, res) => {
    try {
        const scope = String(req.query.scope || "driver").toLowerCase();
        if (!new Set(["driver", "global"]).has(scope)) return res.status(400).json({ success: false, error: "Best type must be Driver or Global." });
        const game = cleanRunGame(req.query.game);
        if (!game) return res.status(400).json({ success: false, error: "Invalid game filter." });
        const driver = cleanRunFilter(req.query.driver, 100);
        if (scope === "driver" && !driver) return res.status(400).json({ success: false, error: "Enter a driver name for Driver Personal Bests." });
        const runTypeQuery = String(req.query.run_type || "").trim().toLowerCase();
        const selectedType = runTypeQuery && runTypeQuery !== "all" ? cleanRunType(runTypeQuery) : "";
        if (runTypeQuery && runTypeQuery !== "all" && !selectedType) return res.status(400).json({ success: false, error: "The requested run type is invalid." });
        const filters = {
            driver,
            car: cleanRunFilter(req.query.car, 160),
            track: cleanRunFilter(req.query.track, 200),
            route: cleanRunFilter(req.query.route, 220)
        };
        const cacheVersion = cleanText(
            await upstashCommand("GET", RUN_RECORD_CACHE_VERSION_KEY),
            40
        ) || "0";
        const cacheKey = recordsCacheKey(`personal-bests:${cacheVersion}`, { scope, game, run_type: selectedType || "all", ...filters });
        const cached = getRecordsCache(cacheKey);
        if (cached) return res.json({ ...cached, cached: true, server_time: nowUnixSeconds() });
        const bestByGroup = new Map();
        let matched = 0;
        const types = selectedType ? [selectedType] : RUN_RECORD_TYPE_ORDER;
        const counts = await scanEligibleRunRecords(types, (record) => {
            if (scope === "driver" && !runRecordContains(runRecordDriverName(record), filters.driver)) return;
            if (!runRecordMatchesCommonFilters(record, filters)) return;
            const routeKey = record.run_type === "teleport" ? runRecordRouteKey(record) : "";
            if (record.run_type === "teleport" && !routeKey) return;
            matched += 1;
            const categoryKey = record.run_type === "teleport" ? `teleport:${routeKey}` : record.run_type;
            const groupKey = scope === "driver" ? `${runRecordDriverKey(record)}:${categoryKey}` : categoryKey;
            const current = bestByGroup.get(groupKey);
            if (betterRunRecord(record, current?.record)) bestByGroup.set(groupKey, { record, categoryKey });
        }, game);
        const pbs = [...bestByGroup.values()].map(({ record, categoryKey }) => ({
            group_key: categoryKey,
            run_type: record.run_type,
            route: publicRunRoute(record),
            run: publicRunRecord(record)
        })).filter((entry) => entry.run).sort((left, right) => {
            const typeDifference = recordTypeOrder(left.run_type) - recordTypeOrder(right.run_type);
            if (typeDifference) return typeDifference;
            const routeDifference = String(left.route?.route_name || "").localeCompare(String(right.route?.route_name || ""), undefined, { sensitivity: "base" });
            if (routeDifference) return routeDifference;
            const driverDifference = runRecordDriverName(left.run).localeCompare(runRecordDriverName(right.run), undefined, { sensitivity: "base" });
            if (driverDifference) return driverDifference;
            return runRecordElapsed(left.run) - runRecordElapsed(right.run);
        });
        const payload = {
            success: true,
            scope,
            game,
            pbs,
            count: pbs.length,
            scanned: counts.scanned,
            eligible_considered: counts.eligibleConsidered,
            matched,
            cached: false,
            server_time: nowUnixSeconds()
        };
        setRecordsCache(cacheKey, payload);
        return res.json(payload);
    } catch (error) {
        const validation = /best type|driver name|run type/i.test(String(error.message));
        console.error("[RUNS] Personal Best lookup failed:", error.response?.status || error.message);
        return res.status(validation ? 400 : 503).json({ success: false, error: validation ? error.message : "Personal Bests are temporarily unavailable." });
    }
});

// Complete-history route catalogue for the Records leaderboard selector.
// Every historical Teleport record contributes to route discovery; the eligible
// count remains separate because only eligible runs can appear on a leaderboard.
// Route keys bind the track identity to the exact directional start/end pair, so
// similarly named, cross-track, and reverse routes stay separate.
app.get("/runs/public/teleport-routes", preparePublicRunResponse, requireRunStorage, async (req, res) => {
    try {
        const track = cleanRunFilter(req.query.track, 200);
        const cacheVersion = cleanText(
            await upstashCommand("GET", RUN_RECORD_CACHE_VERSION_KEY),
            40
        ) || "0";
        const cacheKey = recordsCacheKey(`teleport-routes:${cacheVersion}`, { track });
        const cached = getRecordsCache(cacheKey);
        if (cached) return res.json({ ...cached, cached: true, server_time: nowUnixSeconds() });

        const routesByKey = new Map();
        let matched = 0;
        let eligibleMatched = 0;
        const counts = await scanStoredRunRecordsForType("teleport", (record) => {
            if (track && !runRecordContains(runRecordTrackText(record), track)) return;
            const routeKey = runRecordRouteKey(record);
            if (!routeKey) return;
            matched += 1;
            const eligible = record.leaderboard_eligible === true && Number.isFinite(runRecordElapsed(record));
            if (eligible) eligibleMatched += 1;

            const route = publicRunRoute(record);
            const current = routesByKey.get(routeKey);
            const createdAt = runRecordCreatedAt(record);
            if (!current) {
                routesByKey.set(routeKey, {
                    route_key: routeKey,
                    route_name: route?.route_name || "",
                    start_point: route?.start_point || "",
                    end_point: route?.end_point || "",
                    track_name: route?.track_name || "",
                    track_configuration: route?.track_configuration || "",
                    total_runs: 1,
                    eligible_runs: eligible ? 1 : 0,
                    latest_run_at: createdAt
                });
                return;
            }

            current.total_runs += 1;
            if (eligible) current.eligible_runs += 1;
            if (createdAt > current.latest_run_at) {
                current.route_name = route?.route_name || current.route_name;
                current.start_point = route?.start_point || current.start_point;
                current.end_point = route?.end_point || current.end_point;
                current.track_name = route?.track_name || current.track_name;
                current.track_configuration = route?.track_configuration || current.track_configuration;
                current.latest_run_at = createdAt;
            }
        });

        const routes = [...routesByKey.values()].map((route) => ({
            route_key: route.route_key,
            route_name: route.route_name || [route.start_point, route.end_point].filter(Boolean).join(" ÃƒÂ¢Ã¢â‚¬ Ã¢â‚¬â„¢ "),
            start_point: route.start_point,
            end_point: route.end_point,
            track_name: route.track_name,
            track_configuration: route.track_configuration,
            total_runs: route.total_runs,
            eligible_runs: route.eligible_runs
        })).sort((left, right) => {
            const nameDifference = left.route_name.localeCompare(right.route_name, undefined, { sensitivity: "base" });
            if (nameDifference) return nameDifference;
            const startDifference = left.start_point.localeCompare(right.start_point, undefined, { sensitivity: "base" });
            if (startDifference) return startDifference;
            const endDifference = left.end_point.localeCompare(right.end_point, undefined, { sensitivity: "base" });
            if (endDifference) return endDifference;
            const trackDifference = left.track_name.localeCompare(right.track_name, undefined, { sensitivity: "base" });
            if (trackDifference) return trackDifference;
            return left.track_configuration.localeCompare(right.track_configuration, undefined, { sensitivity: "base" });
        });

        const payload = {
            success: true,
            routes,
            count: routes.length,
            matched,
            scanned: counts.scanned,
            stored_considered: counts.storedConsidered,
            eligible_considered: eligibleMatched,
            track: track || "",
            cached: false,
            server_time: nowUnixSeconds()
        };
        setRecordsCache(cacheKey, payload);
        return res.json(payload);
    } catch (error) {
        console.error("[RUNS] Teleport route catalogue failed:", error.response?.status || error.message);
        return res.status(503).json({ success: false, error: "Teleport routes are temporarily unavailable." });
    }
});

app.get("/runs/public/leaderboard", preparePublicRunResponse, requireRunStorage, async (req, res) => {
    try {
        const requestedType = String(req.query.run_type || "60-130").trim().toLowerCase();
        const runType = cleanRunType(requestedType);
        if (!runType) return res.status(400).json({ success: false, error: "Choose one valid run type for the leaderboard." });
        const game = cleanRunGame(req.query.game);
        if (!game) return res.status(400).json({ success: false, error: "Invalid game filter." });
        const sort = new Set(["fastest", "latest", "slowest", "driver"]).has(String(req.query.sort || "").toLowerCase())
            ? String(req.query.sort).toLowerCase()
            : "fastest";
        const requestedLimit = Math.floor(Number(req.query.limit) || 10);
        const limit = new Set([10, 25, 50]).has(requestedLimit) ? requestedLimit : 10;
        const filters = {
            car: cleanRunFilter(req.query.car, 160),
            track: cleanRunFilter(req.query.track, 200),
            route: cleanRunFilter(req.query.route, 220)
        };
        const requestedRouteKey = cleanRunFilter(req.query.route_key, 80);
        const routeKey = requestedRouteKey && /^[a-f0-9]{32}$/.test(requestedRouteKey) ? requestedRouteKey : "";
        if (requestedRouteKey && !routeKey) return res.status(400).json({ success: false, error: "The selected Teleport route key is invalid." });
        if (runType === "teleport" && !routeKey && !filters.route) return res.status(400).json({ success: false, error: "Select one Teleport route so only that exact direction is compared." });
        // The searchable dashboard selector sends route_key. Keep the legacy
        // text route filter for older clients, but never combine fuzzy text
        // matching with an exact route-key selection.
        if (routeKey) filters.route = "";
        const cacheVersion = cleanText(
            await upstashCommand("GET", RUN_RECORD_CACHE_VERSION_KEY),
            40
        ) || "0";
        const cacheKey = recordsCacheKey(`leaderboard:${cacheVersion}`, { run_type: runType, game, route_key: routeKey, sort, limit, ...filters });
        const cached = getRecordsCache(cacheKey);
        if (cached) return res.json({ ...cached, cached: true, server_time: nowUnixSeconds() });
        const matchedRecords = [];
        const routeKeys = new Map();
        const counts = await scanEligibleRunRecords([runType], (record) => {
            if (!runRecordMatchesCommonFilters(record, filters)) return;
            if (runType === "teleport") {
                const key = runRecordRouteKey(record);
                if (!key) return;
                if (routeKey && key !== routeKey) return;
                routeKeys.set(key, publicRunRoute(record));
            }
            matchedRecords.push(record);
        }, game);
        if (runType === "teleport" && routeKeys.size > 1) {
            return res.status(400).json({ success: false, error: "That route filter matches multiple Teleport routes. Enter a more specific route name or start/end point." });
        }
        const bestByDriver = new Map();
        for (const record of matchedRecords) {
            const key = runRecordDriverKey(record);
            const current = bestByDriver.get(key);
            if (betterRunRecord(record, current)) bestByDriver.set(key, record);
        }
        const fastest = [...bestByDriver.values()].sort((left, right) => {
            const timeDifference = runRecordElapsed(left) - runRecordElapsed(right);
            if (timeDifference) return timeDifference;
            const dateDifference = runRecordCreatedAt(right) - runRecordCreatedAt(left);
            if (dateDifference) return dateDifference;
            return runRecordDriverName(left).localeCompare(runRecordDriverName(right), undefined, { sensitivity: "base" });
        });
        const speedRank = new Map(fastest.map((record, index) => [record.run_id, index + 1]));
        const displayed = fastest.slice();
        if (sort === "latest") displayed.sort((left, right) => runRecordCreatedAt(right) - runRecordCreatedAt(left) || runRecordElapsed(left) - runRecordElapsed(right));
        else if (sort === "slowest") displayed.sort((left, right) => runRecordElapsed(right) - runRecordElapsed(left) || runRecordCreatedAt(right) - runRecordCreatedAt(left));
        else if (sort === "driver") displayed.sort((left, right) => runRecordDriverName(left).localeCompare(runRecordDriverName(right), undefined, { sensitivity: "base" }) || runRecordElapsed(left) - runRecordElapsed(right));
        const leaderboard = displayed.slice(0, limit).map((record) => ({
            rank: speedRank.get(record.run_id),
            run: publicRunRecord(record),
            route: publicRunRoute(record)
        })).filter((entry) => entry.run);
        const payload = {
            success: true,
            leaderboard,
            count: leaderboard.length,
            total_drivers: fastest.length,
            matched: matchedRecords.length,
            scanned: counts.scanned,
            eligible_considered: counts.eligibleConsidered,
            run_type: runType,
            game,
            sort,
            limit,
            route_key: runType === "teleport" ? routeKey : "",
            route: runType === "teleport" ? ([...routeKeys.values()][0] || null) : null,
            cached: false,
            server_time: nowUnixSeconds()
        };
        setRecordsCache(cacheKey, payload);
        return res.json(payload);
    } catch (error) {
        const validation = /run type|Teleport route|route filter|route key|specific route/i.test(String(error.message));
        console.error("[RUNS] Leaderboard lookup failed:", error.response?.status || error.message);
        return res.status(validation ? 400 : 503).json({ success: false, error: validation ? error.message : "The leaderboard is temporarily unavailable." });
    }
});

app.get("/runs/public/:runId", preparePublicRunResponse, requireRunStorage, async (req, res) => {
    try {
        const runId = cleanRunId(req.params.runId);
        if (!runId) {
            return res.status(400).json({ success: false, error: "Invalid run ID." });
        }
        const [runRaw, graphRaw] = await upstashPipeline([
            ["GET", runKey(runId)],
            ["GET", runGraphKey(runId)]
        ]);
        const run = publicRunRecord(parseStoredJson(runRaw, "public run"));
        if (!run) {
            return res.status(404).json({ success: false, error: "Run not found." });
        }
        const graph = publicRunGraph(parseStoredJson(graphRaw, "public run graph"));
        return res.json({
            success: true,
            run,
            graph,
            server_time: nowUnixSeconds()
        });
    } catch (error) {
        console.error("[RUNS] Public run lookup failed:", error.response?.status || error.message);
        return res.status(503).json({
            success: false,
            error: "The run is temporarily unavailable."
        });
    }
});

app.get("/bot/runs/outbox/status", requireRunStorage, requireRunBotAccess, async (_req, res) => {
    noStore(res);
    try {
        const [pending, processing, failed] = await upstashPipeline([
            ["ZCARD", RUN_PENDING_INDEX_KEY], ["ZCARD", RUN_PROCESSING_INDEX_KEY], ["ZCARD", RUN_FAILED_INDEX_KEY]
        ]);
        return res.json({ success: true, mode: RUN_DISCORD_MODE, pending: Number(pending) || 0, processing: Number(processing) || 0, failed: Number(failed) || 0, server_time: nowUnixSeconds() });
    } catch (error) {
        return res.status(503).json({ success: false, error: "Outbox status is unavailable." });
    }
});

app.post("/bot/runs/recover", requireRunStorage, requireRunBotAccess, async (req, res) => {
    noStore(res);
    try {
        const recovered = await recoverExpiredRunClaims(Number(req.body?.limit) || 100);
        return res.json({ success: true, recovered, server_time: nowUnixSeconds() });
    } catch (error) {
        console.error("[RUNS] Lease recovery failed:", error.response?.status || error.message);
        return res.status(503).json({ success: false, error: "Expired claims could not be recovered." });
    }
});

app.post("/bot/runs/claim", requireRunStorage, requireRunBotAccess, async (req, res) => {
    noStore(res);
    try {
        if (!new Set(["fallback", "bot"]).has(RUN_DISCORD_MODE)) {
            const pending = Number(await upstashCommand("ZCARD", RUN_PENDING_INDEX_KEY)) || 0;
            return res.json({ success: true, mode: RUN_DISCORD_MODE, audit_only: RUN_DISCORD_MODE === "audit", pending, items: [] });
        }
        const batchSize = Math.max(1, Math.min(20, Number(req.body?.batch_size) || 5));
        const leaseSeconds = Math.max(30, Math.min(900, Number(req.body?.lease_seconds) || 120));
        const workerId = cleanText(req.body?.worker_id, 80) || "discord-bot";
        await recoverExpiredRunClaims(batchSize * 4);
        const now = nowUnixSeconds();
        const candidates = await upstashCommand("ZRANGEBYSCORE", RUN_PENDING_INDEX_KEY, "-inf", now, "LIMIT", 0, batchSize * 4);
        const items = [];
        for (const runId of Array.isArray(candidates) ? candidates : []) {
            if (items.length >= batchSize) break;
            const token = crypto.randomBytes(18).toString("hex");
            const raw = await upstashCommand("EVAL", CLAIM_RUN_SCRIPT, 4,
                RUN_PENDING_INDEX_KEY, runOutboxKey(runId), RUN_PROCESSING_INDEX_KEY, RUN_FAILED_INDEX_KEY,
                runId, now, token, now + leaseSeconds, RUN_QUEUE_MAX_ATTEMPTS, workerId);
            const outbox = parseStoredJson(raw, "claimed outbox");
            if (!outbox) continue;
            const bundle = await loadRunBundle(runId);
            if (!bundle.run) {
                await upstashCommand("EVAL", FAIL_RUN_SCRIPT, 4,
                    runOutboxKey(runId), RUN_PROCESSING_INDEX_KEY, RUN_PENDING_INDEX_KEY, RUN_FAILED_INDEX_KEY,
                    runId, token, "Permanent run record is missing", now, 0, now, RUN_QUEUE_MAX_ATTEMPTS);
                continue;
            }
            items.push({ run: bundle.run, graph: bundle.graph, outbox });
        }
        return res.json({ success: true, mode: RUN_DISCORD_MODE, items, server_time: now });
    } catch (error) {
        console.error("[RUNS] Claim failed:", error.response?.status || error.message);
        return res.status(503).json({ success: false, error: "Discord work could not be claimed." });
    }
});

app.get("/bot/runs/:runId", requireRunStorage, requireRunBotAccess, async (req, res) => {
    noStore(res);
    try {
        const runId = cleanRunId(req.params.runId);
        if (!runId) return res.status(400).json({ success: false, error: "Invalid run ID." });
        const bundle = await loadRunBundle(runId);
        if (!bundle.run) return res.status(404).json({ success: false, error: "Run not found." });
        return res.json({ success: true, ...bundle });
    } catch (error) {
        return res.status(503).json({ success: false, error: "Run lookup is unavailable." });
    }
});

app.post("/bot/runs/:runId/posted", requireRunStorage, requireRunBotAccess, async (req, res) => {
    noStore(res);
    try {
        const runId = cleanRunId(req.params.runId);
        const token = cleanText(req.body?.lease_token, 100);
        const messageId = cleanText(req.body?.message_id, 40);
        const channelId = cleanText(req.body?.channel_id, 40);
        if (!runId || !token || !/^\d{5,40}$/.test(messageId) || !/^\d{5,40}$/.test(channelId)) return res.status(400).json({ success: false, error: "Invalid post confirmation." });
        const result = Number(await upstashCommand("EVAL", COMPLETE_RUN_SCRIPT, 3,
            runOutboxKey(runId), RUN_PROCESSING_INDEX_KEY, RUN_PENDING_INDEX_KEY,
            runId, token, messageId, channelId, nowUnixSeconds()));
        if (result === -1) return res.status(404).json({ success: false, error: "Outbox item not found." });
        if (result === -2) return res.status(409).json({ success: false, error: "Processing lease does not match." });
        return res.json({ success: true, status: result === 0 ? "already_posted" : "posted", run_id: runId });
    } catch (error) {
        return res.status(503).json({ success: false, error: "Post confirmation could not be saved." });
    }
});

app.post("/bot/runs/:runId/failed", requireRunStorage, requireRunBotAccess, async (req, res) => {
    noStore(res);
    try {
        const runId = cleanRunId(req.params.runId);
        const token = cleanText(req.body?.lease_token, 100);
        if (!runId || !token) return res.status(400).json({ success: false, error: "Invalid failure report." });
        const recoverable = req.body?.recoverable !== false;
        const retryAfter = Math.max(5, Math.min(3600, Number(req.body?.retry_after_seconds) || 60));
        const now = nowUnixSeconds();
        const result = Number(await upstashCommand("EVAL", FAIL_RUN_SCRIPT, 4,
            runOutboxKey(runId), RUN_PROCESSING_INDEX_KEY, RUN_PENDING_INDEX_KEY, RUN_FAILED_INDEX_KEY,
            runId, token, cleanText(req.body?.error, 300) || "Discord post failed", now,
            recoverable ? 1 : 0, now + retryAfter, RUN_QUEUE_MAX_ATTEMPTS));
        if (result === -1) return res.status(404).json({ success: false, error: "Outbox item not found." });
        if (result === -2) return res.status(409).json({ success: false, error: "Processing lease does not match." });
        return res.json({ success: true, status: result === 1 ? "retry_scheduled" : result === 2 ? "failed" : "already_posted", run_id: runId });
    } catch (error) {
        return res.status(503).json({ success: false, error: "Failure status could not be saved." });
    }
});

// This endpoint is passive: it runs only when explicitly requested. It is not
// used as a keep-alive and therefore does not prevent Render from sleeping.
app.get("/health", async (req, res) => {
    noStore(res);
    try {
        const config = await getOnlineConfig();
        const redisReply = await upstashCommand("PING");
        const redisHealthy =
            String(redisReply || "").toUpperCase() === "PONG";
        return res.status(redisHealthy ? 200 : 503).json({
            success: redisHealthy,
            service: "mydragypro-online-presence",
            render: "ok",
            upstash: redisHealthy ? "ok" : "unexpected_response",
            server_time: nowUnixSeconds(),
            presence_ttl_seconds: config.network.presence_ttl_seconds,
            heartbeat_seconds: config.network.presence_heartbeat_seconds,
            beat_my_time: config.features.beat_my_time ? "enabled" : "disabled",
            touge_synchronized_start: config.features.touge_sync ? "enabled" : "disabled",
            challenge_ttl_seconds: config.challenges.ttl_seconds,
            maintenance: config.service.maintenance,
            online_enabled: config.service.online_enabled,
            config_source: onlineConfigCache.source,
            run_storage: RUN_STORAGE_ENABLED ? "enabled" : "disabled",
            run_discord_mode: RUN_DISCORD_MODE,
            run_schema_version: RUN_SCHEMA_VERSION,
            run_graph_ttl_seconds: RUN_GRAPH_TTL_SECONDS,
            run_pending_retention_days: RUN_PENDING_RETENTION_DAYS
        });
    } catch (error) {
        console.error(
            "[HEALTH] Upstash check failed:",
            error.response?.status || error.message
        );
        return res.status(503).json({
            success: false,
            service: "mydragypro-online-presence",
            render: "ok",
            upstash: "unavailable",
            server_time: nowUnixSeconds()
        });
    }
});
// =========================================================
// Sponsored track requests
// =========================================================
app.post(
    "/sponsor-request",
    async (req, res) => {
        try {
            if (!SPONSOR_REQUEST_WEBHOOK_URL) {
                console.error(
                    "SPONSOR_REQUEST_WEBHOOK_URL " +
                    "is not configured."
                );
                return res.status(503).json({
                    success: false,
                    error:
                        "Sponsorship requests are currently unavailable."
                });
            }
            const {
                ac_guid,
                sponsor_key,
                track_identity,
                server_identity,
                track_name,
                track_configuration,
                server_name,
                driver_name,
                app_version
            } = req.body || {};
            const sponsorKey =
                cleanText(sponsor_key, 64);
            const trackIdentity =
                cleanText(track_identity, 200);
            const serverIdentity =
                cleanText(server_identity, 200);
            if (
                !/^[a-fA-F0-9]{64}$/.test(
                    sponsorKey
                )
            ) {
                return res.status(400).json({
                    success: false,
                    error: "Invalid sponsor key."
                });
            }
            if (
                !trackIdentity ||
                !serverIdentity
            ) {
                return res.status(400).json({
                    success: false,
                    error:
                        "Track or server identity is missing."
                });
            }
            const acGuid =
                normalizeAcGuid(ac_guid);
            let discordLink = null;
            let discordVerificationUnavailable =
                false;
            if (acGuid) {
                try {
                    discordLink =
                        await getDiscordLink(
                            acGuid
                        );
                } catch (lookupError) {
                    discordVerificationUnavailable =
                        true;
                    console.error(
                        "[SPONSOR] Discord-link lookup failed:",
                        lookupError.response?.status ||
                        lookupError.message,
                        lookupError.response?.data || ""
                    );
                }
            }
            const discordId =
                discordLink?.discord_id || null;
            console.log(
                `[SPONSOR] Request identity: ` +
                `ac_guid=${JSON.stringify(acGuid)} ` +
                `linked=${Boolean(discordId)} ` +
                `discord_id=${discordId || "none"} ` +
                `source=${discordLink?.source || "none"} ` +
                `verification_unavailable=${discordVerificationUnavailable} ` +
                `memory_cache_size=${Object.keys(authenticatedUsers).length}`
            );
            let requesterText;
            if (discordId) {
                requesterText =
                    `Linked Discord user: <@${discordId}>`;
            } else if (
                discordVerificationUnavailable
            ) {
                requesterText =
                    "Discord link verification unavailable";
            } else {
                requesterText =
                    "Not linked to Discord";
            }
            const webhookPayload = {
                username:
                    "MyDragyPro Sponsorship Requests",
                allowed_mentions: {
                    parse: []
                },
                embeds: [
                    {
                        title:
                            "ÃƒÆ’Ã‚Â°Ãƒâ€¦Ã‚Â¸Ãƒâ€šÃ‚ÂÃƒâ€šÃ‚Â New Sponsored Track Request",
                        color: 5763719,
                        fields: [
                            {
                                name: "Track",
                                value:
                                    cleanText(
                                        track_name,
                                        200
                                    ) || "Unknown",
                                inline: true
                            },
                            {
                                name: "Configuration",
                                value:
                                    cleanText(
                                        track_configuration,
                                        200
                                    ) || "Default",
                                inline: true
                            },
                            {
                                name: "Server",
                                value:
                                    cleanText(
                                        server_name,
                                        200
                                    ) || "Unknown",
                                inline: false
                            },
                            {
                                name: "Track Identity",
                                value:
                                    "`" + trackIdentity + "`",
                                inline: false
                            },
                            {
                                name: "Server Identity",
                                value:
                                    "`" + serverIdentity + "`",
                                inline: false
                            },
                            {
                                name: "Sponsor Key",
                                value:
                                    "`" + sponsorKey + "`",
                                inline: false
                            },
                            {
                                name: "Requester",
                                value:
                                    requesterText,
                                inline: false
                            },
                            {
                                name: "Driver Name",
                                value:
                                    cleanText(
                                        driver_name,
                                        100
                                    ) || "Unknown",
                                inline: true
                            },
                            {
                                name: "App Version",
                                value:
                                    cleanText(
                                        app_version,
                                        50
                                    ) || "Unknown",
                                inline: true
                            },
                            {
                                name: "Status",
                                value:
                                    "Pending manual review",
                                inline: false
                            }
                        ],
                        timestamp:
                            new Date().toISOString(),
                        footer: {
                            text:
                                "MyDragyPro Sponsorship Request"
                        }
                    }
                ]
            };
            await axios.post(
                SPONSOR_REQUEST_WEBHOOK_URL,
                webhookPayload,
                {
                    headers: {
                        "Content-Type":
                            "application/json"
                    },
                    timeout: 10000
                }
            );
            console.log(
                `Sponsorship request submitted: ` +
                `${sponsorKey}`
            );
            return res.status(200).json({
                success: true,
                message:
                    "Sponsorship request submitted for review."
            });
        } catch (error) {
            const status =
                error.response?.status;
            const details =
                error.response?.data;
            console.error(
                "Sponsorship request failed:",
                status || error.message,
                details || ""
            );
            return res.status(502).json({
                success: false,
                error:
                    "The sponsorship request could not be submitted."
            });
        }
    }
);

// Install the Live Race synchronization route after its dependencies have been
// declared and before the HTTP server starts accepting requests.
installLiveRaceSyncRoute(app, requireLinkedIdentity, {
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
});

// =========================================================
// Server startup
// =========================================================
const PORT =
    Number(process.env.PORT) || 3000;
app.listen(
    PORT,
    () => {
        console.log(
            `OAuth2 server running on port ${PORT}`
        );
        console.log(
            `[REDIS] Upstash configuration: ` +
            `url=${UPSTASH_REDIS_REST_URL ? "set" : "missing"} ` +
            `token=${UPSTASH_REDIS_REST_TOKEN ? "set" : "missing"}`
        );
    }
);
