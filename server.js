-- MyDragyPro v3.0.71: central feature permissions (local defaults only).
-- Application/guest unlocking remains in accessPolicy.lua.
local M = {}
-- Stage 19 governance identity. Keep this fingerprint stable for the frozen
-- v3.0.71 registry, including the three hidden legacy compatibility IDs.
local BASELINE_ID = 'mydragypro-v3.0.71-stage19-v1'
local BASELINE_SHA256 = '1bc48e739fe6c2f8cafd149ea009268b349d747b11ca61cb1457b498e3fa5f36'
local GOVERNABLE_IDS = {
  'miniMap','runHistory','tireTemps','sessionTracker','gripDisplay','reactionTime',
  'zmaxAutoLaunch','teleportManager','dragySlips','liveRunSlip','powertrain',
  'pedalsDisplay','runCardSettings','teleportManagerSettings','teleportSidebar',
  'tronMode','startGuide'
}
local LEGACY_COMPATIBILITY_IDS = {
  controlCenterPro=true, controlCenterPlus=true, controlCenterTireTemps=true
}
local rules = {
  -- Legacy compatibility aliases. They retain their exact tiers and accept
  -- old online policies, but are not separately governable dashboard features.
  controlCenterPro = {pro=true, dev=true, basic=false, plus=false},
  controlCenterPlus = {pro=true, dev=true, basic=false, plus=true},
  liveRunSlip = {pro=true, dev=true, basic=false, plus=true},
  powertrain = {pro=true, dev=true, basic=false, plus=true},
  pedalsDisplay = {pro=true, dev=true, basic=false, plus=true},
  runCardSettings = {pro=true, dev=true, basic=false, plus=true},
  teleportManagerSettings = {pro=true, dev=true, basic=false, plus=false},
  teleportSidebar = {pro=true, dev=true, basic=false, plus=true},
  controlCenterTireTemps = {pro=true, dev=true, basic=false, plus=true},
  tronMode = {pro=true, dev=true, basic=false, plus=true},
  startGuide = {pro=true, dev=true, basic=false, plus=true},
  tireTemps = {pro=true, dev=true, basic=true, plus=true},
  miniMap = {pro=true, dev=true, basic=false, plus=true},
  runHistory = {pro=true, dev=true, basic=false, plus=true},
  sessionTracker = {pro=true, dev=true, basic=true, plus=true},
  teleportManager = {pro=true, dev=true, basic=false, plus=true},
  gripDisplay = {pro=true, dev=true, basic=false, plus=false},
  reactionTime = {pro=true, dev=true, basic=false, plus=true},
  zmaxAutoLaunch = {pro=true, dev=true, basic=false, plus=false},
  dragySlips = {pro=true, dev=true, basic=false, plus=true}
}
local function role()
  if type(isDev)=='function' and isDev()==true then return 'dev' end
  if type(isDragyProUser)=='function' and isDragyProUser()==true then return 'pro' end
  local tier = type(_currentSponsorTierOrDefault)=='function' and _currentSponsorTierOrDefault() or nil
  if tier=='plus' or tier=='basic' then return tier end
  return 'guest'
end
-- Stage 5: optional online policy. Disabled until a trusted endpoint is configured.
-- Configuration format: {schema=1,features={miniMap={basic=true}},servers={
--   [sponsorDigest]={features={miniMap={basic=true}}}}}
local remoteConfig, remoteURL, remoteStatus = nil, nil, 'disabled'
local nextRefreshAt = 0
local REFRESH_SECONDS = 600
local requestPending = false
local lastSuccessAt, lastAttemptAt, lastHttpStatus = 0, 0, 0
local function validPolicy(data)
  if type(data)~='table' or data.schema~=1 or type(data.features)~='table' then return false end
  local function validFeatures(features)
    if type(features)~='table' then return false end
    for name,permissions in pairs(features) do
      if type(name)~='string' or rules[name]==nil or type(permissions)~='table' then return false end
      for tier,allowed in pairs(permissions) do
        if (tier~='guest' and tier~='pro' and tier~='basic' and tier~='plus') or type(allowed)~='boolean' then return false end
      end
    end
    return true
  end
  if not validFeatures(data.features) then return false end
  if data.servers~=nil then
    if type(data.servers)~='table' then return false end
    for digest,entry in pairs(data.servers) do
      if type(digest)~='string' or #digest~=64 or not digest:match('^[0-9a-fA-F]+$') or type(entry)~='table' or not validFeatures(entry.features) then return false end
    end
  end
  return true
end
function M.applyRemoteConfig(data)
  if not validPolicy(data) then remoteStatus='invalid'; return false end
  remoteConfig=data
  remoteStatus='loaded'
  return true
end
function M.configureRemote(url)
  if type(url)~='string' or not url:match('^https://') then return false end
  remoteURL=url
  remoteStatus='configured'
  return true
end
function M.refreshRemote()
  if not remoteURL or requestPending or not (web and web.request) or not (JSON and JSON.parse) then return false end
  requestPending=true
  lastAttemptAt=os.time()
  remoteStatus='loading'
  web.request('GET',remoteURL,{['Accept']='application/json'},nil,function(err,res)
    requestPending=false
    local status=tonumber(res and res.status) or 0
    lastHttpStatus=status
    local body=res and res.body or ''
    if err or status<200 or status>=300 or type(body)~='string' or #body>131072 or #body==0 then
      remoteStatus='unavailable'; return
    end
    local ok,data=pcall(JSON.parse,body)
    if not ok or not M.applyRemoteConfig(data) then remoteStatus='invalid' else lastSuccessAt=os.time() end
  end)
  return true
end
function M.updateRemote()
  if not remoteURL then return end
  local now = os.time()
  if now >= nextRefreshAt then
    nextRefreshAt = now + REFRESH_SECONDS
    M.refreshRemote()
  end
end
function M.getRemoteStatus() return remoteStatus end
function M.getDiagnostics()
  local count=0
  if remoteConfig then
    for _,tiers in pairs(remoteConfig.features or {}) do for _ in pairs(tiers) do count=count+1 end end
    for _,entry in pairs(remoteConfig.servers or {}) do
      for _,tiers in pairs(entry.features or {}) do for _ in pairs(tiers) do count=count+1 end end
    end
  end
  return {status=remoteStatus, schema=remoteConfig and remoteConfig.schema or nil,
    overrides=count, lastSuccessAt=lastSuccessAt, lastAttemptAt=lastAttemptAt,
    lastHttpStatus=lastHttpStatus, nextRefreshIn=math.max(0,nextRefreshAt-os.time()),
    pending=requestPending, endpoint=remoteURL or 'not configured'}
end
function M.simulateFeatureAccess(name, simulatedRole)
  if not (type(isDev)=='function' and isDev()==true) then return nil,'Developer only' end
  if simulatedRole~='guest' and simulatedRole~='pro' and simulatedRole~='basic' and simulatedRole~='plus' and simulatedRole~='dev' then return nil,'Invalid role' end
  local rule=rules[name]
  if not rule then return true,'Unregistered public default' end
  if name=='zmaxAutoLaunch' and simulatedRole~='pro' and simulatedRole~='dev' then return false,'Pro-only restriction' end
  if simulatedRole=='dev' then return rule.dev==true,'Local developer default' end
  local override=remoteConfig and remoteConfig.features[name]
  -- Simulation is global-tier only. Never infer or impersonate a sponsored server.
  if override and type(override[simulatedRole])=='boolean' then return override[simulatedRole],'Online override' end
  return rule[simulatedRole]==true,'Client default'
end
function M.hasFeatureAccess(name)
  local rule=rules[name]
  if rule==nil then return true end -- Preserve public defaults for unregistered features.
  local tier=role()
  if name=='zmaxAutoLaunch' and tier~='pro' and tier~='dev' then return false end
  if tier=='dev' then return rule.dev==true end -- Remote configuration cannot change developer permissions.
  local override=remoteConfig and remoteConfig.features[name]
  if tier=='basic' or tier=='plus' then
    local digest=type(_sponsorDigest)=='function' and _sponsorDigest() or nil
    local server=remoteConfig and remoteConfig.servers and remoteConfig.servers[digest]
    if server and server.features[name] then override=server.features[name] end
  end
  if override and type(override[tier])=='boolean' then return override[tier] end
  return rule[tier]==true
end
M.configureRemote("https://assetto-discord-auth.onrender.com/features/config")
function M.getFeatureRules() return rules end
function M.getFeatureBaseline()
  return {
    id=BASELINE_ID,
    version='3.0.71',
    sha256=BASELINE_SHA256,
    rules=rules,
    governableIds=GOVERNABLE_IDS,
    legacyCompatibilityIds=LEGACY_COMPATIBILITY_IDS
  }
end
function M.isLegacyCompatibilityId(name) return LEGACY_COMPATIBILITY_IDS[name]==true end
_G.hasFeatureAccess=M.hasFeatureAccess
return M
