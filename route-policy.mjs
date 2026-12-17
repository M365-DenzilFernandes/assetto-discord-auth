// Exact method/path policy for the routes in the supplied server.js.
// Graph attachment and measurement correction operate on EXISTING runs;
// they must retain session authentication and server.js ownership checks.
export function evoRoutePolicy(method, path) {
  const verb=String(method||'').toUpperCase();
  const pathname=String(path||'').split('?')[0];
  if(verb==='POST' && pathname==='/evo/runs') return 'entitlement_write';
  if(verb==='PUT' && /^\/evo\/runs\/[^/]+\/graph$/.test(pathname)) return 'session_existing';
  if(verb==='PATCH' && /^\/evo\/runs\/[^/]+\/measurements$/.test(pathname)) return 'session_existing';
  return 'deny';
}
