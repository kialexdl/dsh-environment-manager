/**
 * Browser POSTs carry an HTTP(S) Origin; the trusted DSH Desktop proxy removes
 * Origin while forwarding the desktop's dsh-app://app requests to the Host.
 *
 * Callers check DSH's admitted owner browser before applying this origin
 * check. Missing Origin alone is not proof of desktop provenance.
 */
export function sameOriginIfPresent(headers) {
  const origin=headers.origin;
  if(origin===undefined) return true;
  if(typeof origin!=='string') return false;
  try {
    const url=new URL(origin);
    if (url.protocol!=='http:' && url.protocol!=='https:') return false;
    // Match DSH's authority normalization, including the scheme's default port.
    const host=new URL(`${url.protocol}//${headers.host}`);
    return url.host===host.host && url.username==='' && url.password==='' &&
      url.pathname==='/' && url.search==='' && url.hash==='';
  } catch { return false; }
}
function desktopSessionValue(part) {
  const equals = part.indexOf('=');
  if (equals < 0 || part.slice(0, equals).trim() !== 'dsh-desktop-session') return null;
  return part.slice(equals + 1).trim();
}
/** A zero status admits the request. Keep browser and programmatic owner credentials distinct. */
export function ownerBrowserRejection(connection, request, routedPeer, authentication) {
  if (!authentication) {
    // 0.2.2 gives authenticated browsers one dedicated Peer.
    const admission = connection.admit(request);
    if ('rejection' in admission) return admission.rejection;
    return admission.peer && admission.peer === connection.browserPeer && admission.peer.principal?.kind === 'owner' ? 0 : 403;
  }
  // 0.2.3 checks Host and Origin and passes its admitted Peer to the route.
  // Each interactive login provider (web, remote pairing, desktop) owns its
  // owner Peer. An API client can also be an owner, so require the same Peer
  // to authenticate with only interactive browser/desktop session cookies.
  if (routedPeer?.principal?.kind !== 'owner' || routedPeer.signal?.aborted) return 403;
  const raw = request.headers.cookie;
  if (typeof raw !== 'string') return 403;
  const parts = raw.split(';').map(part => part.trim());
  const desktopCount = parts.reduce((count, part) => count + (desktopSessionValue(part) !== null ? 1 : 0), 0);
  const cookie = parts.filter(part => {
    if (/^dsh-(?:auth|remote)-[A-Za-z0-9_-]{43}=v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(part)) return true;
    const desktop = desktopSessionValue(part);
    if (desktop === null) return false;
    // Keep duplicate dsh-desktop-session cookies intact so the official desktop
    // authenticator's duplicate-rejection semantics are preserved.
    return desktopCount > 1 || /^[A-Za-z0-9_-]{43}$/.test(desktop);
  }).join('; ');
  if (!cookie) return 403;
  const host = request.headers.host;
  // A provider that grants an ambient identity independently of the cookie
  // cannot attest that this request belongs to an interactive browser.
  if (authentication.authenticate({headers:{host}}).peer === routedPeer) return 403;
  const proof = authentication.authenticate({headers:{host,cookie}});
  return proof.peer === routedPeer && !routedPeer.signal?.aborted ? 0 : 403;
}

