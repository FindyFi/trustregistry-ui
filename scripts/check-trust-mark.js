#!/usr/bin/env node
// Check, as a Relying Party would, that an entity holds a valid Trust Mark of a given type
// recognised by a Trust Anchor (OpenID Federation 1.0, sections 3, 7 and 8.4).
//
//   node scripts/check-trust-mark.js <subject-entity-id> <trust-mark-type> <trust-anchor-id>
//
// Covers a subject that is a direct subordinate of the Trust Anchor, and a Trust Mark issued
// by the Trust Anchor itself or by another direct subordinate. Exits 1 if any check fails.

const [subject, trustMarkType, trustAnchor] = process.argv.slice(2)
if (!subject || !trustMarkType || !trustAnchor) {
  console.error('Usage: node scripts/check-trust-mark.js <subject-entity-id> <trust-mark-type> <trust-anchor-id>')
  process.exit(2)
}

let failures = 0
function check(ok, what, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}${detail ? ` (${detail})` : ''}`)
  if (!ok) failures++
  return ok
}

function decode(jwt) {
  const [h, p] = jwt.split('.')
  return {
    header: JSON.parse(Buffer.from(h, 'base64url')),
    payload: JSON.parse(Buffer.from(p, 'base64url')),
  }
}

const ALGS = {
  ES256: [{name: 'ECDSA', namedCurve: 'P-256'}, {name: 'ECDSA', hash: 'SHA-256'}],
  ES384: [{name: 'ECDSA', namedCurve: 'P-384'}, {name: 'ECDSA', hash: 'SHA-384'}],
  ES512: [{name: 'ECDSA', namedCurve: 'P-521'}, {name: 'ECDSA', hash: 'SHA-512'}],
  RS256: [{name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'}, {name: 'RSASSA-PKCS1-v1_5'}],
  PS256: [{name: 'RSA-PSS', hash: 'SHA-256'}, {name: 'RSA-PSS', saltLength: 32}],
}

// Verifies a JWS with the key in jwks named by its kid; returns false if it doesn't verify.
async function verify(jwt, jwks) {
  const [h, p, s] = jwt.split('.')
  const {alg, kid} = JSON.parse(Buffer.from(h, 'base64url'))
  const params = ALGS[alg]
  const jwk = jwks?.keys?.find(k => k.kid === kid)
  if (!params || !jwk) return false
  const {kty, crv, x, y, n, e} = jwk
  const key = await crypto.subtle.importKey('jwk', {kty, crv, x, y, n, e}, params[0], false, ['verify'])
  return crypto.subtle.verify(params[1], key, Buffer.from(s, 'base64url'), Buffer.from(`${h}.${p}`))
}

async function get(url, accept) {
  const resp = await fetch(url, {headers: accept ? {Accept: accept} : {}})
  if (!resp.ok) throw new Error(`${resp.status} from ${url}`)
  return {body: (await resp.text()).trim(), type: resp.headers.get('content-type') || ''}
}

async function entityConfiguration(id) {
  const {body} = await get(`${id.replace(/\/$/, '')}/.well-known/openid-federation`, 'application/entity-statement+jwt')
  return {jwt: body, ...decode(body)}
}

async function subordinateStatement(ta, sub) {
  const endpoint = ta.payload.metadata?.federation_entity?.federation_fetch_endpoint
  const {body} = await get(`${endpoint}?sub=${encodeURIComponent(sub)}`, 'application/entity-statement+jwt')
  return {jwt: body, ...decode(body)}
}

const now = Math.floor(Date.now() / 1000)

// 1. Trust Anchor
const ta = await entityConfiguration(trustAnchor)
check(ta.payload.iss === trustAnchor && ta.payload.sub === trustAnchor, 'Trust Anchor Entity Configuration names itself')
check(await verify(ta.jwt, ta.payload.jwks), 'Trust Anchor Entity Configuration is signed with its own key')

// 2. Subject and its trust chain to the Trust Anchor
const ec = await entityConfiguration(subject)
check(ec.header.typ === 'entity-statement+jwt', 'subject Entity Configuration typ is entity-statement+jwt', ec.header.typ)
check(ec.payload.iss === subject && ec.payload.sub === subject, 'subject Entity Configuration names the subject')
check((ec.payload.authority_hints || []).includes(trustAnchor), 'subject names the Trust Anchor in authority_hints')
const stmt = await subordinateStatement(ta, subject)
check(stmt.payload.iss === trustAnchor && stmt.payload.sub === subject, 'Trust Anchor publishes a Subordinate Statement about the subject')
check(await verify(stmt.jwt, ta.payload.jwks), 'Subordinate Statement is signed by the Trust Anchor')
check(await verify(ec.jwt, stmt.payload.jwks), 'subject Entity Configuration is signed with a key the Trust Anchor vouches for')
check(!stmt.payload.exp || stmt.payload.exp > now, 'Subordinate Statement has not expired')

// 3. The Trust Mark in the subject's Entity Configuration (section 7.3)
const entries = (ec.payload.trust_marks || []).filter(e => e.trust_mark_type === trustMarkType)
if (!check(entries.length > 0, `subject carries a trust_marks entry with trust_mark_type ${trustMarkType}`,
  `entries: ${JSON.stringify((ec.payload.trust_marks || []).map(e => Object.keys(e)))}`)) {
  process.exit(1)
}
const tmJwt = entries[0].trust_mark
const tm = decode(tmJwt)
check(tm.header.typ === 'trust-mark+jwt', 'Trust Mark typ is trust-mark+jwt', tm.header.typ)
check(tm.header.alg && tm.header.alg !== 'none', 'Trust Mark is signed (alg is not none)', tm.header.alg)
check(tm.payload.sub === subject, 'Trust Mark sub is the subject')
check(tm.payload.trust_mark_type === trustMarkType, 'Trust Mark trust_mark_type matches its entry', tm.payload.trust_mark_type)
check(tm.payload.iat <= now + 60, 'Trust Mark iat is not in the future')
check(!tm.payload.exp || tm.payload.exp > now, 'Trust Mark has not expired',
  tm.payload.exp ? new Date(tm.payload.exp * 1000).toISOString() : 'no exp')

// 4. The Trust Anchor recognises the issuer for this type
const issuers = ta.payload.trust_mark_issuers?.[trustMarkType]
check(Array.isArray(issuers) && issuers.includes(tm.payload.iss),
  'Trust Anchor lists the Trust Mark issuer for this type in trust_mark_issuers', JSON.stringify(issuers))
const owner = ta.payload.trust_mark_owners?.[trustMarkType]
if (owner) {
  const delegation = tm.payload.delegation
  check(!!delegation, 'Trust Mark carries a delegation, since the type has an owner')
  if (delegation) {
    const d = decode(delegation)
    check(d.header.typ === 'trust-mark-delegation+jwt', 'delegation typ is trust-mark-delegation+jwt', d.header.typ)
    check(d.payload.iss === owner.sub && d.payload.sub === tm.payload.iss && d.payload.trust_mark_type === trustMarkType,
      'delegation is from the owner to the issuer, for this type')
    check(await verify(delegation, owner.jwks), 'delegation is signed with a key of the owner')
  }
}

// 5. The issuer's signature, with a key from its own trust chain
let issuer = ta
if (tm.payload.iss !== trustAnchor) {
  issuer = await entityConfiguration(tm.payload.iss)
  const issuerStmt = await subordinateStatement(ta, tm.payload.iss)
  check(await verify(issuerStmt.jwt, ta.payload.jwks) && await verify(issuer.jwt, issuerStmt.payload.jwks),
    'Trust Mark issuer has a trust chain to the Trust Anchor')
}
check(await verify(tmJwt, issuer.payload.jwks), 'Trust Mark is signed with a key of its issuer')

// 6. Status at the issuer (section 8.4)
const statusEndpoint = issuer.payload.metadata?.federation_entity?.federation_trust_mark_status_endpoint
if (check(!!statusEndpoint, 'issuer publishes federation_trust_mark_status_endpoint', statusEndpoint)) {
  const resp = await fetch(statusEndpoint, {
    method: 'POST',
    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({trust_mark: tmJwt}),
  })
  const body = (await resp.text()).trim()
  const type = resp.headers.get('content-type') || ''
  check(resp.ok, 'status endpoint answers', `HTTP ${resp.status}`)
  check(type.startsWith('application/trust-mark-status-response+jwt'), 'status response is application/trust-mark-status-response+jwt', type)
  if (resp.ok && body.split('.').length === 3) {
    const status = decode(body)
    check(status.header.typ === 'trust-mark-status-response+jwt', 'status response typ is trust-mark-status-response+jwt', status.header.typ)
    check(await verify(body, issuer.payload.jwks), 'status response is signed by the issuer')
    check(status.payload.trust_mark === tmJwt, 'status response is about this Trust Mark')
    check(status.payload.status === 'active', 'Trust Mark status is active', status.payload.status)
  } else {
    check(false, 'status response is a signed JWT', body.slice(0, 120))
  }
}

console.log(failures ? `\n${failures} check(s) failed` : '\nAll checks passed')
process.exit(failures ? 1 : 0)
