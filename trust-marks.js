// Trust Marks (OpenID Federation 1.0, chapter 7): types the Trust Anchor issues, grants of
// a type to subordinates, and revocation. Admin users only.
//
// Uses the federation server's standard node administration API at /admin/v1
// (draft-kodden-oidfed-admin-00), which the SDK does not cover yet. The Trust Anchor (the
// root account) is the Trust Mark Issuer of every type created here: creating a type also
// lists the Trust Anchor under that type in trust_mark_issuers of its Entity Configuration.

import {Router} from 'express'

export function trustMarkRoutes(oidf, publicUrl) {
  const router = Router()

  router.get('/trust-mark-types', adminOnly, handle(async () => {
    const types = (await node(oidf, 'GET', '/trust-marks')).items || []
    const issuers = (await node(oidf, 'GET', '/configuration')).trust_mark_issuers || {}
    return types.map(type => ({...type, issuers: issuers[type.trust_mark_type] || []}))
  }))

  router.post('/trust-mark-types', adminOnly, handle(async req => {
    const type = req.body.trust_mark_type?.trim()
    if (!type || !URL.canParse(type)) throw badRequest('trust_mark_type must be a URL')
    const document = {trust_mark_type: type}
    const ref = req.body.ref?.trim()
    if (ref) document.ref = ref
    const lifetimeDays = Number(req.body.lifetimeDays)
    if (lifetimeDays > 0) document.lifetime = Math.round(lifetimeDays * 86400)
    const created = await node(oidf, 'POST', '/trust-marks', {body: document})
    await node(oidf, 'PATCH', '/configuration', {body: {trust_mark_issuers: {[type]: [publicUrl]}}})
    return created
  }))

  router.delete('/trust-mark-types', adminOnly, handle(async req => {
    const type = req.query.type
    await node(oidf, 'PATCH', '/configuration', {body: {trust_mark_issuers: {[type]: null}}})
    return node(oidf, 'DELETE', `/trust-marks/${encodeURIComponent(type)}`)
  }))

  // Entities a mark can be granted to: the Trust Anchor's subordinates.
  router.get('/trust-mark-subjects', adminOnly, handle(async () => {
    const subordinates = (await node(oidf, 'GET', '/subordinates')).items || []
    return subordinates.map(sub => ({
      entity_id: sub.entity_id,
      name: sub.metadata?.federation_entity?.display_name || sub.metadata?.federation_entity?.organization_name,
      status: sub.status,
    }))
  }))

  router.get('/trust-marks', adminOnly, handle(async () => {
    const marks = []
    for (const type of (await node(oidf, 'GET', '/trust-marks')).items || []) {
      const path = `/trust-marks/${encodeURIComponent(type.trust_mark_type)}/subjects`
      for (const grant of (await node(oidf, 'GET', path)).items || []) {
        let payload = null
        if (grant.status === 'active') {
          const token = await node(oidf, 'GET', `${path}/${encodeURIComponent(grant.entity_id)}/token`)
          payload = decodePayload(token)
        }
        marks.push({...grant, trust_mark_type: type.trust_mark_type, payload})
      }
    }
    return marks
  }))

  // Grant a type to a subject and return the signed mark. The server first checks that the
  // subject has a trust chain to the Trust Anchor. If the subject's Entity Configuration is
  // hosted on this registry, the mark is also added to its trust_marks; otherwise the
  // subject publishes the returned JWT in its own Entity Configuration.
  router.post('/trust-marks', adminOnly, handle(async req => {
    const sub = req.body.sub?.trim()
    const type = req.body.trust_mark_type?.trim()
    if (!sub || !type) throw badRequest('sub and trust_mark_type are required')
    const grant = {status: 'active'}
    const expDays = Number(req.body.expDays)
    if (expDays > 0) grant.lifetime = Math.round(expDays * 86400)
    const ref = req.body.ref?.trim()
    if (ref) grant.ref = ref

    const path = `/trust-marks/${encodeURIComponent(type)}/subjects/${encodeURIComponent(sub)}`
    await node(oidf, 'PUT', path, {body: grant})
    const jwt = await node(oidf, 'GET', `${path}/token`)
    const account = await hostedAccount(oidf, sub)
    if (account) await setHeldMark(oidf, account.username, type, jwt)
    return {jwt, payload: decodePayload(jwt), attachedTo: account?.username || null}
  }))

  // Revoke: the issuer's status endpoint answers "revoked" for the mark from now on. A
  // hosted subject also drops the mark from its trust_marks: the server checks every held
  // mark on each configuration change, so a revoked one would block all later changes.
  router.post('/trust-marks/revoke', adminOnly, handle(async req => {
    const {trust_mark_type: type, sub} = req.body
    if (!sub || !type) throw badRequest('sub and trust_mark_type are required')
    const path = `/trust-marks/${encodeURIComponent(type)}/subjects/${encodeURIComponent(sub)}/status`
    const grant = await node(oidf, 'PUT', path, {body: {status: 'revoked'}})
    const account = await hostedAccount(oidf, sub)
    if (account) await setHeldMark(oidf, account.username, type, null)
    return {...grant, detachedFrom: account?.username || null}
  }))

  return router
}

// The account whose Entity Configuration this registry hosts for entityId, if any.
async function hostedAccount(oidf, entityId) {
  const account = (await oidf.accounts()).find(acc => acc.identifier === entityId)
  return account && account.username !== 'root' ? account : null
}

// Put a mark of the given type in the account's trust_marks, replacing any earlier one, or
// remove that type's mark when jwt is null.
async function setHeldMark(oidf, username, type, jwt) {
  const configuration = await node(oidf, 'GET', '/configuration', {user: username})
  const held = configuration.trust_marks || []
  const trustMarks = held.filter(mark => mark.trust_mark_type !== type)
  if (jwt) trustMarks.push({trust_mark_type: type, trust_mark: jwt})
  else if (trustMarks.length === held.length) return
  await node(oidf, 'PATCH', '/configuration', {
    body: {trust_marks: trustMarks.length ? trustMarks : null},
    user: username,
  })
}

// A call to the node administration API. Writes to the configuration send its current
// ETag in If-Match, as the API requires.
async function node(oidf, method, path, {body, user} = {}) {
  const url = `${oidf.baseUrl}/admin/v1${path}`
  const headers = {Authorization: `Bearer ${oidf.apiKey}`}
  if (user) headers['X-Account-Username'] = user
  if (body) headers['Content-Type'] = method === 'PATCH' ? 'application/merge-patch+json' : 'application/json'
  if ((method === 'PUT' || method === 'PATCH') && path === '/configuration') {
    const current = await fetch(url, {headers: {Authorization: headers.Authorization, ...(user ? {'X-Account-Username': user} : {})}})
    const etag = current.headers.get('etag')
    if (etag) headers['If-Match'] = etag
  }
  const resp = await fetch(url, {method, headers, body: body ? JSON.stringify(body) : undefined})
  const text = await resp.text()
  let value = text
  if ((resp.headers.get('content-type') || '').includes('json') && text) value = JSON.parse(text)
  if (!resp.ok) {
    const message = value?.detail || value?.title || `HTTP ${resp.status}`
    throw Object.assign(new Error(`${method} ${path}: ${message}`), {status: resp.status >= 500 ? 502 : resp.status})
  }
  return value
}

function adminOnly(req, res, next) {
  if (!req.session?.isAdmin) return res.status(403).json({error: 'Forbidden'})
  next()
}

function handle(fn) {
  return async (req, res) => {
    try {
      res.json(await fn(req))
    } catch (e) {
      console.error(e.message)
      res.status(e.status || 500).json({error: e.message})
    }
  }
}

function badRequest(message) {
  return Object.assign(new Error(message), {status: 400})
}

function decodePayload(jwt) {
  try {
    return JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url'))
  } catch {
    return null
  }
}
