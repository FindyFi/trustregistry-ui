// In-memory stand-in for the Trust Registry admin API: only the endpoints this UI uses.
// Usage: node test/fake-registry.mjs [port]   (port 0 = any free port; prints {"port": n})
// POST /_fail-publish/<id> makes publishing that subordinate's statement fail once.
// PUT /_web/<host>/<path> sets what https://<host>/<path> serves; see fake-web.mjs. An empty body removes it.
// GET /_state returns the accounts and the subordinates' stored metadata and how often each statement was published.
import http from 'node:http'
import {makeKey, signEntityConfiguration} from './entity-configurations.mjs'

let nextId = 100
const id = () => String(nextId++)

const accounts = [{id: '1', username: 'root', identifier: 'https://ta.example'}]
const accountData = {root: {metadata: [], hints: [], keys: []}}
const subordinates = []            // {id, identifier}
const subData = {}                 // subordinate id -> {metadata: [], keys: []}
const published = {}               // subordinate id -> number of publishes
const statements = {}              // identifier -> the published Subordinate Statement
const taKey = makeKey('ta')
const web = new Map()             // host/path -> body, what the entities serve
const privateKeys = {}            // kid -> {publicJwk, privateJwk} of the keys the registry holds
const failPublish = new Set()      // subordinate ids whose next publish fails

// Subordinates as older versions of the UI left them: with a "roles" entry in the statement.
// 10 and 11 serve an Entity Configuration, the others nothing.
// The tests put subordinate 10 in tenant t1 with a tenant-map.json.
for (const [sid, host, roles] of [
  ['10', 'old', {issuer: 'openid_credential_issuer', as: 'oauth_authorization_server'}],
  ['11', 'old2', {verifier: 'openid_credential_verifier'}],
  ['12', 'old3', {rp: 'openid_relying_party'}],
  ['13', 'old4', {}],
]) {
  const identifier = `https://${host}.example`
  const key = makeKey('k' + sid)
  if (sid < '12') web.set(`${host}.example/.well-known/openid-federation`, signEntityConfiguration(identifier, key))
  subordinates.push({id: sid, identifier})
  subData[sid] = {
    metadata: [
      {id: id(), key: 'federation_entity', metadata: {display_name: host}},
      {id: id(), key: 'roles', metadata: roles},
    ],
    keys: [{id: id(), key: key.publicJwk}],
  }
  accounts.push({id: id(), username: host + 'acc', identifier})
  accountData[host + 'acc'] = {metadata: [], hints: [], keys: []}
}

function send(res, status, body) {
  // the admin SDK parses a response as JSON only when Content-Type is exactly application/json
  res.writeHead(status, {'Content-Type': 'application/json'})
  res.end(JSON.stringify(body))
}

const server = http.createServer(async (req, res) => {
  let raw = ''
  for await (const chunk of req) raw += chunk
  let body = null
  try { body = raw ? JSON.parse(raw) : null } catch { body = raw }
  const url = new URL(req.url, 'http://localhost')
  const path = url.pathname.split('/').filter(Boolean).map(decodeURIComponent)
  const user = req.headers['x-account-username'] || 'root'
  const acc = accountData[user]
  const m = req.method

  if (path[0] === 'token') return send(res, 200, {access_token: 'test-token', expires_in: 300})
  if (path[0] === '_state') return send(res, 200, {published, subData, accounts, accountData})
  if (path[0] === '_web') {
    const page = url.pathname.slice('/_web/'.length)
    if (m === 'PUT') {
      if (raw) web.set(page, raw)
      else web.delete(page)
      return send(res, 200, {ok: true})
    }
    // the registry's public server: the Entity Configurations it has published for its accounts
    const account = /^ta\.example\/([^/]+)\/\.well-known\/openid-federation$/.exec(page)?.[1]
    const body = page === 'ta.example/fetch' ? statements[url.searchParams.get('sub')]
      : account ? accountData[account]?.published : web.get(page)
    if (!body) return send(res, 404, {error: 'not found'})
    res.writeHead(200, {'Content-Type': 'application/entity-statement+jwt'})
    return res.end(body)
  }
  if (path[0] === '_fail-publish') { failPublish.add(path[1]); return send(res, 200, {ok: true}) }
  if (path[0] === 'accounts') {
    if (m === 'GET') return send(res, 200, {accounts})
    if (m === 'POST') {
      const a = {id: id(), username: body.username, identifier: body.identifier}
      accounts.push(a)
      accountData[a.username] = {metadata: [], hints: [], keys: []}
      return send(res, 200, a)
    }
    if (m === 'DELETE') {
      accounts.splice(accounts.findIndex(a => a.username === user), 1)
      delete accountData[user]
      return send(res, 200, {ok: true})
    }
  }
  if (!acc && ['keys', 'metadata', 'authority-hints', 'entity-statement'].includes(path[0])) return send(res, 404, {error: 'no such account'})
  if (path[0] === 'keys') {
    if (m === 'GET') return send(res, 200, {jwks: acc.keys})
    const pair = makeKey('r' + id())
    const k = {...pair.publicJwk, kmsKeyRef: body.kmsKeyRef}
    privateKeys[k.kid] = pair
    acc.keys.push(k)
    return send(res, 200, k)
  }
  if (path[0] === 'entity-statement' && m === 'POST') {
    const {identifier} = accounts.find(a => a.username === user)
    acc.published = signEntityConfiguration(identifier, privateKeys[body.kid], {
      keys: acc.keys.map(({kmsKeyRef, ...jwk}) => jwk),
      metadata: Object.fromEntries(acc.metadata.map(e => [e.key, e.metadata])),
      authority_hints: acc.hints.map(h => h.identifier),
    })
    res.writeHead(200, {'Content-Type': 'application/entity-statement+jwt'})
    return res.end(acc.published)
  }
  if (path[0] === 'metadata') {
    if (m === 'GET') return send(res, 200, {metadata: acc.metadata})
    if (m === 'POST') { const e = {id: id(), ...body}; acc.metadata.push(e); return send(res, 200, e) }
    if (m === 'DELETE') { acc.metadata = acc.metadata.filter(e => e.id !== path[1]); return send(res, 200, {ok: true}) }
  }
  if (path[0] === 'authority-hints') {
    if (m === 'GET') return send(res, 200, {authorityHints: acc.hints})
    if (m === 'POST') { const h = {id: id(), identifier: body.identifier}; acc.hints.push(h); return send(res, 200, h) }
    if (m === 'DELETE') { acc.hints = acc.hints.filter(h => h.id !== path[1]); return send(res, 200, {ok: true}) }
  }
  if (path[0] === 'subordinates') {
    if (path.length === 1 && m === 'GET') return send(res, 200, {subordinates})
    if (path.length === 1 && m === 'POST') {
      if (subordinates.some(s => s.identifier === body.identifier)) return send(res, 409, {error: 'exists'})
      const s = {id: id(), identifier: body.identifier}
      subordinates.push(s)
      subData[s.id] = {metadata: [], keys: []}
      return send(res, 200, s)
    }
    const sid = path[1]
    const d = subData[sid]
    if (!d) return send(res, 404, {error: 'no such subordinate'})
    if (path.length === 2 && m === 'DELETE') {
      subordinates.splice(subordinates.findIndex(s => s.id === sid), 1)
      delete subData[sid]
      return send(res, 200, {ok: true})
    }
    if (path[2] === 'metadata') {
      if (m === 'GET') return send(res, 200, {subordinateMetadata: d.metadata})
      if (m === 'POST') { const e = {id: id(), ...body}; d.metadata.push(e); return send(res, 200, e) }
      if (m === 'DELETE') { d.metadata = d.metadata.filter(e => e.id !== path[3]); return send(res, 200, {ok: true}) }
    }
    if (path[2] === 'keys') {
      if (m === 'GET') return send(res, 200, {jwks: d.keys})
      if (m === 'POST') { const e = {id: id(), key: body}; d.keys.push(e); return send(res, 200, e) }
      if (m === 'DELETE') { d.keys = d.keys.filter(e => e.id !== path[3]); return send(res, 200, {ok: true}) }
    }
    if (path[2] === 'statement') {
      if (m === 'POST' && failPublish.delete(sid)) return send(res, 500, {error: 'publishing failed'})
      const sub = subordinates.find(s => s.id === sid)
      if (m === 'POST') {
        published[sid] = (published[sid] || 0) + 1
        statements[sub.identifier] = signEntityConfiguration(sub.identifier, taKey, {
          iss: 'https://ta.example',
          keys: d.keys.map(e => e.key),
          metadata: Object.fromEntries(d.metadata.map(e => [e.key, e.metadata])),
        })
        return send(res, 200, 'jwt')
      }
      return send(res, 200, {sub: sub.identifier, metadata: Object.fromEntries(d.metadata.map(e => [e.key, e.metadata]))})
    }
  }
  send(res, 404, {error: `fake registry: ${m} ${url.pathname} is not implemented`})
})

server.listen(Number(process.argv[2] || 0), '127.0.0.1', () => {
  console.log(JSON.stringify({port: server.address().port}))
})
