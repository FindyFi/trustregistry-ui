import {randomUUID} from 'node:crypto';
import {readFile, writeFile} from 'node:fs/promises'
import express from 'express'
import session from 'express-session'
import bcrypt from 'bcryptjs'
import { Admin } from '@findyfi/trustregistry-admin'
import {db, initDb} from './db.js'
import {safeFetch, isHttpsUrl, UnsafeUrlError} from './lib/safe-fetch.js'

const apiUrl = process.env.API_URL
const publicUrl = process.env.PUBLIC_URL
const authUrl = process.env.AUTH_URL
const clientId = process.env.CLIENT_ID
const clientSecret = process.env.CLIENT_SECRET
const port = process.env.PORT || 3000

if (!apiUrl || !authUrl || !clientId || !clientSecret) {
  console.error('Missing one of the required environment variables: API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET')
  process.exit(1)
}

const sessionSecret = process.env.SESSION_SECRET || (() => {
  console.warn('SESSION_SECRET not set — using random secret; sessions will not survive restarts')
  return randomUUID()
})()

const oidf = new Admin(apiUrl)
const apiKey = await oidf.authenticate(authUrl, clientId, clientSecret)
await initDb()

const app = express();
app.use(express.json())
app.use(express.static('public'))
app.use(session({
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {httpOnly: true, sameSite: 'strict'},
}))

// --- Auth routes (no login required) ---

app.post('/api/auth/login', async (req, res) => {
  const {password} = req.body
  const username = req.body.username?.trim()
  if (!username || !password) {
    return res.status(400).json({error: 'username and password are required'})
  }
  try {
    const user = await db('users').where({username}).first()
    if (!user || !await bcrypt.compare(password, user.password_hash)) {
      return res.status(401).json({error: 'Invalid username or password'})
    }
    req.session.regenerate(err => {
      if (err) return res.status(500).json({error: 'Session error'})
      req.session.userId = user.id
      req.session.username = user.username
      req.session.tenantUsername = user.tenant_username
      req.session.isAdmin = user.is_admin
      res.json({username: user.username, tenantUsername: user.tenant_username, isAdmin: user.is_admin})
    })
  } catch (e) {
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
})

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => res.json({ok: true}))
})

app.get('/api/auth/me', (req, res) => {
  if (!req.session?.userId) return res.status(401).json({error: 'Unauthorized'})
  res.json({
    username: req.session.username,
    tenantUsername: req.session.tenantUsername,
    isAdmin: req.session.isAdmin,
  })
})

// --- Auth middleware — all routes below require a valid session ---

app.use((req, res, next) => {
  if (!req.session?.userId) return res.status(401).json({error: 'Unauthorized'})
  next()
})

function requireAdmin(req, res, next) {
  if (!req.session.isAdmin) return res.status(403).json({error: 'Forbidden'})
  next()
}

// Admins may access every subordinate; tenant users only those mapped to their tenant.
async function canAccessSubordinate(req, subId) {
  if (req.session.isAdmin) return true
  const tenantMap = await readTenantMap()
  return tenantMap[subId] === req.session.tenantUsername
}

async function findSubordinate(predicate) {
  const subs = await oidf.getSubordinates()
  return subs.find(predicate) || null
}

const findSubordinateById = id => findSubordinate(sub => String(sub.id) === String(id))
const findSubordinateByIdentifier = identifier => findSubordinate(sub => sub.identifier === identifier)

// Tenant accounts (and root) are shared infrastructure, not per-subordinate accounts:
// they must not be wiped or deleted as a side effect of subordinate operations.
async function isTenantAccount(username) {
  if (username === 'root') return true
  const tenantMap = await readTenantMap()
  if (Object.values(tenantMap).includes(username)) return true
  return !!await db('users').where({tenant_username: username}).first()
}

// --- User management (admin only) ---

app.get('/api/users', async (req, res) => {
  if (!req.session.isAdmin) return res.status(403).json({error: 'Forbidden'})
  try {
    const users = await db('users').select('id', 'username', 'tenant_username', 'is_admin', 'created_at')
    res.json(users)
  } catch (e) {
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
})

app.post('/api/users', async (req, res) => {
  if (!req.session.isAdmin) return res.status(403).json({error: 'Forbidden'})
  const {password, is_admin} = req.body
  const username = req.body.username?.trim()
  const tenant_username = req.body.tenant_username?.trim()
  if (!username || !password) return res.status(400).json({error: 'username and password are required'})
  if (!is_admin && !tenant_username) return res.status(400).json({error: 'tenant_username is required for non-admin users'})
  try {
    const password_hash = await bcrypt.hash(password, 10)
    // returning() is needed on Postgres, where insert() otherwise resolves to a driver result object
    const [row] = await db('users')
      .insert({username, password_hash, tenant_username: is_admin ? null : tenant_username, is_admin: !!is_admin})
      .returning('id')
    const id = row?.id ?? row
    res.status(201).json({id, username, tenant_username, is_admin: !!is_admin})
  } catch (e) {
    // better-sqlite3 reports SQLITE_CONSTRAINT_UNIQUE; Postgres reports 23505
    if (e.code?.startsWith('SQLITE_CONSTRAINT') || e.code === '23505') {
      return res.status(409).json({error: `User "${username}" already exists`})
    }
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
})

app.delete('/api/users/:id', async (req, res) => {
  if (!req.session.isAdmin) return res.status(403).json({error: 'Forbidden'})
  try {
    const deleted = await db('users').where({id: req.params.id}).delete()
    if (!deleted) return res.status(404).json({error: 'User not found'})
    res.json({ok: true})
  } catch (e) {
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
})

app.get('/api/accounts', requireAdmin, async (req, res) => {
  try {
    const accs = await oidf.accounts()
    res.json(accs)
  } catch (e) {
    console.error(e)
    res.status(500).json(e)
  }
})

app.get('/api/tenants', requireAdmin, async (req, res) => {
  try {
    const accounts = await oidf.accounts()
    for (const acc of accounts) {
      const metadata = await oidf.getMetadata(acc.username)
      const fedEntity = metadata.find(m => m.key === 'federation_entity')
      acc.name = fedEntity?.metadata?.display_name || fedEntity?.metadata?.organization_name || fedEntity?.identifier
    }
    res.json(accounts)
  } catch (e) {
    console.error(e)
    res.status(500).json(e)
  }
})

app.get('/api/configuration/:id', async (req, res) => {
  const subId = req.params.id
  try {
    if (!req.session.isAdmin) {
      const sub = await findSubordinateByIdentifier(subId)
      if (!sub || !await canAccessSubordinate(req, sub.id)) {
        return res.status(403).json({error: 'Forbidden'})
      }
    }
    const acc = await getAccountByIdentifier(oidf, subId)
    if (!acc) {
      res.status(404).json({error: `Account with identifier ${subId} not found`})
      return
    }
    if (acc.username === 'root') { acc.username = null}
    let key = null
    const keys = await oidf.getKeys(acc.username)
    // console.log(JSON.stringify(keys, null, 1))
    for (const k of keys) {
      if (k.kmsKeyRef && k.kid && k.use == 'sig' && k.alg == 'ES256') {
        key = k
        break
      }
    }
    if (!key) {
      key = await oidf.createKey(randomUUID(), 'ES256', acc.username)
      // console.log(JSON.stringify(key, null, 1))
      // console.log('New key:', key)
    }
    // const config = await oidf.getEntityConfiguration(subId)
    const config = await oidf.getEntityConfiguration(acc.username)
    // console.log('Entity configuration:', JSON.stringify(config, null, 1))
    const result = await oidf.publishEntityConfiguration(key.kmsKeyRef, key.kid, false, acc.username)
    // console.log('Published entity configuration:', result)
    res.header('Content-Type', 'application/entity-statement+jwt')
    res.send(result)
  } catch (e) {
    console.error(e)
    res.status(500).json(e)
  }
})

app.get('/api/subordinates', async (req, res) => {
  try {
    const tenantMap = await readTenantMap()
    const tenant = req.session.isAdmin ? (req.query.tenant || null) : req.session.tenantUsername
    let results = await oidf.getSubordinates()
    if (tenant) {
      results = results.filter(sub => tenantMap[sub.id] === tenant)
    }
    for (const sub of results) {
      const metadata = await oidf.getSubordinateMetadata(sub.id)
      sub.metadata = {}
      for (const entry of metadata) {
        sub.metadata[entry.key] = entry.metadata
      }
      const jwks = await oidf.getSubordinateJWKS(sub.id)
      // console.log('JWKS for subordinate', sub.id, JSON.stringify(jwks, null, 1))
      sub.jwks = []
      for (const entry of jwks) {
        sub.jwks.push(entry.key)
      }
      sub.tenant = tenantMap[sub.id] || null
    }
    res.json(results)
  } catch (e) {
    console.error(e)
    res.status(500).json(e)
  }
})

app.get('/api/subordinates/:id', async (req, res) => {
  try {
    if (!await canAccessSubordinate(req, req.params.id)) return res.status(403).json({error: 'Forbidden'})
    res.json(await oidf.getSubordinateStatement(req.params.id))
  } catch (e) {
    console.error(e)
    res.status(500).json(e)
  }
})

app.post('/api/subordinates', async (req, res) => {
  try {
    const json = req.body
    // console.log('adding a subordinate', JSON.stringify(json, null, 1))
    const results = {}

    const identifier = json.identifier?.trim()
    if (!isHttpsUrl(identifier)) {
      return res.status(400).json({error: 'identifier must be an https URL'})
    }
    const name = json.metadata?.federation_entity?.display_name
    if (!name) {
      return res.status(400).json({error: 'metadata.federation_entity.display_name is required'})
    }
    const keyError = jwksError(json.jwks)
    if (keyError) return res.status(400).json({error: keyError})

    // Re-adding an identifier wipes its account's metadata and hints, so only its owner may do it
    const existingSub = await findSubordinateByIdentifier(identifier)
    if (existingSub && !await canAccessSubordinate(req, existingSub.id)) {
      return res.status(403).json({error: 'Forbidden'})
    }

    let acc = await getAccountByIdentifier(oidf, identifier)
    if (acc && !existingSub && !req.session.isAdmin && await isTenantAccount(acc.username)) {
      return res.status(403).json({error: 'Forbidden'})
    }
/*
    if (acc && acc.username == name) {
      results['Existing account'] = acc
      results['Deleted authority hints'] = await deleteAuthorityHints(oidf, acc.username, null)
      results['Deleted entity metadata'] = await deleteMetadata(oidf, acc.username, null)
    }
    else if (acc) {
      results[`Deleted existing account with different name ${acc.username}`] = await oidf.deleteAccount(acc.username)
      acc = null
    }
*/
    if (acc) {
      results['Existing account'] = acc
      results['Deleted authority hints'] = await deleteAuthorityHints(oidf, acc.username, null)
      results['Deleted entity metadata'] = await deleteMetadata(oidf, acc.username, null)
    }
    if (!acc) {
      acc = await oidf.createAccount(randomUUID().replace(/-/g, ''), identifier)
      results['New account'] = acc
    }

    if (!json.jwks?.length) {
      json.jwks = await registryKeys(acc.username, results)
    }

    const hint = await oidf.addAuthorityHint(publicUrl, acc.username)
    results['Added authority hint'] = hint

    const sub = await oidf.addSubordinate(identifier)
    results['New subordinate'] = sub
    const tenant = req.session.isAdmin ? json.tenant : req.session.tenantUsername
    if (tenant) {
      const tenantMap = await readTenantMap()
      tenantMap[sub.id] = tenant
      await writeTenantMap(tenantMap)
    }
    if (json.roles) {
      results['Added subordinate roles'] = await addRoles(oidf, sub.id, json.roles)
    }
    const addResp = await addMetadata(oidf, json.metadata, acc.username, sub.id)
    results['New account metadata'] = JSON.stringify(addResp, null, 1)
    results[`Subordinate key sets:`] = await addSubordinateJWKS(oidf, sub.id, json.jwks)
    results['Published subordinate metadata'] = await oidf.publishSubordinateStatement(sub.id)
    res.json(results)
  } catch (e) {
    console.error(e)
    res.status(500).json(e)
  }
})

app.put('/api/subordinates/:id', async (req, res) => {
  try {
    let subId = req.params.id
    const json = req.body
    // console.log(`modifying the subordinate ${subId}`, JSON.stringify(json, null, 1))
    const results = {}
    json.identifier = json.identifier?.trim()
    const existing = await findSubordinateById(subId)
    if (!existing) return res.status(404).json({error: `Subordinate ${subId} not found`})
    if (!await canAccessSubordinate(req, subId)) return res.status(403).json({error: 'Forbidden'})
    if (!isHttpsUrl(json.identifier)) {
      return res.status(400).json({error: 'identifier must be an https URL'})
    }
    const keyError = jwksError(json.jwks)
    if (keyError) return res.status(400).json({error: keyError})
    if (json.identifier !== existing.identifier && !req.session.isAdmin) {
      // Changing the identifier must not let a tenant user take over another entity's account
      const other = await findSubordinateByIdentifier(json.identifier)
      const otherAcc = await getAccountByIdentifier(oidf, json.identifier)
      if ((other && !await canAccessSubordinate(req, other.id)) ||
          (otherAcc && !other && await isTenantAccount(otherAcc.username))) {
        return res.status(403).json({error: 'Forbidden'})
      }
    }
    let acc = await getAccountByIdentifier(oidf, json.identifier)
    console.log('Existing account for identifier', json.identifier, acc)
    if (!acc) {
/*
      // identifier has been changed, so we need to delete the old account and create a new one
      const name = json.name || json.metadata?.federation_entity?.organization_name
      if (!name) {
        throw new Error('name is required in the request body to create a new account')
      }
      results['Deleted old account'] = await oidf.deleteAccount(name)
      acc = await oidf.createAccount(name, json.identifier)
*/
      acc = await oidf.createAccount(randomUUID().replace(/-/g, ''), json.identifier)
      results['Created new account'] = acc
      const sub = await oidf.addSubordinate(json.identifier)
      results['New subordinate'] = sub
      const oldSubId = subId
      subId = sub.id
      // console.log(acc)
      results['Created new account'] = acc
      const tenantMap = await readTenantMap()
      if (tenantMap[oldSubId]) {
        tenantMap[subId] = tenantMap[oldSubId]
        delete tenantMap[oldSubId]
        await writeTenantMap(tenantMap)
      }
    }
    // else if (subId != acc.id) {
    //   subId = acc.id
    // }
    results['Deleted entity metadata'] = await deleteMetadata(oidf, acc.username, subId)
    // results['Deleted subordinate JWKS'] = await oidf.deleteSubordinateJWKS(subId)
    // Same rule as POST: publish the submitted keys (for a self-hosted entity, the jwks of its
    // Entity Configuration); only an entity without keys gets the registry-hosted ones.
    const keys = json.jwks?.length ? json.jwks : await registryKeys(acc.username, results)
    results['Deleted subordinate JWKS'] = await deleteSubordinateKeySets(oidf, subId)
    results['Subordinate key sets'] = await addSubordinateJWKS(oidf, subId, keys)

    if (json.roles) {
      results['Added roles'] = await addRoles(oidf, subId, json.roles)
    }
    const addResp = await addMetadata(oidf, json.metadata, acc.username, subId)
    results['New account metadata'] = JSON.stringify(addResp, null, 1)
    const existingHints = await oidf.getAuthorityHints(acc.username)
    for (const hint of existingHints) {
      results['Deleted existing authority hint'] = await oidf.deleteAuthorityHint(hint.id, acc.username)
    }
    results['Added authority hint'] = await oidf.addAuthorityHint(publicUrl, acc.username)
    results['Published subordinate metadata'] = await oidf.publishSubordinateStatement(subId)
    res.json(results)
  } catch (e) {
    console.error(e)
    res.status(500).json(e)
  }
})

app.delete('/api/subordinates/:id', async (req, res) => {
  console.log('DELETING', req.params.id)
  try {
    const results = {}
    const sub = await findSubordinateById(req.params.id)
    if (!sub) return res.status(404).json({error: `Subordinate ${req.params.id} not found`})
    if (!await canAccessSubordinate(req, sub.id)) return res.status(403).json({error: 'Forbidden'})
    // The route takes the subordinate id; its account is keyed by the identifier URL
    const acc = await getAccountByIdentifier(oidf, sub.identifier)
    if (acc && await isTenantAccount(acc.username)) {
      results['Kept tenant account'] = acc.username
    }
    else if (acc) {
      results['Deleted authority hints'] = await deleteAuthorityHints(oidf, acc.username, null)
      results['Deleted entity metadata'] = await deleteMetadata(oidf, acc.username, null)
      results['Deleted account'] = await oidf.deleteAccount(acc.username)
    }
    else {
      console.warn(`No account found for identifier ${sub.identifier}`)
    }
    results['Deleted subordinate'] = await oidf.deleteSubordinate(req.params.id)
    const tenantMap = await readTenantMap()
    delete tenantMap[req.params.id]
    await writeTenantMap(tenantMap)
    res.json(results)
  } catch (e) {
    console.error(e)
    res.status(500).json(e)
  }
})

app.get('/api/proxy/:uri', async (req, res) => {
  try {
    const resp = await safeFetch(req.params.uri)
    if (!resp.ok) {
      return res.status(502).json({error: `${req.params.uri} returned ${resp.status}`})
    }
    // Never relay upstream content as HTML on this origin
    res.set('X-Content-Type-Options', 'nosniff')
    if (resp.headers.get('Content-Type')?.includes('json')) {
      res.json(await resp.json())
    }
    else {
      res.type('text/plain').send(await resp.text())
    }
  } catch (e) {
    if (e instanceof UnsafeUrlError) return res.status(400).json({error: e.message})
    console.error(e)
    res.status(502).json({error: `Could not fetch ${req.params.uri}`})
  }
})

app.get('/api/getMetadata/:metadataKey/:identifier', async (req, res) => {
  // console.log(req.params)
  try {
    const {identifier, metadataKey} = req.params
    if (!isHttpsUrl(identifier)) {
      return res.status(400).json({error: 'identifier must be an https URL'})
    }

    let actorMetadata
    // first, try the "modern" .well-known location
    const url1 = new URL(identifier)
    const path1 = `/.well-known/${metadataKey}${url1.pathname}`
    url1.pathname = path1
    actorMetadata = url1.toString()
    // console.log('Fetching metadata from', actorMetadata)
    let resp = await safeFetch(actorMetadata, {headers: {'Accept': 'application/json'}})
    if (resp.status == 404) {
      // if not found, try the legacy location
      const url2 = new URL(identifier)
      const path2 = `${url2.pathname.replace(/\/$/, '')}/.well-known/${metadataKey}`
      url2.pathname = path2
      actorMetadata = url2.toString()
      // console.log('Fetching metadata from', actorMetadata)
      resp = await safeFetch(actorMetadata, {headers: {'Accept': 'application/json'}})
    }
    if (resp.ok) {
      try {
        const metadata = await resp.json()
        res.json(metadata)
        return
      }
      catch (e) {
        console.warn('Error parsing JSON', e, req.params)
      }
    }
    console.warn(resp.status, actorMetadata)
    res.status(404).json({error: `Could not get ${actorMetadata}`})
  } catch (e) {
    if (e instanceof UnsafeUrlError) return res.status(400).json({error: e.message})
    console.error(e)
    res.status(500).json(e)
  }
})

app.listen(port, () =>
  console.log(`Server running at port ${port}`),
)

async function getAccountByIdentifier(oidf, identifier) {
  const accounts = await oidf.accounts()
  for (const acc of accounts) {
    if (acc.identifier == identifier) {
      return acc
    }
  }
  return null
}

// Keys the registry holds for an account it publishes the Entity Configuration for;
// creates one if there are none yet.
async function registryKeys(username, results) {
  const keys = await oidf.getKeys(username)
  if (keys?.length) return keys
  const key = await oidf.createKey(randomUUID(), 'ES256', username)
  results['New key'] = key
  return [key]
}

const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']

// Returns an error message, or null if jwks is absent or a list of public JWKs.
function jwksError(jwks) {
  if (jwks === undefined || jwks === null) return null
  if (!Array.isArray(jwks)) return 'jwks must be an array of JWKs'
  for (const key of jwks) {
    if (typeof key !== 'object' || key === null || typeof key.kty !== 'string') {
      return 'every key in jwks must be a JWK with a kty'
    }
    if (PRIVATE_JWK_MEMBERS.some(m => m in key)) {
      return `key ${key.kid || ''} contains private key material; only public keys may be published`
    }
  }
  return null
}

function defaultAlg(key) {
  if (key.kty === 'RSA') return 'RS256'
  if (key.kty === 'OKP') return 'EdDSA'
  return {'P-384': 'ES384', 'P-521': 'ES512'}[key.crv] || 'ES256'
}

async function addSubordinateJWKS(oidf, subId, jwks) {
  const results = {}
  for (const key of jwks) {
    // the federation server requires alg on every key
    key.alg = key.alg || defaultAlg(key)
    // console.log('Adding key to subordinate JWKS', subId, JSON.stringify(key, null, 1))
    const jwks = await oidf.addSubordinateJWKS(subId, key)
    results[`New subordinate JWKS:`] = jwks
  }
  return results
}

async function addRoles(oidf, subId, roles) {
  let entry = {
    key: 'roles',
    metadata: roles
  }
  return await oidf.addSubordinateMetadata(subId, entry)
 }

async function addPolicy(oidf) {
  let entry = {
    key: 'metadata_policy',
    policy: {
      "openid_credential_issuer": {
        "credential_configurations_supported": {
          "credential_signing_alg_values_supported": {
            "default": ["ES256"]
          }
        }
      }
    }
  }
  return await oidf.createMetadataPolicy(entry)
}

function trimStrings(value) {
  if (typeof value === 'string') return value.trim()
  if (Array.isArray(value)) return value.map(trimStrings)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, trimStrings(v)]))
  }
  return value
}

async function addMetadata(oidf, metadata, name, subId) {
  const results = {}
  for (const key in metadata) {
    const entry = {
      key: key,
      metadata: trimStrings(metadata[key])
    }
    results[key] = await oidf.createMetadata(entry, name)
    if (subId) {
      results[`Sub ${key}`] = await oidf.addSubordinateMetadata(subId, entry)
    }
  }
  return results
}

async function deleteMetadata(oidf, name, subId=null) {
  const results = {}
  const metadata = await oidf.getMetadata(name)
  for (const md of metadata) {
    results[md.key] = await oidf.deleteMetadataEntry(md.id, name)
  }
  if (subId) {
    const subMetadata = await oidf.getSubordinateMetadata(subId)
    for (const md of subMetadata) {
      results[`Sub ${md.key}`] = await oidf.deleteSubordinateMetadataEntry(subId, md.id)
    }
  }
  return results
}

async function deleteAuthorityHints(oidf, name, subId=null) {
  const results = {}
  const hints = await oidf.getAuthorityHints(name)
  for (const hint of hints) {
    results[hint.id] = await oidf.deleteAuthorityHint(hint.id, name)
  }
  return results
}

async function addMetadataPolicy(oidf, metadataPolicy) {
  const results = {}
  for (const key in metadata) {
    const entry = {
      key: key,
      policy: metadataPolicy[key]
    }
    const mp = await oidf.addMetadataPolicy(entry)
    results[key] = mp
  }
  return results
}

async function deleteMetadataPolicy(oidf) {
  const results = {}
  const metadataPolicy = await oidf.getMetadataPolicy()
  for (const md of metadataPolicy) {
    results[md.key] = await oidf.deleteMetadataPolicyEntry(md.id)
  }
  return results
}

async function deleteSubordinateKeySets(oidf, subId) {
  const results = {}
  const keys = await oidf.getSubordinateJWKS(subId)
  for (const key of keys) {
    results[key.id] = await oidf.deleteSubordinateJWKS(subId, key.id)
  }
  return results
}

async function readTenantMap() {
  try {
    return JSON.parse(await readFile('tenant-map.json', 'utf8'))
  } catch {
    return {}
  }
}

async function writeTenantMap(map) {
  await writeFile('tenant-map.json', JSON.stringify(map, null, 2))
}
