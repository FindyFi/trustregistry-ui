import {randomUUID} from 'node:crypto';
import express from 'express'
import session from 'express-session'
import {ConnectSessionKnexStore} from 'connect-session-knex'
import rateLimit from 'express-rate-limit'
import bcrypt from 'bcryptjs'
import {db, initDb} from './db.js'
import {AdminClient} from './lib/admin-client.js'
import {safeFetch, isHttpsUrl, UnsafeUrlError} from './lib/safe-fetch.js'
import {
  allSubordinateInfo, subordinateInfo, subordinateTenant, subordinateTenants, updateSubordinateInfo,
  moveSubordinateInfo, deleteSubordinateInfo, parseEntityTypes, entityTypesFromRoles,
} from './lib/subordinate-info.js'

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

const sessionMaxAgeHours = Number(process.env.SESSION_MAX_AGE_HOURS) || 8

// Which proxies may set X-Forwarded-For/-Proto. Default: a reverse proxy on the same host (nginx).
function parseTrustProxy(value = 'loopback') {
  if (value === 'true' || value === 'false') return value === 'true'
  if (/^\d+$/.test(value)) return Number(value)
  return value
}

const oidf = new AdminClient(apiUrl, {authUrl, clientId, clientSecret})
// Not fatal: the auth server may be down only temporarily, and each request retries if needed
await oidf.authenticate().catch(e => console.error(e))
await initDb()

const app = express();
app.disable('x-powered-by') // don't advertise the framework in every response
app.set('trust proxy', parseTrustProxy(process.env.TRUST_PROXY))
app.use(express.json())
app.use(express.static('public'))
app.use(session({
  // sessions live in the users database, so they survive restarts and don't grow memory unbounded
  store: new ConnectSessionKnexStore({knex: db, tableName: 'sessions'}),
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  rolling: true, // maxAge counts from the last request, i.e. it is an idle timeout
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: 'auto', // Secure whenever the request came over https (directly or via a trusted proxy)
    maxAge: sessionMaxAgeHours * 60 * 60 * 1000,
  },
}))

// --- Auth routes (no login required) ---

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  skipSuccessfulRequests: true, // only failed attempts count
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {error: 'Too many failed login attempts. Try again in 15 minutes.'},
})

// Compared against when the username does not exist, so that response time doesn't reveal it
const dummyPasswordHash = bcrypt.hashSync(randomUUID(), 10)

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  const {password} = req.body
  const username = req.body.username?.trim()
  if (!username || !password) {
    return res.status(400).json({error: 'username and password are required'})
  }
  try {
    const user = await db('users').where({username}).first()
    const passwordOk = await bcrypt.compare(password, user?.password_hash ?? dummyPasswordHash)
    if (!user || !passwordOk) {
      return res.status(401).json({error: 'Invalid username or password'})
    }
    req.session.regenerate(err => {
      if (err) return res.status(500).json({error: 'Session error'})
      req.session.userId = user.id
      setSessionUser(req.session, user)
      res.json(sessionUser(req.session))
    })
  } catch (e) {
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
})

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => res.clearCookie('connect.sid').json({ok: true}))
})

function setSessionUser(sess, user) {
  sess.username = user.username
  sess.tenantUsername = user.tenant_username
  sess.isAdmin = !!user.is_admin
}

function sessionUser(sess) {
  return {username: sess.username, tenantUsername: sess.tenantUsername, isAdmin: sess.isAdmin}
}

// Re-reads the user on every request, so deleting a user or changing their role or
// tenant takes effect immediately instead of when their session expires.
async function requireUser(req, res, next) {
  if (!req.session?.userId) return res.status(401).json({error: 'Unauthorized'})
  try {
    const user = await db('users').where({id: req.session.userId}).first()
    if (!user) {
      return req.session.destroy(() => res.status(401).json({error: 'Unauthorized'}))
    }
    setSessionUser(req.session, user)
    next()
  } catch (e) {
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
}

app.get('/api/auth/me', requireUser, (req, res) => {
  res.json(sessionUser(req.session))
})

// --- Auth middleware — all routes below require a valid session ---

app.use(requireUser)

// Logs the error and tells the client what failed, instead of an empty {} (an Error serializes to {})
function serverError(res, e) {
  console.error(e)
  res.status(500).json({error: e?.message || 'Internal server error'})
}

function requireAdmin(req, res, next) {
  if (!req.session.isAdmin) return res.status(403).json({error: 'Forbidden'})
  next()
}

// Admins may access every subordinate; tenant users only those mapped to their tenant.
async function canAccessSubordinate(req, subId) {
  if (req.session.isAdmin) return true
  return !!req.session.tenantUsername && await subordinateTenant(subId) === req.session.tenantUsername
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
  if ((await subordinateTenants()).includes(username)) return true
  return !!await db('users').where({tenant_username: username}).first()
}

// --- User management (admin only) ---

const MIN_PASSWORD_LENGTH = 8

const userColumns = ['id', 'username', 'tenant_username', 'is_admin', 'created_at']
const publicUser = user => ({...user, is_admin: !!user.is_admin})

function passwordError(password) {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    return `password must be at least ${MIN_PASSWORD_LENGTH} characters`
  }
  return null
}

const isUniqueViolation = e => e.code?.startsWith('SQLITE_CONSTRAINT') || e.code === '23505'

app.get('/api/users', requireAdmin, async (req, res) => {
  try {
    const users = await db('users').select(userColumns).orderBy('username')
    res.json(users.map(publicUser))
  } catch (e) {
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
})

app.post('/api/users', requireAdmin, async (req, res) => {
  const {password, is_admin} = req.body
  const username = req.body.username?.trim()
  const tenant_username = req.body.tenant_username?.trim()
  if (!username || !password) return res.status(400).json({error: 'username and password are required'})
  if (passwordError(password)) return res.status(400).json({error: passwordError(password)})
  if (!is_admin && !tenant_username) return res.status(400).json({error: 'tenant_username is required for non-admin users'})
  try {
    const password_hash = await bcrypt.hash(password, 10)
    // returning() is needed on Postgres, where insert() otherwise resolves to a driver result object
    const [row] = await db('users')
      .insert({username, password_hash, tenant_username: is_admin ? null : tenant_username, is_admin: !!is_admin})
      .returning('id')
    const id = row?.id ?? row
    res.status(201).json({id, username, tenant_username: is_admin ? null : tenant_username, is_admin: !!is_admin})
  } catch (e) {
    // better-sqlite3 reports SQLITE_CONSTRAINT_UNIQUE; Postgres reports 23505
    if (isUniqueViolation(e)) {
      return res.status(409).json({error: `User "${username}" already exists`})
    }
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
})

// Change a user's tenant, administrator rights or password. Fields left out are kept.
app.patch('/api/users/:id', requireAdmin, async (req, res) => {
  try {
    const user = await db('users').where({id: req.params.id}).first()
    if (!user) return res.status(404).json({error: 'User not found'})
    const isSelf = String(user.id) === String(req.session.userId)
    const changes = {}

    const isAdmin = 'is_admin' in req.body ? !!req.body.is_admin : !!user.is_admin
    if (isSelf && !isAdmin) {
      return res.status(400).json({error: 'You cannot remove your own administrator rights'})
    }
    const tenant = 'tenant_username' in req.body ? req.body.tenant_username?.trim() || null : user.tenant_username
    if (!isAdmin && !tenant) {
      return res.status(400).json({error: 'tenant_username is required for non-admin users'})
    }
    changes.is_admin = isAdmin
    changes.tenant_username = isAdmin ? null : tenant

    if (req.body.password) {
      if (passwordError(req.body.password)) return res.status(400).json({error: passwordError(req.body.password)})
      changes.password_hash = await bcrypt.hash(req.body.password, 10)
    }
    await db('users').where({id: user.id}).update(changes)
    // the changed user's open sessions pick this up on their next request (see requireUser)
    res.json(publicUser(await db('users').where({id: user.id}).first(userColumns)))
  } catch (e) {
    console.error(e)
    res.status(500).json({error: 'Internal server error'})
  }
})

app.delete('/api/users/:id', requireAdmin, async (req, res) => {
  if (String(req.params.id) === String(req.session.userId)) {
    return res.status(400).json({error: 'You cannot delete your own user'})
  }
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
    serverError(res, e)
  }
})

// Only accounts actually used as tenants: assigned to a user or to a subordinate.
// Most registry accounts are not tenants (subordinates' own accounts, configurations the registry
// publishes for other entities); /api/accounts lists them all.
app.get('/api/tenants', requireAdmin, async (req, res) => {
  try {
    const userTenants = await db('users').whereNotNull('tenant_username').distinct().pluck('tenant_username')
    const tenantNames = [...new Set([...await subordinateTenants(), ...userTenants])]
    const accounts = await oidf.accounts()
    const tenants = await Promise.all(tenantNames.map(async username => {
      const acc = accounts.find(a => a.username === username)
      // a tenant name with no registry account still filters subordinates, so keep it listed
      if (!acc) return {username, name: username, identifier: null}
      const metadata = await oidf.getMetadata(acc.username === 'root' ? null : acc.username)
      const fedEntity = metadata.find(m => m.key === 'federation_entity')
      return {...acc, name: fedEntity?.metadata?.display_name || fedEntity?.metadata?.organization_name || acc.identifier}
    }))
    res.json(tenants)
  } catch (e) {
    serverError(res, e)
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
    serverError(res, e)
  }
})

app.get('/api/subordinates', async (req, res) => {
  try {
    const info = await allSubordinateInfo()
    const infoOf = sub => info.get(String(sub.id)) || {tenant: null, entityTypes: null}
    const tenant = req.session.isAdmin ? (req.query.tenant || null) : req.session.tenantUsername
    let results = await oidf.getSubordinates()
    if (tenant) {
      results = results.filter(sub => infoOf(sub).tenant === tenant)
    }
    for (const sub of results) {
      const metadata = await oidf.getSubordinateMetadata(sub.id)
      sub.metadata = {}
      for (const entry of metadata) {
        sub.metadata[entry.key] = entry.metadata
      }
      // "roles" is where older versions recorded the entity types, in the published statement;
      // it is used until the subordinate is saved again or scripts/migrate-roles.js has run
      const {roles, ...ownMetadata} = sub.metadata
      sub.metadata = ownMetadata
      sub.entity_types = infoOf(sub).entityTypes ?? entityTypesFromRoles(roles) ?? []
      const jwks = await oidf.getSubordinateJWKS(sub.id)
      // console.log('JWKS for subordinate', sub.id, JSON.stringify(jwks, null, 1))
      sub.jwks = []
      for (const entry of jwks) {
        sub.jwks.push(entry.key)
      }
      sub.tenant = infoOf(sub).tenant
    }
    res.json(results)
  } catch (e) {
    serverError(res, e)
  }
})

app.get('/api/subordinates/:id', async (req, res) => {
  try {
    if (!await canAccessSubordinate(req, req.params.id)) return res.status(403).json({error: 'Forbidden'})
    res.json(await oidf.getSubordinateStatement(req.params.id))
  } catch (e) {
    serverError(res, e)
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
    const types = requestEntityTypes(json)
    if (types.error) return res.status(400).json({error: types.error})
    compactFederationEntity(json.metadata)

    // An existing subordinate is changed with PUT (the edit form), never added again: adding it again
    // would delete its account's metadata and authority hints before the registry refuses the duplicate.
    const existingSub = await findSubordinateByIdentifier(identifier)
    if (existingSub) {
      if (!await canAccessSubordinate(req, existingSub.id)) return res.status(403).json({error: 'Forbidden'})
      const where = req.session.isAdmin ? ', for example to move it to another tenant' : ''
      return res.status(409).json({error: `${identifier} is already a subordinate. Use Edit to change it${where}.`})
    }

    let acc = await getAccountByIdentifier(oidf, identifier)
    if (acc && !req.session.isAdmin && await isTenantAccount(acc.username)) {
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
    const tenant = req.session.isAdmin ? tenantName(json.tenant) : req.session.tenantUsername
    await updateSubordinateInfo(sub.id, {tenant, entityTypes: types.entityTypes ?? null})
    results['Tenant'] = tenant
    results['Entity types'] = types.entityTypes ?? null
    const addResp = await addMetadata(oidf, json.metadata, acc.username, sub.id)
    results['New account metadata'] = JSON.stringify(addResp, null, 1)
    results[`Subordinate key sets:`] = await addSubordinateJWKS(oidf, sub.id, json.jwks)
    results['Published subordinate metadata'] = await oidf.publishSubordinateStatement(sub.id)
    res.json(results)
  } catch (e) {
    serverError(res, e)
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
    const types = requestEntityTypes(json)
    if (types.error) return res.status(400).json({error: types.error})
    if (!types.entityTypes && (await subordinateInfo(subId)).entityTypes == null) {
      // the old "roles" entry is deleted with the rest of the metadata below: keep what it recorded
      const roles = (await oidf.getSubordinateMetadata(subId)).find(m => m.key === 'roles')
      if (roles) types.entityTypes = entityTypesFromRoles(roles.metadata)
    }
    compactFederationEntity(json.metadata)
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
      await moveSubordinateInfo(oldSubId, subId)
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

    // the subordinate's metadata was all deleted above, including any old "roles" entry
    if (types.entityTypes) {
      await updateSubordinateInfo(subId, {entityTypes: types.entityTypes})
      results['Entity types'] = types.entityTypes
    }
    const addResp = await addMetadata(oidf, json.metadata, acc.username, subId)
    results['New account metadata'] = JSON.stringify(addResp, null, 1)
    const existingHints = await oidf.getAuthorityHints(acc.username)
    for (const hint of existingHints) {
      results['Deleted existing authority hint'] = await oidf.deleteAuthorityHint(hint.id, acc.username)
    }
    results['Added authority hint'] = await oidf.addAuthorityHint(publicUrl, acc.username)
    if (req.session.isAdmin && 'tenant' in json) {
      // admins can move a subordinate to another tenant; an empty value removes it from any tenant
      const tenant = tenantName(json.tenant)
      await updateSubordinateInfo(subId, {tenant})
      results['Tenant'] = tenant
    }
    results['Published subordinate metadata'] = await oidf.publishSubordinateStatement(subId)
    res.json(results)
  } catch (e) {
    serverError(res, e)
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
    await deleteSubordinateInfo(sub.id)
    res.json(results)
  } catch (e) {
    serverError(res, e)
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
    serverError(res, e)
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

// Drops empty strings and empty lists from federation_entity, so that e.g. logo_uri: ""
// or keywords: [""] from blank form fields are never published.
function compactFederationEntity(metadata) {
  const entity = metadata?.federation_entity
  if (!entity || typeof entity !== 'object') return
  for (const [key, value] of Object.entries(entity)) {
    // whitespace-only counts as blank: addMetadata trims strings before publishing
    const blank = v => v === null || (typeof v === 'string' && v.trim() === '')
    const compacted = Array.isArray(value) ? value.filter(v => !blank(v)) : value
    if (blank(compacted) || (Array.isArray(compacted) && !compacted.length)) delete entity[key]
    else entity[key] = compacted
  }
}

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

const tenantName = value => typeof value === 'string' ? value.trim() || null : null

// The entity types a subordinate request sets: {entityTypes}, {error}, or {} to keep the recorded ones.
// They are this UI's own record of which metadata to fetch and check, kept in its database and never
// published, so any "roles" entry in the submitted metadata is dropped.
function requestEntityTypes(json) {
  if (json.metadata && typeof json.metadata === 'object') delete json.metadata.roles
  if ('entity_types' in json) return parseEntityTypes(json.entity_types)
  // a page loaded before this version sends {"roles": {"issuer": "openid_credential_issuer", ...}}
  if (json.roles && typeof json.roles === 'object') return {entityTypes: entityTypesFromRoles(json.roles) ?? []}
  return {}
}
