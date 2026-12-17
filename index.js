import {randomUUID} from 'node:crypto';
import express from 'express'
import session from 'express-session'
import {ConnectSessionKnexStore} from 'connect-session-knex'
import rateLimit from 'express-rate-limit'
import bcrypt from 'bcryptjs'
import {Admin} from '@findyfi/trustregistry-admin'
import {db, initDb} from './db.js'
import {fetchEntityConfiguration, fetchPublished, parseEntityConfiguration, sameContent, shareKey} from './lib/entity-configuration.js'
import {isHttpsUrl, UnsafeUrlError} from './lib/safe-fetch.js'
import {splitMetadata} from './lib/statement-metadata.js'
import {chainProblems, checkSubordinate, readEntityConfiguration} from './lib/subordinate-checks.js'
import {fetchWellKnown, metadataDifferences} from './lib/well-known.js'
import {
  allSubordinateInfo, subordinateInfo, subordinateTenant, subordinateTenants, updateSubordinateInfo,
  deleteSubordinateInfo, parseEntityTypes, entityTypesFromRoles,
} from './lib/subordinate-info.js'

const apiUrl = process.env.API_URL
const publicUrl = process.env.PUBLIC_URL
const authUrl = process.env.AUTH_URL
const clientId = process.env.CLIENT_ID
const clientSecret = process.env.CLIENT_SECRET
const port = process.env.PORT || 3000

if (!apiUrl || !publicUrl || !authUrl || !clientId || !clientSecret) {
  console.error('Missing one of the required environment variables: API_URL, PUBLIC_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET')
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

const oidf = new Admin(apiUrl)
// Not fatal: the auth server may be down only temporarily, and each request retries if needed
await oidf.authenticate(authUrl, clientId, clientSecret).catch(e => console.error(e))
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

// Downloads the Entity Configuration that the registry has published for an entity it signs for.
// Saving the subordinate is what publishes a new one.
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
    const published = await fetchPublished(publicUrl, accountName(acc))
    if (!published) {
      return res.status(404).json({error: `The registry has not published an Entity Configuration for ${subId}`})
    }
    res.header('Content-Type', 'application/entity-statement+jwt')
    res.send(published)
  } catch (e) {
    serverError(res, e)
  }
})

app.get('/api/subordinates', async (req, res) => {
  try {
    const info = await allSubordinateInfo()
    const infoOf = sub => info.get(String(sub.id)) || {tenant: null, entityTypes: null, checks: null}
    const tenant = req.session.isAdmin ? (req.query.tenant || null) : req.session.tenantUsername
    let results = await oidf.getSubordinates()
    const accounts = await oidf.accounts()
    if (tenant) {
      results = results.filter(sub => infoOf(sub).tenant === tenant)
    }
    for (const sub of results) {
      const metadata = await oidf.getSubordinateMetadata(sub.id)
      sub.metadata = metadataObject(metadata)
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
      sub.checks = infoOf(sub).checks
      const acc = accounts.find(a => a.identifier === sub.identifier)
      sub.registry_signed = await isRegistrySigned(acc, sub.jwks)
      // metadata is what saving takes: for an entity the registry signs for, everything in its Entity
      // Configuration, otherwise what our statement asserts. left_out is what older versions
      // copied into the statement, which saving removes.
      const {asserted, leftOut} = splitMetadata(sub.metadata)
      sub.left_out = leftOut
      sub.metadata = sub.registry_signed ? metadataObject(await oidf.getMetadata(accountName(acc))) : asserted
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

// For an entity whose Entity Configuration the registry signs: whether the entity serves the latest one
app.get('/api/subordinates/:id/entity-configuration', async (req, res) => {
  try {
    if (!await canAccessSubordinate(req, req.params.id)) return res.status(403).json({error: 'Forbidden'})
    const sub = await findSubordinateById(req.params.id)
    if (!sub) return res.status(404).json({error: `Subordinate ${req.params.id} not found`})
    const acc = await getAccountByIdentifier(oidf, sub.identifier)
    if (!await isRegistrySigned(acc, await subordinateKeys(sub.id))) return res.json({registry_signed: false})
    const jwt = await fetchPublished(publicUrl, accountName(acc))
    if (!jwt) return res.json({registry_signed: true, published: false, installed: false})
    const published = parseEntityConfiguration(jwt, sub.identifier)
    const served = await fetchEntityConfiguration(sub.identifier)
    const problem = served.missing || served.invalid || null
    const installed = !problem && !published.invalid && sameContent(published.payload, served.payload)
    res.json({registry_signed: true, published: true, installed, problem})
  } catch (e) {
    if (e instanceof UnsafeUrlError) return res.status(400).json({error: e.message})
    serverError(res, e)
  }
})

// Checks a subordinate's Trust Chain and what our statement asserts about it, and keeps the result for
// the list. scripts/check-subordinates.js does the same for all of them.
app.post('/api/subordinates/:id/check', async (req, res) => {
  try {
    if (!await canAccessSubordinate(req, req.params.id)) return res.status(403).json({error: 'Forbidden'})
    const sub = await findSubordinateById(req.params.id)
    if (!sub) return res.status(404).json({error: `Subordinate ${req.params.id} not found`})
    const acc = await getAccountByIdentifier(oidf, sub.identifier)
    const findings = await checkSubordinate(sub.identifier, {
      trustAnchor: publicUrl,
      registryKeys: acc ? await oidf.getKeys(accountName(acc)) : [],
      accountName: acc && accountName(acc),
      entityTypes: (await subordinateInfo(sub.id)).entityTypes,
    })
    const checks = {checked_at: new Date().toISOString(), findings}
    await updateSubordinateInfo(sub.id, {checks})
    res.json(checks)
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

    const acc = await getAccountByIdentifier(oidf, identifier)
    const signer = await chooseSigner(req, identifier, acc, json.entity_configuration)
    if (signer.error) return res.status(signer.status).json({error: signer.error, code: signer.code})

    let keys, account
    if (signer.registry) {
      account = acc || await oidf.createAccount(randomUUID().replace(/-/g, ''), identifier)
      results[acc ? 'Existing account' : 'New account'] = account
      keys = await registryKeys(accountName(account), results)
    } else {
      // the entity signs its own Entity Configuration: no account, only its keys in our statement
      keys = json.jwks?.length ? json.jwks : signer.keys
      const ownKeyError = jwksError(keys)
      if (ownKeyError) return res.status(422).json({error: ownKeyError})
      if (refuseBrokenChain(req, res, chainProblems(signer.config, keys, publicUrl))) return
    }
    const signingKey = account ? await registrySigningKey(account, keys) : null

    const sub = await oidf.addSubordinate(identifier)
    results['New subordinate'] = sub
    const tenant = req.session.isAdmin ? tenantName(json.tenant) : req.session.tenantUsername
    await updateSubordinateInfo(sub.id, {tenant, entityTypes: types.entityTypes ?? null})
    results['Tenant'] = tenant
    results['Entity types'] = types.entityTypes ?? null
    const {asserted, leftOut} = splitMetadata(json.metadata)
    results['New subordinate metadata'] = await addSubordinateMetadata(oidf, asserted, sub.id)
    results['Not put in the statement'] = leftOut
    results[`Subordinate key sets:`] = await addSubordinateJWKS(oidf, sub.id, keys)
    if (account) results['Published entity configuration'] = await updateEntityConfiguration(account, json.metadata, signingKey)
    results['Published subordinate metadata'] = await oidf.publishSubordinateStatement(sub.id)
    res.json(results)
  } catch (e) {
    if (e instanceof UnsafeUrlError) return res.status(400).json({error: e.message})
    serverError(res, e)
  }
})

app.put('/api/subordinates/:id', async (req, res) => {
  try {
    const subId = req.params.id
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
    if (json.identifier !== existing.identifier) {
      return res.status(400).json({error: 'The identifier can\'t be changed. Add the new identifier as a subordinate and delete the old one.'})
    }
    // Publish the submitted keys; without any, keep the current ones
    const oldKeys = await subordinateKeys(subId)
    const keys = json.jwks?.length ? json.jwks : oldKeys
    if (!keys.length) return res.status(400).json({error: 'jwks must have at least one key'})
    const acc = await getAccountByIdentifier(oidf, existing.identifier)
    const registrySigned = await isRegistrySigned(acc, keys)
    if (!req.session.isAdmin && (registrySigned || await isRegistrySigned(acc, oldKeys))) {
      return res.status(403).json({error: 'The registry signs this entity\'s Entity Configuration, so only administrators can change it'})
    }
    // The entity may not serve a registry-signed one yet, or an outdated one that saving replaces
    const problems = chainProblems(await readEntityConfiguration(existing.identifier), keys, publicUrl)
      .filter(({code}) => !registrySigned || code === 'signing_key_missing')
    if (refuseBrokenChain(req, res, problems)) return
    // chosen before anything is deleted, since it fails if there is no usable key
    const signingKey = registrySigned ? await registrySigningKey(acc, keys) : null
    await updateSubordinateInfo(subId, {checks: null}) // the latest check is of the old statement
    results['Deleted subordinate metadata'] = await deleteSubordinateMetadata(oidf, subId)
    results['Deleted subordinate JWKS'] = await deleteSubordinateKeySets(oidf, subId)
    results['Subordinate key sets'] = await addSubordinateJWKS(oidf, subId, keys)

    // the subordinate's metadata was all deleted above, including any old "roles" entry
    if (types.entityTypes) {
      await updateSubordinateInfo(subId, {entityTypes: types.entityTypes})
      results['Entity types'] = types.entityTypes
    }
    const {asserted, leftOut} = splitMetadata(json.metadata)
    results['New subordinate metadata'] = await addSubordinateMetadata(oidf, asserted, subId)
    results['Not put in the statement'] = leftOut
    if (registrySigned) {
      results['Published entity configuration'] = await updateEntityConfiguration(acc, json.metadata, signingKey)
    }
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
      results['Deleted authority hints'] = await deleteAuthorityHints(oidf, acc.username)
      results['Deleted entity metadata'] = await deleteMetadata(oidf, acc.username)
      results['Deleted account'] = await oidf.deleteAccount(acc.username)
    }
    results['Deleted subordinate'] = await oidf.deleteSubordinate(req.params.id)
    await deleteSubordinateInfo(sub.id)
    res.json(results)
  } catch (e) {
    serverError(res, e)
  }
})

// What the form needs to know about an entity that is being added: its keys, and the metadata to start
// from, i.e. what our statement would assert or, if the registry signs for it, all of it
app.get('/api/entity-configuration/:identifier', async (req, res) => {
  try {
    const {identifier} = req.params
    if (!isHttpsUrl(identifier)) return res.status(400).json({error: 'identifier must be an https URL'})
    const config = await fetchEntityConfiguration(identifier)
    const problem = config.missing || config.invalid
    if (problem) return res.json({found: false, problem})
    const registrySigned = await isRegistrySigned(await getAccountByIdentifier(oidf, identifier), [config.signer])
    const metadata = config.payload.metadata || {}
    res.json({
      found: true,
      registry_signed: registrySigned,
      jwks: config.payload.jwks.keys,
      entity_types: Object.keys(metadata).filter(type => type !== 'federation_entity'),
      metadata: registrySigned ? metadata : splitMetadata(metadata).asserted,
    })
  } catch (e) {
    if (e instanceof UnsafeUrlError) return res.status(400).json({error: e.message})
    serverError(res, e)
  }
})

// The metadata an entity serves at .well-known, for the Entity Configuration that the registry signs for it
app.get('/api/well-known/:entityType/:identifier', async (req, res) => {
  try {
    const {entityType, identifier} = req.params
    if (!isHttpsUrl(identifier)) return res.status(400).json({error: 'identifier must be an https URL'})
    const metadata = await fetchWellKnown(identifier, entityType)
    if (!metadata) return res.status(404).json({error: `${identifier} serves no ${entityType} metadata`})
    res.json(metadata)
  } catch (e) {
    if (e instanceof UnsafeUrlError) return res.status(400).json({error: e.message})
    serverError(res, e)
  }
})

// Compares the metadata an entity serves at .well-known with its own Entity Configuration.
// Only tells the differences: nothing is copied into our statement.
app.get('/api/check-metadata/:entityType/:identifier', async (req, res) => {
  try {
    const {entityType, identifier} = req.params
    if (!isHttpsUrl(identifier)) return res.status(400).json({error: 'identifier must be an https URL'})
    const config = await fetchEntityConfiguration(identifier)
    const problem = config.missing || config.invalid
    if (problem) return res.json({problem})
    const metadata = config.payload.metadata || {}
    const own = Object.hasOwn(metadata, entityType) ? metadata[entityType] : null
    const wellKnown = await fetchWellKnown(identifier, entityType)
    res.json({
      in_entity_configuration: !!own,
      at_well_known: !!wellKnown,
      differences: own && wellKnown ? metadataDifferences(own, wellKnown) : [],
    })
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

// The username to use in requests about an account; the root account is the default
const accountName = acc => acc.username === 'root' ? null : acc.username

// The keys in a subordinate's statement
async function subordinateKeys(subId) {
  return (await oidf.getSubordinateJWKS(subId)).map(entry => entry.key)
}

// Whether the registry signs the Entity Configuration of the entity with these keys in its
// statement, i.e. holds one of them in the entity's account. An account alone doesn't tell:
// older versions created one for every subordinate.
async function isRegistrySigned(acc, keys) {
  return !!acc && shareKey(await oidf.getKeys(accountName(acc)), keys)
}

// Decides who signs the Entity Configuration of an entity that is being added (design note, 5.10).
// choice is the administrator's answer when that isn't clear: "create" has the registry sign one,
// "own" trusts the entity's own key although the registry has keys for it too.
// Returns {registry: true}, {keys, config} (the entity's own), or {status, error, code}.
async function chooseSigner(req, identifier, acc, choice) {
  const adminOnly = {status: 403, error: 'Only administrators can have the registry sign an Entity Configuration'}
  if (choice === 'create' && !req.session.isAdmin) return adminOnly
  const config = await fetchEntityConfiguration(identifier)
  if (config.invalid) {
    return {status: 422, error: `The Entity Configuration of ${identifier} is not valid: ${config.invalid}.`}
  }
  if (config.missing) {
    if (choice === 'create') return {registry: true}
    return {
      status: 422,
      code: 'no_entity_configuration',
      error: `No Entity Configuration was found: ${config.missing}. Check the identifier.`,
    }
  }
  const registryJwks = acc ? await oidf.getKeys(accountName(acc)) : []
  if (shareKey(registryJwks, [config.signer])) return req.session.isAdmin ? {registry: true} : adminOnly
  if (registryJwks.length && !(choice === 'own' && req.session.isAdmin)) {
    return {
      status: 409,
      code: 'signed_by_other_key',
      error: `The registry has keys for ${identifier} (${registryJwks.map(key => key.kid).join(', ')}), ` +
        `but its Entity Configuration is signed by another key (${config.signer.kid}). It may have started signing for itself.`,
    }
  }
  return {keys: config.payload.jwks.keys, config}
}

// Refuses to publish a statement whose Trust Chain wouldn't work. An administrator can still do it with
// ignore_checks, for example to remove a compromised key before the entity has replaced it.
// Returns whether it sent a response.
function refuseBrokenChain(req, res, problems) {
  if (!problems.length || (req.session.isAdmin && req.body.ignore_checks === true)) return false
  const reasons = problems.map(({message, detail}) => `${message}${detail ? ` (${detail})` : ''}.`).join(' ')
  const who = req.session.isAdmin ? '' : ' Only an administrator can save it anyway.'
  res.status(422).json({error: `The Trust Chain would not work. ${reasons}${who}`, code: 'broken_chain', problems})
  return true
}

// The registry's key to sign an entity's Entity Configuration with. It must be one of keys, those in
// the entity's Subordinate Statement.
async function registrySigningKey(acc, keys) {
  const username = accountName(acc)
  const candidates = (await oidf.getKeys(username))
    .filter(key => key.kmsKeyRef && key.kid && key.use === 'sig' && key.alg === 'ES256' && shareKey([key], keys))
  // keep using the same key as long as it is in the statement
  const published = await fetchPublished(publicUrl, username)
  const currentKid = published ? parseEntityConfiguration(published, acc.identifier).header?.kid : null
  const key = candidates.find(candidate => candidate.kid === currentKid) || candidates[0]
  if (!key) throw new Error('The registry has no signing key for this entity that is in its Subordinate Statement')
  return key
}

// Replaces the metadata of an account whose Entity Configuration the registry signs, and publishes a new one
async function updateEntityConfiguration(acc, metadata, key) {
  const username = accountName(acc)
  await deleteMetadata(oidf, username)
  await addMetadata(oidf, metadata, username)
  await deleteAuthorityHints(oidf, username)
  await oidf.addAuthorityHint(publicUrl, username)
  return oidf.publishEntityConfiguration(key.kmsKeyRef, key.kid, false, username)
}

// Keys the registry holds for an account; creates one if there are none yet.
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

// Metadata as the registry returns it, [{key, metadata}], as {key: metadata}
const metadataObject = entries => Object.fromEntries(entries.map(entry => [entry.key, entry.metadata]))

const metadataEntries = metadata =>
  Object.entries(metadata || {}).map(([key, value]) => ({key, metadata: trimStrings(value)}))

// Account metadata is published in the Entity Configuration that the registry signs
async function addMetadata(oidf, metadata, name) {
  const results = {}
  for (const entry of metadataEntries(metadata)) {
    results[entry.key] = await oidf.createMetadata(entry, name)
  }
  return results
}

// Subordinate metadata is published in the Subordinate Statement
async function addSubordinateMetadata(oidf, metadata, subId) {
  const results = {}
  for (const entry of metadataEntries(metadata)) {
    results[entry.key] = await oidf.addSubordinateMetadata(subId, entry)
  }
  return results
}

async function deleteMetadata(oidf, name) {
  const results = {}
  for (const md of await oidf.getMetadata(name)) {
    results[md.key] = await oidf.deleteMetadataEntry(md.id, name)
  }
  return results
}

async function deleteSubordinateMetadata(oidf, subId) {
  const results = {}
  for (const md of await oidf.getSubordinateMetadata(subId)) {
    results[md.key] = await oidf.deleteSubordinateMetadataEntry(subId, md.id)
  }
  return results
}

async function deleteAuthorityHints(oidf, name) {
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
