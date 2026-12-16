// Test helpers: run the fake registry and this app in a temporary working directory.
import {spawn, spawnSync} from 'node:child_process'
import {mkdtemp, rm, symlink, writeFile} from 'node:fs/promises'
import {createServer} from 'node:net'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {fileURLToPath, pathToFileURL} from 'node:url'
import Database from 'better-sqlite3'

export const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const FAKE_WEB = ['--import', pathToFileURL(path.join(REPO, 'test', 'fake-web.mjs')).href]

function waitForExit(child) {
  return child.exitCode !== null ? Promise.resolve() : new Promise(resolve => child.once('exit', resolve))
}

export async function startFakeRegistry() {
  const child = spawn(process.execPath, [path.join(REPO, 'test', 'fake-registry.mjs'), '0'], {stdio: ['ignore', 'pipe', 'inherit']})
  const port = await new Promise((resolve, reject) => {
    child.once('exit', code => reject(new Error(`fake registry exited with ${code}`)))
    child.stdout.once('data', data => resolve(JSON.parse(data.toString().split('\n')[0]).port))
  })
  const url = `http://127.0.0.1:${port}`
  return {
    url,
    state: async () => (await fetch(`${url}/_state`)).json(),
    // sets the Entity Configuration that an entity serves; null removes it
    serve: async (identifier, jwt) => {
      const {host, pathname} = new URL(identifier)
      const page = `${host}${pathname.replace(/\/$/, '')}/.well-known/openid-federation`
      await fetch(`${url}/_web/${page}`, {method: 'PUT', body: jwt ?? ''})
    },
    // sets what any other https://*.example URL serves; null removes it
    servePage: (page, body) => fetch(page.replace('https://', `${url}/_web/`), {method: 'PUT', body: body ?? ''}),
    stop: async () => { child.kill(); await waitForExit(child) },
  }
}

export async function freePort() {
  const server = createServer()
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const {port} = server.address()
  await new Promise(resolve => server.close(resolve))
  return port
}

// A working directory like a deployment's: public/ (linked to the repo's), users.db, tenant-map.json
export async function makeWorkDir({tenantMap} = {}) {
  const dir = await mkdtemp(path.join(tmpdir(), 'trustregistry-ui-test-'))
  await symlink(path.join(REPO, 'public'), path.join(dir, 'public'), 'junction')
  if (tenantMap) await writeFile(path.join(dir, 'tenant-map.json'), JSON.stringify(tenantMap))
  return {dir, remove: () => rm(dir, {recursive: true, force: true})}
}

export function appEnv(dir, registryUrl, port) {
  return {
    ...process.env,
    API_URL: registryUrl,
    AUTH_URL: `${registryUrl}/token`,
    CLIENT_ID: 'test',
    CLIENT_SECRET: 'test',
    PUBLIC_URL: 'https://ta.example',
    DB_PATH: path.join(dir, 'test.db'),
    PORT: String(port),
    SESSION_SECRET: 'test',
    FAKE_WEB_URL: registryUrl,
  }
}

export function runScript(dir, env, script, args = []) {
  const result = spawnSync(process.execPath, [...FAKE_WEB, path.join(REPO, script), ...args], {cwd: dir, env, encoding: 'utf8'})
  return {code: result.status, output: result.stdout + result.stderr}
}

export function addUser(dir, env, username, password, {tenant, admin} = {}) {
  const args = ['--username', username, '--password', password]
  if (tenant) args.push('--tenant', tenant)
  if (admin) args.push('--admin')
  const {code, output} = runScript(dir, env, 'scripts/add-user.js', args)
  if (code !== 0) throw new Error(`add-user.js failed: ${output}`)
}

export async function startApp(dir, env) {
  const child = spawn(process.execPath, [...FAKE_WEB, path.join(REPO, 'index.js')], {cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe']})
  let output = ''
  child.stdout.on('data', data => { output += data })
  child.stderr.on('data', data => { output += data })
  const url = `http://127.0.0.1:${env.PORT}`
  const deadline = Date.now() + 15000
  for (;;) {
    if (child.exitCode !== null) throw new Error(`the app exited with ${child.exitCode}:\n${output}`)
    try {
      await fetch(`${url}/api/auth/me`)
      break
    } catch {
      if (Date.now() > deadline) throw new Error(`the app didn't start:\n${output}`)
      await new Promise(resolve => setTimeout(resolve, 100))
    }
  }
  return {
    url,
    output: () => output,
    stop: async () => { child.kill(); await waitForExit(child) },
  }
}

// A logged-in API user (keeps the session cookie)
export class Client {
  constructor(baseUrl) {
    this.baseUrl = baseUrl
    this.cookie = ''
  }

  async login(username, password) {
    const resp = await this.request('POST', '/api/auth/login', {username, password})
    if (resp.status !== 200) throw new Error(`login as ${username} failed: ${resp.status}`)
    return this
  }

  async request(method, urlPath, body) {
    const resp = await fetch(this.baseUrl + urlPath, {
      method,
      headers: {'Content-Type': 'application/json', ...(this.cookie && {Cookie: this.cookie})},
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    const setCookie = resp.headers.get('set-cookie')
    if (setCookie) this.cookie = setCookie.split(';')[0]
    const text = await resp.text()
    let json = null
    try { json = JSON.parse(text) } catch { json = text }
    return {status: resp.status, json}
  }

  get = urlPath => this.request('GET', urlPath)
  post = (urlPath, body) => this.request('POST', urlPath, body)
  put = (urlPath, body) => this.request('PUT', urlPath, body)
  delete = urlPath => this.request('DELETE', urlPath)
}

// Reads the app's database (read-only)
export function dbRows(dir, sql, ...params) {
  const db = new Database(path.join(dir, 'test.db'), {readonly: true, fileMustExist: true})
  try {
    return db.prepare(sql).all(...params)
  } finally {
    db.close()
  }
}
