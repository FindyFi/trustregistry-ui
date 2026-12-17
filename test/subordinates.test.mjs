// Subordinates' tenants and entity types in the database, against the fake registry.
import assert from 'node:assert/strict'
import {existsSync} from 'node:fs'
import {readFile, readdir, writeFile} from 'node:fs/promises'
import path from 'node:path'
import {after, before, describe, it} from 'node:test'
import {makeKey, signEntityConfiguration} from './entity-configurations.mjs'
import {Client, addUser, appEnv, dbRows, freePort, makeWorkDir, runScript, startApp, startFakeRegistry} from './helpers.mjs'

const subordinatesRow = (dir, id) =>
  dbRows(dir, 'select tenant, entity_types from subordinates where subordinate_id = ?', String(id))[0]
const entityTypes = (dir, id) => JSON.parse(subordinatesRow(dir, id)?.entity_types ?? 'null')
const subMetadataKeys = async (registry, id) => (await registry.state()).subData[id].metadata.map(e => e.key)
const subordinate = input => ({jwks: [], ...input, metadata: {federation_entity: {display_name: 'Test'}, ...input.metadata}})

describe('subordinates table', () => {
  let registry, work, env, app, admin, tonttu, other
  let newId, legacyId

  before(async () => {
    registry = await startFakeRegistry()
    // "99" has a blank tenant, which the import skips
    work = await makeWorkDir({tenantMap: {10: 't1', 99: '  '}})
    env = appEnv(work.dir, registry.url, await freePort())
    addUser(work.dir, env, 'admin', 'adminpass1', {admin: true})
    addUser(work.dir, env, 'tonttu', 'testpass1', {tenant: 't1'})
    addUser(work.dir, env, 'other', 'testpass2', {tenant: 't2'})
    for (const identifier of ['https://new.example', 'https://legacy.example']) {
      await registry.serve(identifier, signEntityConfiguration(identifier, makeKey('own')))
    }
    app = await startApp(work.dir, env)
    admin = await new Client(app.url).login('admin', 'adminpass1')
    tonttu = await new Client(app.url).login('tonttu', 'testpass1')
    other = await new Client(app.url).login('other', 'testpass2')
  })

  after(async () => {
    await app?.stop()
    await registry?.stop()
    await work?.remove()
  })

  it('imports tenant-map.json once and renames it', () => {
    assert.equal(existsSync(path.join(work.dir, 'tenant-map.json')), false)
    assert.equal(existsSync(path.join(work.dir, 'tenant-map.json.imported')), true)
    assert.deepEqual(dbRows(work.dir, 'select subordinate_id, tenant from subordinates'), [{subordinate_id: '10', tenant: 't1'}])
  })

  it('shows the entity types of old "roles" entries, and hides the entries', async () => {
    const {json: list} = await admin.get('/api/subordinates')
    const byId = Object.fromEntries(list.map(sub => [sub.id, sub]))
    assert.deepEqual(byId[10].entity_types, ['openid_credential_issuer', 'oauth_authorization_server'])
    assert.equal(byId[10].tenant, 't1')
    assert.deepEqual(byId[11].entity_types, ['openid_credential_verifier'])
    assert.equal(byId[11].tenant, null)
    assert.ok(list.every(sub => !('roles' in sub.metadata)))
  })

  it('limits tenant users to their tenant', async () => {
    assert.deepEqual((await tonttu.get('/api/subordinates')).json.map(sub => sub.id), ['10'])
    assert.deepEqual((await other.get('/api/subordinates')).json, [])
    assert.equal((await other.get('/api/subordinates/10')).status, 403)
    assert.deepEqual((await admin.get('/api/subordinates?tenant=t1')).json.map(sub => sub.id), ['10'])
    assert.deepEqual((await admin.get('/api/tenants')).json.map(t => t.username).sort(), ['t1', 't2'])
  })

  it('saves the entity types of an edit, keeps the tenant and removes "roles" from the statement', async () => {
    const resp = await tonttu.put('/api/subordinates/10', subordinate({identifier: 'https://old.example', entity_types: ['openid_credential_issuer']}))
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    assert.deepEqual(entityTypes(work.dir, 10), ['openid_credential_issuer'])
    assert.equal(subordinatesRow(work.dir, 10).tenant, 't1')
    assert.ok(!(await subMetadataKeys(registry, '10')).includes('roles'))
  })

  it('keeps the old roles when an edit has no entity_types, and never publishes metadata.roles', async () => {
    const resp = await admin.put('/api/subordinates/11', subordinate({
      identifier: 'https://old2.example',
      metadata: {roles: {x: 'openid_provider'}},
    }))
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    assert.deepEqual(entityTypes(work.dir, 11), ['openid_credential_verifier'])
    assert.ok(!(await subMetadataKeys(registry, '11')).includes('roles'))
    assert.equal(subordinatesRow(work.dir, 11).tenant, null)
  })

  it('saves the tenant and normalized entity types of a new subordinate', async () => {
    const resp = await admin.post('/api/subordinates', subordinate({
      identifier: 'https://new.example',
      tenant: 't2',
      entity_types: ['openid_provider', 'openid_provider', ' oauth_client '],
      metadata: {roles: {a: 'b'}},
    }))
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    newId = resp.json['New subordinate'].id
    assert.deepEqual(subordinatesRow(work.dir, newId), {tenant: 't2', entity_types: '["openid_provider","oauth_client"]'})
    assert.deepEqual(await subMetadataKeys(registry, newId), ['federation_entity'])
    assert.deepEqual((await other.get('/api/subordinates')).json.map(sub => sub.id), [newId])
  })

  it('rejects invalid entity types before changing anything', async () => {
    for (const entity_types of [['Bad Type'], 'openid_provider']) {
      const resp = await admin.post('/api/subordinates', subordinate({identifier: 'https://bad.example', entity_types}))
      assert.equal(resp.status, 400, JSON.stringify(resp.json))
    }
    const {json: list} = await admin.get('/api/subordinates')
    assert.ok(!list.some(sub => sub.identifier === 'https://bad.example'))
  })

  it('accepts "roles" from a page loaded before this version', async () => {
    const resp = await tonttu.post('/api/subordinates', subordinate({
      identifier: 'https://legacy.example',
      roles: {issuer: 'openid_credential_issuer'},
    }))
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    legacyId = resp.json['New subordinate'].id
    assert.deepEqual(subordinatesRow(work.dir, legacyId), {tenant: 't1', entity_types: '["openid_credential_issuer"]'})
  })

  it('lets an administrator clear the tenant and the entity types', async () => {
    const resp = await admin.put(`/api/subordinates/${newId}`, subordinate({identifier: 'https://new.example', tenant: '', entity_types: []}))
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    assert.deepEqual(subordinatesRow(work.dir, newId), {tenant: null, entity_types: '[]'})
  })

  it("doesn't change an identifier", async () => {
    const resp = await tonttu.put(`/api/subordinates/${legacyId}`, subordinate({identifier: 'https://legacy2.example', entity_types: ['oauth_resource']}))
    assert.equal(resp.status, 400, JSON.stringify(resp.json))
    assert.deepEqual(subordinatesRow(work.dir, legacyId), {tenant: 't1', entity_types: '["openid_credential_issuer"]'})
  })

  it('deletes the info with the subordinate', async () => {
    assert.equal((await admin.delete(`/api/subordinates/${newId}`)).status, 200)
    assert.equal(subordinatesRow(work.dir, newId), undefined)
  })

  it('migrates the remaining "roles" entries with scripts/migrate-roles.js', async () => {
    const backups = async () => (await readdir(work.dir)).filter(name => name.startsWith('roles-backup-'))
    const dry = runScript(work.dir, env, 'scripts/migrate-roles.js')
    assert.equal(dry.code, 0, dry.output)
    assert.match(dry.output, /^12 https:\/\/old3\.example/m)
    assert.doesNotMatch(dry.output, /^1[01] /m)
    assert.match(dry.output, /^13 https:\/\/old4\.example/m)
    assert.match(dry.output, /leave the entity types unrecorded/)
    assert.match(dry.output, /2 subordinate\(s\) to migrate/)
    assert.deepEqual(await backups(), [], 'the dry run saves no backup')
    assert.ok((await subMetadataKeys(registry, '12')).includes('roles'), 'the dry run must not change anything')

    // publishing the first one fails: the script stops, says so and leaves the rest alone
    await fetch(`${registry.url}/_fail-publish/12`, {method: 'POST'})
    const failed = runScript(work.dir, env, 'scripts/migrate-roles.js', ['--apply'])
    assert.equal(failed.code, 1, failed.output)
    assert.match(failed.output, /Stopped at https:\/\/old3\.example/)
    assert.ok((await subMetadataKeys(registry, '13')).includes('roles'))
    const [backupFile] = await backups()
    const backup = JSON.parse(await readFile(path.join(work.dir, backupFile), 'utf8'))
    assert.deepEqual(backup.map(sub => sub.id), ['12', '13'])
    assert.deepEqual(backup[0].metadata.find(m => m.key === 'roles').metadata, {rp: 'openid_relying_party'})
    assert.equal(backup[0].jwks[0].key.kid, 'k12')

    // the recovery the script tells about: saving in the UI republishes
    const {json: list} = await admin.get('/api/subordinates')
    const sub12 = list.find(sub => sub.id === '12')
    assert.equal((await admin.put('/api/subordinates/12', sub12)).json.code, 'broken_chain', 'it serves no Entity Configuration')
    assert.equal((await admin.put('/api/subordinates/12', {...sub12, ignore_checks: true})).status, 200)

    const apply = runScript(work.dir, env, 'scripts/migrate-roles.js', ['--apply'])
    assert.equal(apply.code, 0, apply.output)
    assert.equal(entityTypes(work.dir, 13), null, 'an empty roles entry records nothing')
    assert.ok(!(await subMetadataKeys(registry, '13')).includes('roles'))
    assert.equal((await registry.state()).published['13'], 1)
    assert.deepEqual(entityTypes(work.dir, 12), ['openid_relying_party'])
    assert.ok(!(await subMetadataKeys(registry, '12')).includes('roles'))
    assert.equal((await registry.state()).published['12'], 1)

    const again = runScript(work.dir, env, 'scripts/migrate-roles.js', ['--apply'])
    assert.match(again.output, /No subordinate has a roles entry/)
  })

  it('keeps the data across a restart without importing the tenant map again', async () => {
    await app.stop()
    const firstOutput = app.output()
    await writeFile(path.join(work.dir, 'tenant-map.json.imported'), JSON.stringify({12: 't9'}))
    app = await startApp(work.dir, env)
    admin = await new Client(app.url).login('admin', 'adminpass1')
    const byId = Object.fromEntries((await admin.get('/api/subordinates')).json.map(sub => [sub.id, sub]))
    assert.equal(byId[10].tenant, 't1')
    assert.equal(byId[12].tenant, null)
    assert.deepEqual(byId[12].entity_types, ['openid_relying_party'])
    assert.doesNotMatch(firstOutput + app.output(), /error/i)
  })
})
