// Who signs a subordinate's Entity Configuration: the entity itself, or the registry for it
// (docs/design/subordinate-statements.md, 5.10).
import assert from 'node:assert/strict'
import {readFile, readdir} from 'node:fs/promises'
import path from 'node:path'
import {after, before, describe, it} from 'node:test'
import {makeKey, signEntityConfiguration} from './entity-configurations.mjs'
import {Client, addUser, appEnv, freePort, makeWorkDir, runScript, startApp, startFakeRegistry} from './helpers.mjs'

const payloadOf = jwt => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString())
const body = (identifier, more = {}) => ({identifier, jwks: [], metadata: {federation_entity: {display_name: 'Test'}}, ...more})

describe('Entity Configurations', () => {
  let registry, work, env, app, admin, tenantUser
  const account = async identifier => (await registry.state()).accounts.find(acc => acc.identifier === identifier)
  const listed = async identifier => (await admin.get('/api/subordinates')).json.find(sub => sub.identifier === identifier)
  const status = async id => (await admin.get(`/api/subordinates/${id}/entity-configuration`)).json
  const download = identifier => admin.get(`/api/configuration/${encodeURIComponent(identifier)}`)
  const add = (client, identifier, more) => client.post('/api/subordinates', body(identifier, more))

  before(async () => {
    registry = await startFakeRegistry()
    work = await makeWorkDir()
    env = appEnv(work.dir, registry.url, await freePort())
    addUser(work.dir, env, 'admin', 'adminpass1', {admin: true})
    addUser(work.dir, env, 'tonttu', 'testpass1', {tenant: 't1'})
    app = await startApp(work.dir, env)
    admin = await new Client(app.url).login('admin', 'adminpass1')
    tenantUser = await new Client(app.url).login('tonttu', 'testpass1')
  })

  after(async () => {
    await app?.stop()
    await registry?.stop()
    await work?.remove()
  })

  describe('signed by the entity', () => {
    const identifier = 'https://own.example'
    const key = makeKey('own')

    it('is added with its own keys and without an account', async () => {
      await registry.serve(identifier, signEntityConfiguration(identifier, key))
      const resp = await add(tenantUser, identifier)
      assert.equal(resp.status, 200, JSON.stringify(resp.json))
      assert.equal(await account(identifier), undefined)
      const sub = await listed(identifier)
      assert.deepEqual(sub.jwks.map(jwk => jwk.kid), ['own'])
      assert.equal(sub.registry_signed, false)
      assert.deepEqual(await status(sub.id), {registry_signed: false})
      assert.equal((await download(identifier)).status, 404)
    })

    it('can be edited and deleted without an account', async () => {
      const {id} = await listed(identifier)
      const resp = await tenantUser.put(`/api/subordinates/${id}`, body(identifier, {metadata: {federation_entity: {display_name: 'Changed'}}}))
      assert.equal(resp.status, 200, JSON.stringify(resp.json))
      const sub = await listed(identifier)
      assert.equal(sub.id, id)
      assert.equal(sub.metadata.federation_entity.display_name, 'Changed')
      assert.deepEqual(sub.jwks.map(jwk => jwk.kid), ['own'], 'the keys are kept when none are submitted')
      assert.equal(await account(identifier), undefined)
      assert.equal((await tenantUser.delete(`/api/subordinates/${id}`)).status, 200)
      assert.equal(await listed(identifier), undefined)
    })

    it('is refused when it is not valid', async () => {
      const other = makeKey('own')
      for (const [jwt, reason] of [
        [signEntityConfiguration(identifier, key, {exp: 1}), /expired/],
        [signEntityConfiguration(identifier, key, {sub: 'https://else.example'}), /iss and sub/],
        [signEntityConfiguration(identifier, key, {keys: [other.publicJwk]}), /not signed by/],
        ['<html>', /not a JWT/],
      ]) {
        await registry.serve(identifier, jwt)
        const resp = await add(admin, identifier, {entity_configuration: 'create'})
        assert.equal(resp.status, 422, JSON.stringify(resp.json))
        assert.match(resp.json.error, reason)
      }
      await registry.serve(identifier, signEntityConfiguration(identifier, key, {keys: [key.privateJwk]}))
      const resp = await add(admin, identifier)
      assert.match(resp.json.error, /private key material/)
      assert.equal(await listed(identifier), undefined)
    })
  })

  describe('signed by the registry', () => {
    const identifier = 'https://hosted.example/issuer'
    let id, kid

    it('is created only when an administrator asks for it', async () => {
      const missing = await add(admin, identifier)
      assert.equal(missing.status, 422)
      assert.equal(missing.json.code, 'no_entity_configuration')
      assert.equal((await add(tenantUser, identifier, {entity_configuration: 'create'})).status, 403)
      assert.equal(await account(identifier), undefined)
      assert.equal(await listed(identifier), undefined)

      const resp = await add(admin, identifier, {entity_configuration: 'create', tenant: 't1'})
      assert.equal(resp.status, 200, JSON.stringify(resp.json))
      const sub = await listed(identifier)
      id = sub.id
      assert.equal(sub.registry_signed, true)
      const jwt = (await download(identifier)).json
      const payload = payloadOf(jwt)
      kid = payload.jwks.keys[0].kid
      assert.equal(payload.sub, identifier)
      assert.equal(payload.metadata.federation_entity.display_name, 'Test')
      assert.deepEqual(payload.authority_hints, ['https://ta.example'])
      assert.deepEqual(sub.jwks.map(jwk => jwk.kid), [kid])
    })

    it('tells when the entity has installed it', async () => {
      const before = await status(id)
      assert.equal(before.installed, false)
      assert.match(before.problem, /returned 404/)
      await registry.serve(identifier, (await download(identifier)).json)
      assert.deepEqual(await status(id), {registry_signed: true, published: true, installed: true, problem: null})
    })

    it('is updated with the same key, and must then be installed again', async () => {
      const resp = await admin.put(`/api/subordinates/${id}`, body(identifier, {metadata: {federation_entity: {display_name: 'New name'}}}))
      assert.equal(resp.status, 200, JSON.stringify(resp.json))
      const jwt = (await download(identifier)).json
      assert.equal(payloadOf(jwt).metadata.federation_entity.display_name, 'New name')
      assert.deepEqual(payloadOf(jwt).jwks.keys.map(jwk => jwk.kid), [kid])
      assert.deepEqual((await listed(identifier)).jwks.map(jwk => jwk.kid), [kid])
      assert.equal((await status(id)).installed, false)
      await registry.serve(identifier, jwt)
      assert.equal((await status(id)).installed, true)
    })

    it('is not published again by downloading it', async () => {
      assert.equal((await download(identifier)).json, (await download(identifier)).json)
    })

    it('can be changed only by administrators', async () => {
      assert.equal((await tenantUser.get(`/api/configuration/${encodeURIComponent(identifier)}`)).status, 200)
      assert.equal((await tenantUser.put(`/api/subordinates/${id}`, body(identifier))).status, 403)
      const ownKey = makeKey('own')
      assert.equal((await tenantUser.put(`/api/subordinates/${id}`, body(identifier, {jwks: [ownKey.publicJwk]}))).status, 403)
    })

    it('can be taken over by the entity', async () => {
      const ownKey = makeKey('own')
      await registry.serve(identifier, signEntityConfiguration(identifier, ownKey))
      const resp = await admin.put(`/api/subordinates/${id}`, body(identifier, {jwks: [ownKey.publicJwk]}))
      assert.equal(resp.status, 200, JSON.stringify(resp.json))
      const sub = await listed(identifier)
      assert.equal(sub.registry_signed, false)
      assert.deepEqual(sub.jwks.map(jwk => jwk.kid), ['own'])
    })
  })

  it('asks the administrator when the registry has keys but another key signed', async () => {
    // an entity with a registry-signed configuration that starts signing itself, and is added again
    const identifier = 'https://both.example'
    assert.equal((await add(admin, identifier, {entity_configuration: 'create'})).status, 200)
    const registryJwt = (await download(identifier)).json
    const {id} = await listed(identifier)
    const acc = await account(identifier)
    // remove only the subordinate, as an administrator could do with the registry's own API
    await fetch(`${registry.url}/subordinates/${id}`, {method: 'DELETE'})

    const key = makeKey('own')
    await registry.serve(identifier, signEntityConfiguration(identifier, key))
    const refused = await add(admin, identifier)
    assert.equal(refused.status, 409)
    assert.equal(refused.json.code, 'signed_by_other_key')
    assert.match(refused.json.error, /\(own\)/)
    assert.equal((await add(tenantUser, identifier, {entity_configuration: 'own'})).status, 409)

    // the one we created earlier is recognised
    await registry.serve(identifier, registryJwt)
    assert.equal((await add(tenantUser, identifier)).status, 403)

    await registry.serve(identifier, signEntityConfiguration(identifier, key))
    const resp = await add(admin, identifier, {entity_configuration: 'own'})
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    assert.deepEqual((await listed(identifier)).jwks.map(jwk => jwk.kid), ['own'])
    assert.equal((await account(identifier)).username, acc.username, 'the account is left for the cleanup script')
  })

  it('recognises an Entity Configuration it created earlier', async () => {
    const identifier = 'https://again.example'
    await add(admin, identifier, {entity_configuration: 'create'})
    await registry.serve(identifier, (await download(identifier)).json)
    const first = await listed(identifier)
    await fetch(`${registry.url}/subordinates/${first.id}`, {method: 'DELETE'})
    const resp = await add(admin, identifier)
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    const sub = await listed(identifier)
    assert.equal(sub.registry_signed, true)
    assert.deepEqual(sub.jwks.map(jwk => jwk.kid), first.jwks.map(jwk => jwk.kid))
  })

  it('deletes the unused accounts with scripts/delete-unused-accounts.js', async () => {
    const script = 'scripts/delete-unused-accounts.js'
    const before = (await registry.state()).accounts.map(acc => acc.identifier)
    const dry = runScript(work.dir, env, script)
    assert.equal(dry.code, 0, dry.output)
    assert.match(dry.output, /^delete {2}https:\/\/hosted\.example\/issuer\n.*1 key/m)
    assert.match(dry.output, /^keep {4}https:\/\/again\.example\n.*statement has one of its keys/m)
    assert.match(dry.output, /^keep {4}https:\/\/old3\.example\n.*could not check/m)
    assert.deepEqual((await registry.state()).accounts.map(acc => acc.identifier), before, 'the dry run changes nothing')

    const apply = runScript(work.dir, env, script, ['--apply'])
    assert.equal(apply.code, 0, apply.output)
    assert.equal(await account('https://hosted.example/issuer'), undefined)
    assert.ok(await account('https://again.example'))
    assert.ok(await account('https://old3.example'))
    assert.ok(await listed('https://hosted.example/issuer'), 'the subordinate stays')
    const [file] = (await readdir(work.dir)).filter(name => name.startsWith('accounts-backup-'))
    const backup = JSON.parse(await readFile(path.join(work.dir, file), 'utf8'))
    assert.ok(backup.some(acc => acc.identifier === 'https://hosted.example/issuer' && acc.metadata.length))
  })
})
