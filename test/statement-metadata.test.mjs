// What goes into Subordinate Statements (docs/design/subordinate-statements.md, 5.3), and the check
// of an entity's .well-known metadata that replaced copying it.
import assert from 'node:assert/strict'
import {after, before, describe, it} from 'node:test'
import {splitMetadata} from '../lib/statement-metadata.js'
import {makeKey, signEntityConfiguration} from './entity-configurations.mjs'
import {Client, addUser, appEnv, freePort, makeWorkDir, startApp, startFakeRegistry} from './helpers.mjs'

const payloadOf = jwt => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString())

// Everything an entity could have, and what of it the Trust Anchor asserts
const FULL = {
  federation_entity: {
    display_name: 'Shop', 'display_name#fi': 'Kauppa', organization_name: 'Shop Ltd', organization_uri: 'https://shop.example',
    policy_uri: 'https://shop.example/policy', contacts: ['info@shop.example'],
    description: 'd', logo_uri: 'https://shop.example/l.png', information_uri: 'https://shop.example/i', keywords: ['k'],
  },
  openid_credential_verifier: {
    client_name: 'Shop', 'client_name#fi': 'Kauppa', logo_uri: 'https://shop.example/l.png', tos_uri: 'https://shop.example/tos',
    policy_uri: 'https://shop.example/policy', redirect_uris: ['https://shop.example/cb'], jwks: {keys: []},
  },
  openid_credential_issuer: {
    display: [{name: 'Shop', locale: 'en'}], credential_endpoint: 'https://shop.example/c', credential_configurations_supported: {a: {}},
  },
  oauth_authorization_server: {token_endpoint: 'https://shop.example/token'},
}
const ASSERTED = {
  federation_entity: {
    display_name: 'Shop', 'display_name#fi': 'Kauppa', organization_name: 'Shop Ltd', organization_uri: 'https://shop.example',
    policy_uri: 'https://shop.example/policy', contacts: ['info@shop.example'],
  },
  openid_credential_verifier: {
    client_name: 'Shop', 'client_name#fi': 'Kauppa', logo_uri: 'https://shop.example/l.png', tos_uri: 'https://shop.example/tos',
    policy_uri: 'https://shop.example/policy',
  },
  openid_credential_issuer: {display: [{name: 'Shop', locale: 'en'}]},
}

describe('splitMetadata', () => {
  it('leaves out blank values, which would hide the entity\'s own', () => {
    assert.deepEqual(splitMetadata({
      federation_entity: {display_name: 'A', policy_uri: ' ', contacts: ['']},
      openid_credential_issuer: {display: []},
    }), {
      asserted: {federation_entity: {display_name: 'A'}},
      leftOut: ['federation_entity.policy_uri', 'federation_entity.contacts', 'openid_credential_issuer'],
    })
  })
})

describe('statement metadata', () => {
  let registry, work, app, admin
  const enc = encodeURIComponent
  const statementOf = async id =>
    Object.fromEntries((await registry.state()).subData[id].metadata.map(e => [e.key, e.metadata]))
  const listed = async identifier => (await admin.get('/api/subordinates')).json.find(sub => sub.identifier === identifier)
  const check = async (type, identifier) => (await admin.get(`/api/check-metadata/${type}/${enc(identifier)}`)).json

  before(async () => {
    registry = await startFakeRegistry()
    work = await makeWorkDir()
    const env = appEnv(work.dir, registry.url, await freePort())
    addUser(work.dir, env, 'admin', 'adminpass1', {admin: true})
    app = await startApp(work.dir, env)
    admin = await new Client(app.url).login('admin', 'adminpass1')
  })

  after(async () => {
    await app?.stop()
    await registry?.stop()
    await work?.remove()
  })

  it('has only the asserted parameters of an entity that signs its own', async () => {
    const identifier = 'https://shop.example'
    await registry.serve(identifier, signEntityConfiguration(identifier, makeKey('own'), {metadata: FULL}))
    const {json: lookup} = await admin.get(`/api/entity-configuration/${enc(identifier)}`)
    assert.equal(lookup.registry_signed, false)
    assert.deepEqual(lookup.metadata, ASSERTED)
    assert.deepEqual(lookup.entity_types, ['openid_credential_verifier', 'openid_credential_issuer', 'oauth_authorization_server'])

    // submitting everything, as an older page would, doesn't publish it either
    const resp = await admin.post('/api/subordinates', {identifier, metadata: FULL})
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    const {id} = resp.json['New subordinate']
    assert.deepEqual(await statementOf(id), ASSERTED)
    assert.ok(resp.json['Not put in the statement'].includes('openid_credential_verifier.redirect_uris'))
    assert.ok(resp.json['Not put in the statement'].includes('oauth_authorization_server'))

    assert.equal((await admin.put(`/api/subordinates/${id}`, {identifier, metadata: FULL})).status, 200)
    assert.deepEqual(await statementOf(id), ASSERTED)
  })

  it('shows which old copies saving removes', async () => {
    const identifier = 'https://old.example'
    await fetch(`${registry.url}/subordinates/10/metadata`, {
      method: 'POST',
      body: JSON.stringify({key: 'openid_provider', metadata: {issuer: identifier}}),
    })
    const sub = await listed(identifier)
    assert.deepEqual(sub.left_out, ['openid_provider'])
    assert.deepEqual(Object.keys(sub.metadata), ['federation_entity'])
    assert.equal((await admin.put('/api/subordinates/10', sub)).status, 200)
    assert.deepEqual(Object.keys(await statementOf(10)), ['federation_entity'])
    assert.deepEqual((await listed(identifier)).left_out, [])
  })

  it('keeps everything in the Entity Configuration that the registry signs', async () => {
    const identifier = 'https://hosted.example'
    const resp = await admin.post('/api/subordinates', {identifier, metadata: FULL, entity_configuration: 'create'})
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    const download = async () => payloadOf((await admin.get(`/api/configuration/${enc(identifier)}`)).json).metadata
    const sub = await listed(identifier)
    assert.deepEqual(await statementOf(sub.id), ASSERTED)
    assert.deepEqual(await download(), FULL)

    // what the list returns can be saved back without losing anything
    assert.deepEqual(sub.metadata, FULL)
    assert.equal((await admin.put(`/api/subordinates/${sub.id}`, sub)).status, 200)
    assert.deepEqual(await download(), FULL)
    assert.deepEqual(await statementOf(sub.id), ASSERTED)

    await registry.serve(identifier, (await admin.get(`/api/configuration/${enc(identifier)}`)).json)
    const {json: lookup} = await admin.get(`/api/entity-configuration/${enc(identifier)}`)
    assert.equal(lookup.registry_signed, true)
    assert.deepEqual(lookup.metadata, FULL)
  })

  it('compares .well-known metadata with the Entity Configuration', async () => {
    const identifier = 'https://issuer.example/tenant'
    const own = {credential_endpoint: 'https://issuer.example/c', display: [], old: 1}
    await registry.serve(identifier, signEntityConfiguration(identifier, makeKey('own'), {
      metadata: {openid_credential_issuer: own, openid_relying_party: {}},
    }))
    const page = 'https://issuer.example/.well-known/openid-credential-issuer/tenant'
    await registry.servePage(page, JSON.stringify({...own, old: undefined, credential_endpoint: 'https://issuer.example/new', extra: true}))
    assert.deepEqual(await check('openid_credential_issuer', identifier), {
      in_entity_configuration: true,
      at_well_known: true,
      differences: [
        {parameter: 'credential_endpoint', entity_configuration: 'https://issuer.example/c', well_known: 'https://issuer.example/new'},
        {parameter: 'extra', well_known: true},
        {parameter: 'old', entity_configuration: 1},
      ],
    })
    await registry.servePage(page, JSON.stringify(own))
    assert.deepEqual((await check('openid_credential_issuer', identifier)).differences, [])

    // the legacy location
    await registry.servePage(page, null)
    assert.equal((await check('openid_credential_issuer', identifier)).at_well_known, false)
    await registry.servePage(`${identifier}/.well-known/openid-credential-issuer`, JSON.stringify(own))
    assert.equal((await check('openid_credential_issuer', identifier)).at_well_known, true)

    assert.deepEqual(await check('openid_relying_party', identifier), {in_entity_configuration: true, at_well_known: false, differences: []})
    assert.deepEqual(await check('openid_provider', identifier), {in_entity_configuration: false, at_well_known: false, differences: []})
    assert.deepEqual(await check('constructor', identifier), {in_entity_configuration: false, at_well_known: false, differences: []})
    assert.match((await check('openid_provider', 'https://none.example')).problem, /returned 404/)
  })
})
