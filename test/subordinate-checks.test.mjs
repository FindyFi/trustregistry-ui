// The checks before publishing a statement, and the report about published ones
// (docs/design/subordinate-statements.md, 5.1 and 5.3).
import assert from 'node:assert/strict'
import {after, before, describe, it} from 'node:test'
import {makeKey, signEntityConfiguration} from './entity-configurations.mjs'
import {Client, addUser, appEnv, freePort, makeWorkDir, runScript, startApp, startFakeRegistry} from './helpers.mjs'

const SCRIPT = 'scripts/check-subordinates.js'

describe('subordinate checks', () => {
  let registry, work, env, app, admin, tenantUser, id
  const identifier = 'https://own.example'
  const key = makeKey('own')
  const newKey = makeKey('new')
  const statement = {federation_entity: {display_name: 'Own', policy_uri: 'https://own.example/policy', organization_uri: 'https://own.example/'}}
  const serve = (signer = key, claims = {}) => registry.serve(identifier, signEntityConfiguration(identifier, signer, claims))
  const listed = async (url = identifier) => (await admin.get('/api/subordinates')).json.find(sub => sub.identifier === url)
  const save = (client, more) => client.put(`/api/subordinates/${id}`, {identifier, metadata: statement, ...more})
  const check = async () => {
    const {status, json} = await admin.post(`/api/subordinates/${id}/check`)
    assert.equal(status, 200, JSON.stringify(json))
    return json.findings.map(({level, code, detail}) => [level, code, detail].filter(Boolean))
  }

  before(async () => {
    registry = await startFakeRegistry()
    work = await makeWorkDir()
    env = appEnv(work.dir, registry.url, await freePort())
    addUser(work.dir, env, 'admin', 'adminpass1', {admin: true})
    addUser(work.dir, env, 'tonttu', 'testpass1', {tenant: 't1'})
    addUser(work.dir, env, 'other', 'testpass2', {tenant: 't2'})
    app = await startApp(work.dir, env)
    admin = await new Client(app.url).login('admin', 'adminpass1')
    tenantUser = await new Client(app.url).login('tonttu', 'testpass1')
    await registry.servePage('https://own.example/policy', 'policy')
    await registry.servePage('https://own.example/', 'home')
  })

  after(async () => {
    await app?.stop()
    await registry?.stop()
    await work?.remove()
  })

  it("doesn't add an entity whose chain wouldn't work", async () => {
    await serve(key, {authority_hints: ['https://other.example']})
    const noHint = await admin.post('/api/subordinates', {identifier, metadata: statement})
    assert.equal(noHint.status, 422)
    assert.equal(noHint.json.code, 'broken_chain')
    assert.deepEqual(noHint.json.problems.map(p => p.code), ['authority_hint_missing'])

    await serve()
    const sameKeyOtherKid = {...key.publicJwk, kid: 'else'}
    for (const jwk of [newKey.publicJwk, sameKeyOtherKid]) {
      const wrongKey = await admin.post('/api/subordinates', {identifier, metadata: statement, jwks: [jwk]})
      assert.deepEqual(wrongKey.json.problems?.map(p => [p.code, p.detail]), [['signing_key_missing', 'own']])
    }
    assert.equal(await listed(), undefined, 'nothing was added')

    const resp = await admin.post('/api/subordinates', {identifier, metadata: statement, tenant: 't1'})
    assert.equal(resp.status, 200, JSON.stringify(resp.json))
    id = resp.json['New subordinate'].id
  })

  it("doesn't save an edit that breaks the chain, unless an administrator insists", async () => {
    const before = (await registry.state()).subData[id]
    const refused = await save(tenantUser, {jwks: [newKey.publicJwk], ignore_checks: true})
    assert.equal(refused.status, 422)
    assert.match(refused.json.error, /is not in our statement \(own\)\. Only an administrator can save it anyway/)
    assert.equal((await save(admin, {jwks: [newKey.publicJwk]})).status, 422)
    assert.deepEqual((await registry.state()).subData[id], before)

    assert.equal((await save(admin, {jwks: [newKey.publicJwk], ignore_checks: true})).status, 200)
    assert.deepEqual(await check(), [['error', 'signing_key_missing', 'own'], ['warning', 'old_key', 'new']])
    assert.equal((await save(admin, {jwks: [key.publicJwk]})).status, 200)
  })

  it('keeps the results for the list until the subordinate is saved', async () => {
    assert.equal((await listed()).checks, null)
    assert.deepEqual(await check(), [])
    const {checks} = await listed()
    assert.deepEqual(checks.findings, [])
    assert.ok(Date.parse(checks.checked_at))
    assert.equal((await save(tenantUser)).status, 200)
    assert.equal((await listed()).checks, null)
  })

  it('is only for those who can see the subordinate', async () => {
    const other = await new Client(app.url).login('other', 'testpass2')
    assert.equal((await other.post(`/api/subordinates/${id}/check`)).status, 403)
    assert.equal((await tenantUser.post(`/api/subordinates/${id}/check`)).status, 200)
  })

  it('follows a key rotation', async () => {
    const both = [key.publicJwk, newKey.publicJwk]
    await serve(key, {keys: both})
    assert.deepEqual(await check(), [['warning', 'new_key', 'new']])
    assert.equal((await save(tenantUser, {jwks: both})).status, 200)
    assert.deepEqual(await check(), [])
    await serve(newKey)
    assert.deepEqual(await check(), [['warning', 'old_key', 'own']])
    await serve()
    assert.equal((await save(tenantUser, {jwks: [key.publicJwk]})).status, 200)
  })

  it('reports an Entity Configuration that is missing, not valid or not under us', async () => {
    await registry.serve(identifier, null)
    assert.deepEqual((await check()).map(([, code]) => code), ['no_entity_configuration'])
    await serve(key, {exp: 1})
    assert.deepEqual(await check(), [['error', 'invalid_entity_configuration', 'it has expired']])
    await serve(key, {authority_hints: undefined, jwks: {keys: [null, key.publicJwk]}})
    assert.deepEqual(await check(), [['error', 'authority_hint_missing', 'https://ta.example']])
  })

  it('reports overridden values, missing entity types and links that do not work', async () => {
    const metadata = {
      federation_entity: {display_name: 'Changed', policy_uri: 'https://own.example/policy', organization_uri: 'https://own.example', 'policy_uri#fi': 'https://own.example/gone'},
      openid_credential_verifier: {policy_uri: 'https://example.com/privacy', tos_uri: 'https://', logo_uri: 'data:image/png;base64,AA'},
      openid_credential_issuer: {display: [{name: 'Own', logo: {uri: 'https://own.example/gone'}}], credential_endpoint: 'https://own.example/none'},
    }
    await serve(key, {metadata})
    assert.equal((await save(tenantUser, {entity_types: ['openid_provider', 'openid_credential_issuer']})).status, 200)
    assert.deepEqual(await check(), [
      ['warning', 'entity_type_missing', 'openid_provider'],
      ['warning', 'broken_link', 'federation_entity.policy_uri#fi, openid_credential_issuer.display logo: https://own.example/gone (returned 404)'],
      ['warning', 'broken_link', 'openid_credential_verifier.policy_uri: https://example.com/privacy (a placeholder address)'],
      ['warning', 'broken_link', 'openid_credential_verifier.tos_uri: https:// (not a valid URL)'],
      ['note', 'value_differs', 'federation_entity.display_name: "Own" / "Changed"'],
    ])
  })

  it('reports an Entity Configuration that we signed but the entity has not installed', async () => {
    const hosted = 'https://hosted.example'
    const resp = await admin.post('/api/subordinates', {identifier: hosted, metadata: {federation_entity: {display_name: 'H'}}, entity_configuration: 'create'})
    const hostedId = resp.json['New subordinate'].id
    const codes = async () => (await admin.post(`/api/subordinates/${hostedId}/check`)).json.findings.map(f => f.code)
    assert.deepEqual(await codes(), ['no_entity_configuration'])
    const download = async () => (await admin.get(`/api/configuration/${encodeURIComponent(hosted)}`)).json
    await registry.serve(hosted, await download())
    assert.deepEqual(await codes(), [])
    // saving is not refused although the entity serves an outdated copy
    const edit = {identifier: hosted, metadata: {federation_entity: {display_name: 'H2'}}}
    assert.equal((await admin.put(`/api/subordinates/${hostedId}`, edit)).status, 200)
    assert.deepEqual(await codes(), ['not_installed', 'value_differs'])
    await registry.serve(hosted, await download())
    assert.deepEqual(await codes(), [])
  })

  it('reports all subordinates with scripts/check-subordinates.js', async () => {
    const before = await registry.state()
    const {code, output} = runScript(work.dir, env, SCRIPT)
    assert.equal(code, 1, output)
    assert.match(output, /https:\/\/hosted\.example\n {2}ok/)
    assert.match(output, /https:\/\/old\.example\n {2}ERROR: We have not published a statement about it/)
    assert.match(output, /WARNING: A link does not work: openid_credential_verifier\.tos_uri: https:\/\/ \(not a valid URL\)/)
    assert.match(output, /6 error\(s\), 4 warning\(s\), 1 note\(s\)/)
    assert.deepEqual(await registry.state(), before, 'it changes nothing in the registry')
    assert.deepEqual((await listed('https://old.example')).checks.findings.map(f => f.code), ['no_statement'])
  })
})
