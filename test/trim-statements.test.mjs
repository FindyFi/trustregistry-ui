// scripts/trim-statements.js: removes old copies from the published statements
import assert from 'node:assert/strict'
import {readFile, readdir} from 'node:fs/promises'
import path from 'node:path'
import {after, before, describe, it} from 'node:test'
import {makeKey, signEntityConfiguration} from './entity-configurations.mjs'
import {appEnv, makeWorkDir, runScript, startFakeRegistry} from './helpers.mjs'

const SCRIPT = 'scripts/trim-statements.js'

describe('trim-statements.js', () => {
  let registry, work, env
  const storedOf = async id => Object.fromEntries((await registry.state()).subData[id].metadata.map(e => [e.key, e.metadata]))
  const publishedOf = async identifier => {
    const resp = await fetch(`${registry.url}/_web/ta.example/fetch?sub=${encodeURIComponent(identifier)}`)
    return JSON.parse(Buffer.from((await resp.text()).split('.')[1], 'base64url').toString()).metadata
  }
  const backups = async () => (await readdir(work.dir)).filter(name => name.startsWith('statements-backup-'))
  const display = [{name: 'Old', locale: 'en'}]
  const trimmed = {federation_entity: {display_name: 'old'}, openid_credential_issuer: {display}}

  before(async () => {
    registry = await startFakeRegistry()
    work = await makeWorkDir()
    env = appEnv(work.dir, registry.url, 0)
    const post = (p, body) => fetch(registry.url + p, {method: 'POST', body: JSON.stringify(body)})
    // 10: stale copies and no display; 11: its own display in the statement; 12: serves nothing; 13: nothing but roles
    await post('/subordinates/10/metadata', {key: 'openid_credential_issuer', metadata: {credential_endpoint: 'https://old.example/stale'}})
    await post('/subordinates/10/metadata', {key: 'oauth_authorization_server', metadata: {issuer: 'https://old.example'}})
    await post('/subordinates/11/metadata', {key: 'openid_credential_issuer', metadata: {display: [{name: 'Checked'}], extra: 1}})
    for (const id of [10, 11, 12, 13]) await post(`/subordinates/${id}/statement`, {})
    await registry.serve('https://old.example', signEntityConfiguration('https://old.example', makeKey('k'), {
      metadata: {federation_entity: {}, openid_credential_issuer: {display, credential_endpoint: 'https://old.example/new'}},
    }))
    await registry.serve('https://old2.example', signEntityConfiguration('https://old2.example', makeKey('k'), {
      metadata: {openid_credential_issuer: {display: [{name: 'Own'}], extra: 1}},
    }))
    await registry.serve('https://old4.example', signEntityConfiguration('https://old4.example', makeKey('k')))
  })

  after(async () => {
    await registry?.stop()
    await work?.remove()
  })

  it('reports what it would change, and changes nothing', async () => {
    const before = await registry.state()
    const {code, output} = runScript(work.dir, env, SCRIPT)
    assert.equal(code, 0, output)
    assert.match(output, /openid_credential_issuer\.credential_endpoint: "https:\/\/old\.example\/stale" -> "https:\/\/old\.example\/new"/)
    assert.match(output, /add: openid_credential_issuer\.display = \[\{"name":"Old","locale":"en"\}\]/)
    assert.match(output, /keeps the statement's openid_credential_issuer\.display, which differs/)
    assert.match(output, /SKIPPED: could not read its Entity Configuration: .*returned 404/)
    assert.match(output, /3 statement\(s\) to change/)
    assert.deepEqual(await registry.state(), before)
    assert.deepEqual(await backups(), [])
  })

  it('continues from the published statements after a failure', async () => {
    await fetch(`${registry.url}/_fail-publish/10`, {method: 'POST'})
    const failed = runScript(work.dir, env, SCRIPT, ['--apply'])
    assert.equal(failed.code, 1, failed.output)
    assert.match(failed.output, /FAILED https:\/\/old\.example/)
    assert.ok('oauth_authorization_server' in await publishedOf('https://old.example'))
    const backup = JSON.parse(await readFile(path.join(work.dir, (await backups())[0]), 'utf8'))
    assert.deepEqual(backup.map(sub => sub.id), ['10', '11', '13'])
    assert.ok(backup[0].metadata.some(entry => entry.key === 'oauth_authorization_server'))

    // even if the stored metadata was lost halfway
    const {subData} = await registry.state()
    for (const entry of subData['10'].metadata) {
      await fetch(`${registry.url}/subordinates/10/metadata/${entry.id}`, {method: 'DELETE'})
    }
    const again = runScript(work.dir, env, SCRIPT, ['--apply'])
    assert.equal(again.code, 0, again.output)
    assert.deepEqual(await publishedOf('https://old.example'), trimmed)
    assert.deepEqual(await storedOf('10'), trimmed)
    assert.deepEqual((await publishedOf('https://old2.example')).openid_credential_issuer, {display: [{name: 'Checked'}]})
    assert.ok('roles' in await publishedOf('https://old3.example'), 'a skipped one is left alone')
    assert.match(runScript(work.dir, env, SCRIPT).output, /No statement to change/)
  })

  it("doesn't strip an entity whose registry account lacks the metadata", async () => {
    const asAccount = {'X-Account-Username': 'old3acc'}
    const key = await (await fetch(`${registry.url}/keys`, {method: 'POST', headers: asAccount, body: JSON.stringify({kmsKeyRef: 'x'})})).json()
    await fetch(`${registry.url}/subordinates/12/keys`, {method: 'POST', body: JSON.stringify(key)})
    await registry.serve('https://old3.example', signEntityConfiguration('https://old3.example', makeKey('k')))
    const {output} = runScript(work.dir, env, SCRIPT, ['--apply'])
    assert.match(output, /SKIPPED: its registry account lacks some of the metadata/)
    assert.ok('roles' in await publishedOf('https://old3.example'))
  })
})
