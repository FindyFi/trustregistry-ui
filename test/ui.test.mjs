// Browser test of the subordinate form's role chips. Uses the installed Google Chrome
// (or the browser at CHROME_PATH) and is skipped when neither can be started.
import assert from 'node:assert/strict'
import {after, before, describe, it} from 'node:test'
import {chromium} from 'playwright-core'
import {addUser, appEnv, dbRows, freePort, makeWorkDir, startApp, startFakeRegistry} from './helpers.mjs'

async function launchBrowser() {
  const options = process.env.CHROME_PATH ? {executablePath: process.env.CHROME_PATH} : {channel: 'chrome'}
  try {
    return await chromium.launch({...options, headless: true})
  } catch (e) {
    return {error: e.message.split('\n')[0]}
  }
}

describe('role chips', async () => {
  const browser = await launchBrowser()
  const skip = browser.error ? `no browser: ${browser.error}` : false
  let registry, work, app, page
  const pageErrors = []

  before(async () => {
    if (skip) return
    registry = await startFakeRegistry()
    work = await makeWorkDir({tenantMap: {10: 't1'}})
    const env = appEnv(work.dir, registry.url, await freePort())
    addUser(work.dir, env, 'admin', 'adminpass1', {admin: true})
    app = await startApp(work.dir, env)
    page = await browser.newPage()
    page.on('pageerror', e => pageErrors.push(e.message))
    await page.goto(app.url)
    await page.fill('#login-username', 'admin')
    await page.fill('#login-password', 'adminpass1')
    await page.click('#login-form button[type=submit]')
  })

  after(async () => {
    if (skip) return
    await browser.close()
    await app?.stop()
    await registry?.stop()
    await work?.remove()
  })

  const row = identifier => page.locator('#list tr', {has: page.locator(`a[href="${identifier}"]`)}).first()
  const checkedTypes = () => page.$$eval('input[name="metadatakey"]', boxes => boxes.filter(b => b.checked).map(b => b.value))
  const chip = id => page.locator('label.role-chip-label', {has: page.locator(`#${id}`)})

  it('ticks the chips from entity_types and saves them as entity_types', {skip}, async () => {
    await row('https://old.example').locator('button.edit').click()
    // subordinate 10 still has an old "roles" entry
    assert.deepEqual(await checkedTypes(), ['openid_credential_issuer', 'oauth_authorization_server'])
    assert.doesNotMatch(await page.inputValue('#metadata'), /"roles"/)

    await chip('as').click()
    await chip('verifier').click()
    const request = page.waitForRequest(r => r.method() === 'PUT')
    await page.click('#submit')
    const body = JSON.parse((await request).postData())
    await page.waitForResponse(r => r.request().method() === 'PUT')
    assert.deepEqual(body.entity_types, ['openid_credential_issuer', 'openid_credential_verifier'])
    assert.equal('roles' in body, false)
    const [saved] = dbRows(work.dir, "select tenant, entity_types from subordinates where subordinate_id = '10'")
    assert.deepEqual(saved, {tenant: 't1', entity_types: '["openid_credential_issuer","openid_credential_verifier"]'})
  })

  it("doesn't carry the chips over to another subordinate", {skip}, async () => {
    await row('https://old2.example').locator('button.edit').click()
    assert.deepEqual(await checkedTypes(), ['openid_credential_verifier'])
  })

  it('raises no errors on the page', {skip}, () => {
    assert.deepEqual(pageErrors, [])
  })
})
