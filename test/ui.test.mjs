// Browser tests of the subordinate form and list. Uses the installed Google Chrome
// (or the browser at CHROME_PATH) and is skipped when neither can be started.
import assert from 'node:assert/strict'
import {after, before, describe, it} from 'node:test'
import {chromium} from 'playwright-core'
import {makeKey, signEntityConfiguration} from './entity-configurations.mjs'
import {addUser, appEnv, dbRows, freePort, makeWorkDir, startApp, startFakeRegistry} from './helpers.mjs'

async function launchBrowser() {
  const options = process.env.CHROME_PATH ? {executablePath: process.env.CHROME_PATH} : {channel: 'chrome'}
  try {
    return await chromium.launch({...options, headless: true})
  } catch (e) {
    return {error: e.message.split('\n')[0]}
  }
}

describe('subordinate form', async () => {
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

  it('offers to create an Entity Configuration when there is none, and tells when it is not installed', {skip}, async () => {
    const identifier = 'https://hosted.example'
    await page.click('#close-drawer')
    await page.click('#add-btn')
    await page.fill('#identifier', identifier)
    await page.fill('#display-name', 'Hosted')
    await page.press('#display-name', 'Tab')
    await page.click('#submit')
    await page.waitForSelector('#choose-create', {state: 'visible'})
    assert.match(await page.innerText('#add-error'), /No Entity Configuration was found/)
    assert.equal(await page.isVisible('#choose-own'), false)
    if (process.env.SCREENSHOTS) await page.screenshot({path: `${process.env.SCREENSHOTS}/choice.png`})

    await page.click('#choose-create')
    await row(identifier).locator('.install-status[lang=en]').waitFor()
    assert.equal(await row(identifier).locator('.install-status[lang=en]').innerText(), 'waiting for the entity to install it')
    assert.equal(await row(identifier).locator('td.config a[lang=en]').count(), 2)
    if (process.env.SCREENSHOTS) await page.screenshot({path: `${process.env.SCREENSHOTS}/list.png`})
  })

  it('adds an entity that signs its own without asking, and shows no "get" link', {skip}, async () => {
    const identifier = 'https://own.example'
    await registry.serve(identifier, signEntityConfiguration(identifier, makeKey('own'), {
      metadata: {
        federation_entity: {display_name: 'Own', 'display_name#fi': 'Oma', description: 'Not asserted'},
        openid_credential_issuer: {display: [{name: 'Own'}], credential_endpoint: 'https://own.example/c'},
      },
    }))
    await registry.servePage('https://own.example/.well-known/openid-credential-issuer', JSON.stringify({display: [{name: 'Own'}]}))
    await page.click('#add-btn')
    assert.equal(await page.isVisible('#signer-choice'), false)
    assert.equal(await page.isVisible('#description'), true)
    await page.fill('#identifier', identifier)
    await page.press('#identifier', 'Tab')
    // the form is filled with what our statement asserts, and the issuer chip is ticked and checked
    const check = page.locator('#check-openid_credential_issuer')
    await check.locator('ul li').first().waitFor()
    assert.match(await check.innerText(), /differs from its Entity Configuration:\s+credential_endpoint only in the Entity Configuration/)
    assert.deepEqual(await checkedTypes(), ['openid_credential_issuer'])
    assert.equal(await page.isVisible('#description'), false)
    await page.fill('#org-name', 'Own Ltd')
    await page.press('#org-name', 'Tab')
    assert.deepEqual(JSON.parse(await page.inputValue('#metadata')), {
      federation_entity: {display_name: 'Own', 'display_name#fi': 'Oma', organization_name: 'Own Ltd'},
      openid_credential_issuer: {display: [{name: 'Own'}]},
    })
    if (process.env.SCREENSHOTS) {
      await check.scrollIntoViewIfNeeded()
      await page.screenshot({path: `${process.env.SCREENSHOTS}/check.png`})
    }
    await page.click('#submit')
    await row(identifier).waitFor()
    assert.deepEqual(await row(identifier).locator('td.config a[lang=en]').allInnerTexts(), ['target'])
  })

  it('shows what the checks find, and lets an administrator save anyway', {skip}, async () => {
    const identifier = 'https://own.example'
    const findings = row(identifier).locator('.findings [lang=en]')
    const recheck = async () => {
      const done = page.waitForResponse(r => r.url().endsWith('/check') && r.request().method() === 'POST')
      await page.click('#check-btn:enabled')
      await done
    }
    await page.waitForSelector('#check-btn:enabled')
    await page.waitForSelector('#last-checked', {state: 'visible'})
    assert.equal(await findings.count(), 0, 'a new subordinate is checked by itself')

    await registry.serve(identifier, signEntityConfiguration(identifier, makeKey('other')))
    await recheck()
    await findings.first().waitFor()
    assert.equal(await findings.first().innerText(), 'The key that signs its Entity Configuration is not in our statement')
    await page.waitForSelector('#check-btn:enabled')
    if (process.env.SCREENSHOTS) await page.screenshot({path: `${process.env.SCREENSHOTS}/findings.png`, fullPage: true})

    await row(identifier).locator('button.edit').click()
    await page.click('#submit')
    await page.waitForSelector('#choose-anyway', {state: 'visible'})
    assert.match(await page.innerText('#add-error'), /The Trust Chain would not work/)
    const request = page.waitForRequest(r => r.method() === 'PUT')
    await page.click('#choose-anyway')
    assert.equal(JSON.parse((await request).postData()).ignore_checks, true)
    await page.waitForSelector('#add.shown', {state: 'detached'})
  })

  it('raises no errors on the page', {skip}, () => {
    assert.deepEqual(pageErrors, [])
  })
})
