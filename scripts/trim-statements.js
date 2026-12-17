#!/usr/bin/env node
// Removes the copies of entities' own metadata that older versions put in the published Subordinate
// Statements, keeping only the parameters the Trust Anchor asserts (docs/design/subordinate-statements.md,
// 5.3), and copies an issuer's display from its Entity Configuration if the statement has none.
// Without --apply, only reports what it would do. With it, first saves the data it is going to change
// in statements-backup-<time>.json in the current directory.
//
// It starts from the published statements, so it can be run again if it is interrupted.
import {writeFile} from 'node:fs/promises'
import path from 'node:path'
import {isDeepStrictEqual, parseArgs} from 'node:util'
import {Admin} from '@findyfi/trustregistry-admin'
import {fetchEntityConfiguration, fetchPublishedStatement, shareKey} from '../lib/entity-configuration.js'
import {splitMetadata} from '../lib/statement-metadata.js'

const {values: {apply}} = parseArgs({options: {apply: {type: 'boolean', default: false}}})

const {API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET, PUBLIC_URL} = process.env
if (!API_URL || !AUTH_URL || !CLIENT_ID || !CLIENT_SECRET || !PUBLIC_URL) {
  console.error('Missing one of the required environment variables: API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET, PUBLIC_URL')
  process.exit(1)
}

const oidf = new Admin(API_URL)
await oidf.authenticate(AUTH_URL, CLIENT_ID, CLIENT_SECRET)

const ISSUER = 'openid_credential_issuer'
const show = value => value === undefined ? '(none)' : JSON.stringify(value)
const shorten = text => text.length > 160 ? `${text.slice(0, 160)}…` : text

// The metadata a resolver ends up with: the statement's parameters override the entity's own, and
// only for the entity types that the entity itself has
function resolve(own, statement) {
  return Object.fromEntries(Object.entries(own).map(([type, parameters]) => [type, {...parameters, ...statement[type]}]))
}

function resolvedChanges(own, before, after) {
  const resolvedBefore = resolve(own, before)
  const resolvedAfter = resolve(own, after)
  return Object.keys(own).flatMap(type => {
    const names = new Set([...Object.keys(resolvedBefore[type]), ...Object.keys(resolvedAfter[type])])
    return [...names]
      .filter(name => !isDeepStrictEqual(resolvedBefore[type][name], resolvedAfter[type][name]))
      .map(name => `${type}.${name}: ${shorten(show(resolvedBefore[type][name]))} -> ${shorten(show(resolvedAfter[type][name]))}`)
  })
}

// Whether an account has all the metadata that would be removed from the statement. For an entity
// the registry signs for, the account is where its Entity Configuration comes from.
async function accountHasAll(sub, jwks, leftOut) {
  const acc = accounts.find(a => a.identifier === sub.identifier)
  if (!acc) return true
  const name = acc.username === 'root' ? null : acc.username
  if (!shareKey(await oidf.getKeys(name), jwks.map(entry => entry.key))) return true
  const metadata = Object.fromEntries((await oidf.getMetadata(name)).map(entry => [entry.key, entry.metadata]))
  return leftOut.every(item => {
    const [type, parameter] = item.split('.')
    return metadata[type] && (!parameter || parameter in metadata[type])
  })
}

// Read everything first, so that the backup is complete before anything changes
const accounts = await oidf.accounts()
const toTrim = []
let skipped = 0
for (const sub of await oidf.getSubordinates()) {
  console.log(`${sub.id} ${sub.identifier}`)
  const skip = reason => {
    skipped++
    console.log(`  SKIPPED: ${reason}`)
  }
  const statement = await fetchPublishedStatement(PUBLIC_URL, sub.identifier)
  if (!statement) {
    skip('it has no published statement')
    continue
  }
  const config = await fetchEntityConfiguration(sub.identifier).catch(e => ({missing: e.message}))
  if (config.missing || config.invalid) {
    skip(`could not read its Entity Configuration: ${config.missing || config.invalid}`)
    continue
  }
  const own = config.payload.metadata || {}
  const published = statement.metadata || {}
  const {asserted, leftOut} = splitMetadata(published)
  const jwks = await oidf.getSubordinateJWKS(sub.id)
  if (!await accountHasAll(sub, jwks, leftOut)) {
    skip('its registry account lacks some of the metadata that would be removed; edit and save it in the UI')
    continue
  }

  const ownDisplay = own[ISSUER]?.display
  const display = asserted[ISSUER]?.display
  const addDisplay = display === undefined && Array.isArray(ownDisplay) && ownDisplay.length > 0
  if (addDisplay) asserted[ISSUER] = {...asserted[ISSUER], display: ownDisplay}
  else if (display !== undefined && !isDeepStrictEqual(display, ownDisplay)) {
    console.log(`  note: keeps the statement's ${ISSUER}.display, which differs from the entity's own: ${shorten(show(ownDisplay))}`)
  }

  const stored = await oidf.getSubordinateMetadata(sub.id)
  const storedMetadata = Object.fromEntries(stored.map(entry => [entry.key, entry.metadata]))
  const storedIsRight = stored.length === Object.keys(asserted).length && isDeepStrictEqual(storedMetadata, asserted)
  if (storedIsRight && isDeepStrictEqual(published, asserted)) {
    console.log('  nothing to change')
    continue
  }
  console.log(`  remove: ${leftOut.join(', ') || '-'}`)
  if (addDisplay) console.log(`  add: ${ISSUER}.display = ${JSON.stringify(ownDisplay)}`)
  const changes = resolvedChanges(own, published, asserted)
  console.log(changes.length
    ? `  changes what wallets and verifiers see:\n${changes.map(change => `    ${change}`).join('\n')}`
    : '  wallets and verifiers see no change')
  toTrim.push({sub, stored, jwks, statement, asserted, storedIsRight})
}

let failed = false
if (apply && toTrim.length) {
  const file = `statements-backup-${new Date().toISOString().replace(/[:.]/g, '-')}.json`
  const backup = toTrim.map(({sub, stored, jwks, statement}) => ({...sub, metadata: stored, jwks, statement}))
  await writeFile(file, JSON.stringify(backup, null, 2) + '\n', {flag: 'wx'})
  console.log(`\nSaved the current data of ${backup.length} subordinate(s) to ${path.resolve(file)}`)
  for (const {sub, stored, asserted, storedIsRight} of toTrim) {
    try {
      if (!storedIsRight) {
        for (const entry of stored) await oidf.deleteSubordinateMetadataEntry(sub.id, entry.id)
        for (const [key, metadata] of Object.entries(asserted)) {
          await oidf.addSubordinateMetadata(sub.id, {key, metadata})
        }
      }
      await oidf.publishSubordinateStatement(sub.id)
      const statement = await fetchPublishedStatement(PUBLIC_URL, sub.identifier)
      if (!isDeepStrictEqual(statement?.metadata, asserted)) throw new Error('the published statement is not as expected')
      console.log(`Republished ${sub.identifier}`)
    } catch (e) {
      // Stop here: a problem with one is likely to affect the rest too
      failed = true
      console.error(`FAILED ${sub.identifier}: ${e.message}\nStopped. Fix the problem and run this again: it continues from the published statements.`)
      break
    }
  }
}
if (skipped) console.log(`\n${skipped} subordinate(s) skipped`)
if (failed) process.exitCode = 1
else {
  console.log(toTrim.length
    ? `${toTrim.length} statement(s) ${apply ? 'republished' : 'to change; run again with --apply to make the changes'}`
    : 'No statement to change')
}
