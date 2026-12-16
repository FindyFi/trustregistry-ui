#!/usr/bin/env node
// Deletes the registry accounts that older versions created for subordinates that sign their own
// Entity Configuration (docs/design/subordinate-statements.md, 5.10). Without --apply, only reports
// what it would do. With it, first saves the accounts' data in accounts-backup-<time>.json in the
// current directory. The registry never reveals private keys, so deleted keys can't be restored.
//
// Run it where the app runs: the app's database tells which accounts are tenants, and those are kept.
import {writeFile} from 'node:fs/promises'
import path from 'node:path'
import {parseArgs} from 'node:util'
import {Admin} from '@findyfi/trustregistry-admin'
import {db} from '../db.js'
import {fetchEntityConfiguration, shareKey} from '../lib/entity-configuration.js'
import {subordinateTenants} from '../lib/subordinate-info.js'

const {values: {apply}} = parseArgs({options: {apply: {type: 'boolean', default: false}}})

const {API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET} = process.env
if (!API_URL || !AUTH_URL || !CLIENT_ID || !CLIENT_SECRET) {
  console.error('Missing one of the required environment variables: API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET')
  process.exit(1)
}

const oidf = new Admin(API_URL)
await oidf.authenticate(AUTH_URL, CLIENT_ID, CLIENT_SECRET)
if (!await db.schema.hasTable('subordinates')) {
  console.error("This is not the app's database: it has no subordinates table. Run this where the app runs.")
  process.exit(1)
}
const userTenants = await db('users').whereNotNull('tenant_username').distinct().pluck('tenant_username')
const tenants = new Set(['root', ...await subordinateTenants(), ...userTenants])

// Why an account must be kept, or null if it is unused
async function reasonToKeep(sub, acc, keys) {
  if (tenants.has(acc.username)) return 'it is a tenant'
  const statementKeys = (await oidf.getSubordinateJWKS(sub.id)).map(entry => entry.key)
  if (shareKey(keys, statementKeys)) return "the subordinate's statement has one of its keys"
  const config = await fetchEntityConfiguration(sub.identifier).catch(e => ({missing: e.message}))
  const problem = config.missing || config.invalid
  if (problem) return `could not check who signs the Entity Configuration: ${problem}`
  if (shareKey(keys, [config.signer])) return 'one of its keys signs the Entity Configuration'
  if (!shareKey(statementKeys, [config.signer])) return "the key that signs the Entity Configuration isn't in the statement"
  return null
}

const accounts = await oidf.accounts()
const unused = []
for (const sub of await oidf.getSubordinates()) {
  const acc = accounts.find(a => a.identifier === sub.identifier)
  if (!acc) continue
  const name = acc.username === 'root' ? null : acc.username
  const keys = await oidf.getKeys(name)
  const reason = await reasonToKeep(sub, acc, keys)
  if (reason) {
    console.log(`keep    ${sub.identifier}\n        ${reason}`)
    continue
  }
  const metadata = await oidf.getMetadata(name)
  console.log(`delete  ${sub.identifier}\n        account ${acc.username}: ${keys.length} key(s), ${metadata.length} metadata entries`)
  unused.push({...acc, keys, metadata, authorityHints: await oidf.getAuthorityHints(name)})
}

if (apply && unused.length) {
  const file = `accounts-backup-${new Date().toISOString().replace(/[:.]/g, '-')}.json`
  await writeFile(file, JSON.stringify(unused, null, 2) + '\n', {flag: 'wx'})
  console.log(`Saved the data of ${unused.length} account(s) to ${path.resolve(file)}`)
  for (const acc of unused) {
    for (const hint of acc.authorityHints) await oidf.deleteAuthorityHint(hint.id, acc.username)
    for (const entry of acc.metadata) await oidf.deleteMetadataEntry(entry.id, acc.username)
    await oidf.deleteAccount(acc.username)
    console.log(`Deleted account ${acc.username} (${acc.identifier})`)
  }
}
console.log(unused.length
  ? `${unused.length} account(s) ${apply ? 'deleted' : 'to delete; run again with --apply to delete them'}`
  : 'No unused accounts')
await db.destroy()
