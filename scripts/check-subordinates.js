#!/usr/bin/env node
// Checks every subordinate's Trust Chain and what our statement asserts about it
// (docs/design/subordinate-statements.md, 5.1 and 5.3), prints a report, and saves the results in the
// app's database for the subordinate list. Changes nothing in the registry. Meant to be run daily.
//
// Run it where the app runs. Exits with 1 if a Trust Chain doesn't work or a check could not be made.
import {Admin} from '@findyfi/trustregistry-admin'
import {db} from '../db.js'
import {checkSubordinate} from '../lib/subordinate-checks.js'
import {allSubordinateInfo, updateSubordinateInfo} from '../lib/subordinate-info.js'

const {API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET, PUBLIC_URL} = process.env
if (!API_URL || !AUTH_URL || !CLIENT_ID || !CLIENT_SECRET || !PUBLIC_URL) {
  console.error('Missing one of the required environment variables: API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET, PUBLIC_URL')
  process.exit(1)
}
if (!await db.schema.hasColumn('subordinates', 'checks')) {
  console.error("This is not the app's database, or this version of the app has not been started yet.")
  process.exit(1)
}

const oidf = new Admin(API_URL)
await oidf.authenticate(AUTH_URL, CLIENT_ID, CLIENT_SECRET)
const accounts = await oidf.accounts()
const info = await allSubordinateInfo()
const count = {error: 0, warning: 0, note: 0}
let failed = 0

console.log(`Checked at ${new Date().toISOString()}`)
for (const sub of await oidf.getSubordinates()) {
  console.log(sub.identifier)
  try {
    const acc = accounts.find(a => a.identifier === sub.identifier)
    const accountName = !acc || acc.username === 'root' ? null : acc.username
    const findings = await checkSubordinate(sub.identifier, {
      trustAnchor: PUBLIC_URL,
      registryKeys: acc ? await oidf.getKeys(accountName) : [],
      accountName,
      entityTypes: info.get(String(sub.id))?.entityTypes,
    })
    await updateSubordinateInfo(sub.id, {checks: {checked_at: new Date().toISOString(), findings}})
    for (const {level, message, detail} of findings) {
      count[level]++
      console.log(`  ${level.toUpperCase()}: ${message}${detail ? `: ${detail}` : ''}`)
    }
    if (!findings.length) console.log('  ok')
  } catch (e) {
    failed++
    console.error(`  COULD NOT CHECK: ${e.message}`)
  }
}
console.log(`${count.error} error(s), ${count.warning} warning(s), ${count.note} note(s)${failed ? `, ${failed} not checked` : ''}`)
if (count.error || failed) process.exitCode = 1
await db.destroy()
