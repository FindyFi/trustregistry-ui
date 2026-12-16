#!/usr/bin/env node
// Moves the entity types that older versions recorded as a non-standard "roles" entry in the
// Subordinate Statements' metadata into this UI's database, then deletes the "roles" entries and
// republishes the statements. Without --apply, only reports what it would do.
import {parseArgs} from 'node:util'
import {AdminClient} from '../lib/admin-client.js'
import {db, initDb} from '../db.js'
import {subordinateInfo, updateSubordinateInfo, entityTypesFromRoles} from '../lib/subordinate-info.js'

const {values} = parseArgs({options: {apply: {type: 'boolean', default: false}}})
const apply = values.apply

const {API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET} = process.env
if (!API_URL || !AUTH_URL || !CLIENT_ID || !CLIENT_SECRET) {
  console.error('Missing one of the required environment variables: API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET')
  process.exit(1)
}

const oidf = new AdminClient(API_URL, {authUrl: AUTH_URL, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET})
if (apply) await initDb()

let changed = 0
for (const sub of await oidf.getSubordinates()) {
  const metadata = await oidf.getSubordinateMetadata(sub.id)
  const roleEntries = metadata.filter(m => m.key === 'roles')
  if (!roleEntries.length) continue
  changed++
  const fromRoles = [...new Set(roleEntries.flatMap(m => entityTypesFromRoles(m.metadata) ?? []))]
  const recorded = apply ? (await subordinateInfo(sub.id)).entityTypes : null
  const keep = recorded ?? fromRoles
  console.log(`${sub.id} ${sub.identifier}`)
  console.log(`  roles: ${roleEntries.map(m => JSON.stringify(m.metadata)).join(', ')}`)
  if (!apply) {
    console.log(`  would record entity types ${JSON.stringify(fromRoles)} (unless some are recorded already), delete roles and republish`)
    continue
  }
  if (recorded == null) await updateSubordinateInfo(sub.id, {entityTypes: keep})
  console.log(`  entity types: ${JSON.stringify(keep)}${recorded == null ? ' (recorded)' : ' (already recorded)'}`)
  for (const entry of roleEntries) {
    await oidf.deleteSubordinateMetadataEntry(sub.id, entry.id)
  }
  await oidf.publishSubordinateStatement(sub.id)
  console.log('  deleted roles and republished the statement')
}

// Older versions never wrote "roles" to account metadata, but report any, since the registry
// publishes account metadata in the Entity Configurations it hosts
for (const acc of await oidf.accounts()) {
  const metadata = await oidf.getMetadata(acc.username === 'root' ? null : acc.username)
  if (metadata?.some(m => m.key === 'roles')) {
    console.log(`Note: account ${acc.username} (${acc.identifier}) has "roles" in its own metadata; not changed`)
  }
}

console.log(changed
  ? `${changed} subordinate(s) ${apply ? 'migrated' : 'to migrate; run again with --apply to make the changes'}`
  : 'No subordinate has a roles entry')
await db.destroy()
