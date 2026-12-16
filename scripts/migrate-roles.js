#!/usr/bin/env node
// Moves the entity types that older versions recorded as a non-standard "roles" entry in the
// Subordinate Statements' metadata into this UI's database, then deletes the "roles" entries and
// republishes the statements. Without --apply, only reports what it would do. With it, first saves
// the data it is going to change in roles-backup-<time>.json in the current directory.
import {writeFile} from 'node:fs/promises'
import path from 'node:path'
import {parseArgs} from 'node:util'
import {Admin} from '@findyfi/trustregistry-admin'
import {db, initDb} from '../db.js'
import {subordinateInfo, updateSubordinateInfo, entityTypesFromRoles} from '../lib/subordinate-info.js'

const {values} = parseArgs({options: {apply: {type: 'boolean', default: false}}})
const apply = values.apply

const {API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET} = process.env
if (!API_URL || !AUTH_URL || !CLIENT_ID || !CLIENT_SECRET) {
  console.error('Missing one of the required environment variables: API_URL, AUTH_URL, CLIENT_ID, CLIENT_SECRET')
  process.exit(1)
}

const oidf = new Admin(API_URL)
await oidf.authenticate(AUTH_URL, CLIENT_ID, CLIENT_SECRET)

// Read everything first, so that the backup is complete before anything changes
const toMigrate = []
for (const sub of await oidf.getSubordinates()) {
  const metadata = await oidf.getSubordinateMetadata(sub.id)
  const roleEntries = metadata.filter(m => m.key === 'roles')
  if (!roleEntries.length) continue
  const types = [...new Set(roleEntries.flatMap(m => entityTypesFromRoles(m.metadata) ?? []))]
  // An empty "roles" means that nobody ticked the roles, not that the entity has no types
  toMigrate.push({sub, metadata, roleEntries, entityTypes: types.length ? types : null})
}

if (apply && toMigrate.length) {
  const backup = []
  for (const {sub, metadata} of toMigrate) {
    backup.push({
      ...sub,
      metadata,
      jwks: await oidf.getSubordinateJWKS(sub.id),
      statement: await oidf.getSubordinateStatement(sub.id),
    })
  }
  const file = `roles-backup-${new Date().toISOString().replace(/[:.]/g, '-')}.json`
  await writeFile(file, JSON.stringify(backup, null, 2) + '\n', {flag: 'wx'})
  console.log(`Saved the current data of ${backup.length} subordinate(s) to ${path.resolve(file)}`)
}
if (apply) await initDb()

let failed = null
for (const {sub, roleEntries, entityTypes} of toMigrate) {
  console.log(`${sub.id} ${sub.identifier}`)
  console.log(`  roles: ${roleEntries.map(m => JSON.stringify(m.metadata)).join(', ')}`)
  if (!apply) {
    const record = entityTypes
      ? `record entity types ${JSON.stringify(entityTypes)} (unless some are recorded already)`
      : 'leave the entity types unrecorded'
    console.log(`  would ${record}, delete roles and republish`)
    continue
  }
  try {
    const recorded = (await subordinateInfo(sub.id)).entityTypes
    if (recorded == null && entityTypes) await updateSubordinateInfo(sub.id, {entityTypes})
    console.log(`  entity types: ${recorded != null
      ? `${JSON.stringify(recorded)} (already recorded)`
      : entityTypes ? `${JSON.stringify(entityTypes)} (recorded)` : 'not recorded'}`)
    for (const entry of roleEntries) {
      await oidf.deleteSubordinateMetadataEntry(sub.id, entry.id)
    }
    await oidf.publishSubordinateStatement(sub.id)
    console.log('  deleted roles and republished the statement')
  } catch (e) {
    // Stop here: a problem with one is likely to affect the rest too
    failed = sub
    console.error(`  FAILED: ${e.message}`)
    break
  }
}

// Older versions never wrote "roles" to account metadata, but report any, since the registry
// publishes account metadata in the Entity Configurations it hosts
for (const acc of await oidf.accounts()) {
  const metadata = await oidf.getMetadata(acc.username === 'root' ? null : acc.username)
  if (metadata?.some(m => m.key === 'roles')) {
    console.log(`Note: account ${acc.username} (${acc.identifier}) has "roles" in its own metadata; not changed`)
  }
}

if (failed) {
  console.error(`Stopped at ${failed.identifier}. Its "roles" may be deleted but its statement not republished,
and running this again would then skip it. Open it in the UI with Edit and save it, which republishes the
statement, and then run this again for the rest.`)
  process.exitCode = 1
} else {
  console.log(toMigrate.length
    ? `${toMigrate.length} subordinate(s) ${apply ? 'migrated' : 'to migrate; run again with --apply to make the changes'}`
    : 'No subordinate has a roles entry')
}
await db.destroy()
