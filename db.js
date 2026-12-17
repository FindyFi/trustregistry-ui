import {readFile, rename} from 'node:fs/promises'
import Knex from 'knex'

const isPostgres = process.env.DB_TYPE === 'postgres' || !!process.env.DATABASE_URL

export const db = Knex(isPostgres ? {
  client: 'pg',
  connection: process.env.DATABASE_URL,
} : {
  client: 'better-sqlite3',
  connection: { filename: process.env.DB_PATH || 'users.db' },
  useNullAsDefault: true,
})

// Where subordinates' tenants were kept before the subordinates table
const TENANT_MAP_FILE = 'tenant-map.json'

export async function initDb() {
  if (!await db.schema.hasTable('users')) {
    await db.schema.createTable('users', t => {
      t.increments('id')
      t.text('username').notNullable().unique()
      t.text('password_hash').notNullable()
      t.text('tenant_username').nullable()   // null = super-admin (all tenants)
      t.boolean('is_admin').notNullable().defaultTo(false)
      t.timestamp('created_at').defaultTo(db.fn.now())
    })
    console.log('Created users table')
  }
  // This UI's own bookkeeping about each subordinate. None of it is published by the registry.
  if (!await db.schema.hasTable('subordinates')) {
    await db.schema.createTable('subordinates', t => {
      t.text('subordinate_id').primary()      // the registry's subordinate id
      t.text('tenant').nullable()             // null = not in any tenant
      t.text('entity_types').nullable()       // JSON array, e.g. ["openid_credential_issuer"]; null = not recorded
      t.timestamp('updated_at').defaultTo(db.fn.now())
    })
    console.log('Created subordinates table')
  }
  if (!await db.schema.hasColumn('subordinates', 'checks')) {
    // JSON {checked_at, findings} of the latest check; null = not checked since the subordinate was last saved
    await db.schema.alterTable('subordinates', t => { t.text('checks').nullable() })
  }
  await importTenantMap()
}

// One-time import of tenant-map.json into the subordinates table. The file is then renamed,
// so that it is not imported again and nobody mistakes it for the live data.
async function importTenantMap() {
  let map
  try {
    map = JSON.parse(await readFile(TENANT_MAP_FILE, 'utf8'))
  } catch (e) {
    if (e.code === 'ENOENT') return
    throw new Error(`Could not import ${TENANT_MAP_FILE}: ${e.message}`)
  }
  const rows = Object.entries(map)
    .filter(([, tenant]) => typeof tenant === 'string' && tenant.trim())
    .map(([subordinate_id, tenant]) => ({subordinate_id, tenant: tenant.trim()}))
  await db.transaction(async trx => {
    for (const row of rows) {
      // a tenant already in the table wins over the file
      await trx('subordinates').insert(row).onConflict('subordinate_id').ignore()
    }
  })
  const imported = `${TENANT_MAP_FILE}.imported`
  await rename(TENANT_MAP_FILE, imported)
  console.log(`Imported ${rows.length} subordinate tenant(s) from ${TENANT_MAP_FILE}; renamed it to ${imported}`)
}
