// This UI's own bookkeeping about subordinates (the subordinates table): which tenant each one
// belongs to, and which entity types it has, i.e. which metadata to fetch and check for it.
// None of this is published in the Subordinate Statements.
import {db} from '../db.js'

const table = () => db('subordinates')

function fromRow(row) {
  return {
    tenant: row.tenant ?? null,
    entityTypes: row.entity_types == null ? null : JSON.parse(row.entity_types),
  }
}

// All subordinates' info, by subordinate id
export async function allSubordinateInfo() {
  const rows = await table().select('subordinate_id', 'tenant', 'entity_types')
  return new Map(rows.map(row => [String(row.subordinate_id), fromRow(row)]))
}

export async function subordinateInfo(subId) {
  const row = await table().where({subordinate_id: String(subId)}).first()
  return row ? fromRow(row) : {tenant: null, entityTypes: null}
}

export async function subordinateTenant(subId) {
  return (await subordinateInfo(subId)).tenant
}

// Tenants that have at least one subordinate
export async function subordinateTenants() {
  return table().whereNotNull('tenant').distinct().pluck('tenant')
}

export async function subordinateIdsInTenant(tenant) {
  const ids = await table().where({tenant}).pluck('subordinate_id')
  return new Set(ids.map(String))
}

// Sets the given fields ({tenant}, {entityTypes} or both) and keeps the others
export async function updateSubordinateInfo(subId, {tenant, entityTypes}) {
  const changes = {}
  if (tenant !== undefined) changes.tenant = tenant
  if (entityTypes !== undefined) changes.entity_types = entityTypes == null ? null : JSON.stringify(entityTypes)
  if (!Object.keys(changes).length) return
  changes.updated_at = db.fn.now()
  await table()
    .insert({subordinate_id: String(subId), ...changes})
    .onConflict('subordinate_id')
    .merge(Object.keys(changes))
}

// When a subordinate is replaced by a new one (its identifier changed), its info moves along
export async function moveSubordinateInfo(oldId, newId) {
  await db.transaction(async trx => {
    const row = await trx('subordinates').where({subordinate_id: String(oldId)}).first()
    if (!row) return
    await trx('subordinates').where({subordinate_id: String(newId)}).delete()
    await trx('subordinates').where({subordinate_id: String(oldId)}).update({subordinate_id: String(newId)})
  })
}

export async function deleteSubordinateInfo(subId) {
  await table().where({subordinate_id: String(subId)}).delete()
}

// Validates and normalizes a list of entity type identifiers. Returns {entityTypes} or {error}.
export function parseEntityTypes(value) {
  if (!Array.isArray(value)) return {error: 'entity_types must be an array of entity type identifiers'}
  const types = []
  for (const item of value) {
    const type = typeof item === 'string' ? item.trim() : ''
    if (!/^[a-z][a-z0-9_]*$/.test(type)) {
      return {error: `invalid entity type identifier: ${JSON.stringify(item)}`}
    }
    if (!types.includes(type)) types.push(type)
  }
  return {entityTypes: types}
}

// The entity types an old Subordinate Statement recorded in its non-standard "roles" metadata,
// e.g. {"issuer": "openid_credential_issuer"}
export function entityTypesFromRoles(roles) {
  if (!roles || typeof roles !== 'object') return null
  return parseEntityTypes(Object.values(roles)).entityTypes ?? null
}
