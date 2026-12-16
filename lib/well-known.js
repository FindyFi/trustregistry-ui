// The protocol metadata an entity serves at .well-known, apart from its Entity Configuration
import {isDeepStrictEqual} from 'node:util'
import {safeFetch} from './safe-fetch.js'

const TIMEOUT_MS = 10_000

// Entity types that have such metadata
const WELL_KNOWN = {
  oauth_authorization_server: 'oauth-authorization-server',
  openid_provider: 'openid-configuration',
  openid_credential_issuer: 'openid-credential-issuer',
  openid_credential_verifier: 'openid-credential-verifier',
}

// Returns the metadata, or null if the entity doesn't serve any for this entity type.
// Throws UnsafeUrlError if the identifier can't or mustn't be fetched.
export async function fetchWellKnown(identifier, entityType) {
  if (!Object.hasOwn(WELL_KNOWN, entityType)) return null
  const name = WELL_KNOWN[entityType]
  const {origin, pathname} = new URL(identifier)
  const path = pathname.replace(/\/$/, '')
  // first the "modern" location, then the legacy one
  const urls = new Set([`${origin}/.well-known/${name}${path}`, `${origin}${path}/.well-known/${name}`])
  for (const url of urls) {
    try {
      const resp = await safeFetch(url, {headers: {Accept: 'application/json'}, signal: AbortSignal.timeout(TIMEOUT_MS)})
      if (!resp.ok) continue
      const metadata = await resp.json()
      if (metadata && typeof metadata === 'object' && !Array.isArray(metadata)) return metadata
    } catch (e) {
      if (e.name === 'UnsafeUrlError') throw e
      console.warn(`Could not get metadata from ${url}: ${e.message}`)
    }
  }
  return null
}

// The parameters whose values differ: [{parameter, entity_configuration, well_known}], where a value
// that is missing from one of them is left out
export function metadataDifferences(entityConfiguration, wellKnown) {
  const names = [...new Set([...Object.keys(entityConfiguration), ...Object.keys(wellKnown)])].sort()
  return names
    .filter(name => !isDeepStrictEqual(entityConfiguration[name], wellKnown[name]))
    .map(name => ({parameter: name, entity_configuration: entityConfiguration[name], well_known: wellKnown[name]}))
}
