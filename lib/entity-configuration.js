// Fetches and checks Entity Configurations, and tells whose key signed them.
import {createPublicKey, verify} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {safeFetch} from './safe-fetch.js'

const WELL_KNOWN = '/.well-known/openid-federation'
const TIMEOUT_MS = 10_000

const HASHES = {
  ES256: 'sha256', ES384: 'sha384', ES512: 'sha512',
  RS256: 'sha256', RS384: 'sha384', RS512: 'sha512',
  EdDSA: null, Ed25519: null,
}

export const entityConfigurationUrl = identifier => identifier.replace(/\/$/, '') + WELL_KNOWN

// Identifies a key by its public key material, since a kid is only a label
const keyMaterial = ({kty, crv, x, y, n, e}) => JSON.stringify([kty, crv, x, y, n, e])

export function shareKey(keysA, keysB) {
  const materials = new Set((keysA || []).map(keyMaterial))
  return (keysB || []).some(key => materials.has(keyMaterial(key)))
}

function decodePart(part) {
  const value = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'))
  if (!value || typeof value !== 'object') throw new Error('not an object')
  return value
}

function signatureIsValid(jwt, alg, jwk) {
  if (!Object.hasOwn(HASHES, alg)) return false
  const [header, payload, signature] = jwt.split('.')
  try {
    const key = {key: createPublicKey({key: jwk, format: 'jwk'}), dsaEncoding: 'ieee-p1363'}
    return verify(HASHES[alg], Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, 'base64url'))
  } catch {
    return false // e.g. a key of the wrong type for the alg
  }
}

// Parses an Entity Configuration and checks what can be checked from itself: that it is about
// this entity, is in force, and is signed by one of its own keys.
// Returns {jwt, header, payload, signer}, where signer is the JWK that signed it, or {invalid: reason}.
export function parseEntityConfiguration(text, identifier) {
  const jwt = text.trim()
  let header, payload
  try {
    const parts = jwt.split('.')
    if (parts.length !== 3) throw new Error('not a JWT')
    header = decodePart(parts[0])
    payload = decodePart(parts[1])
  } catch {
    return {invalid: 'it is not a JWT'}
  }
  if (payload.iss !== identifier || payload.sub !== identifier) {
    return {invalid: `its iss and sub are not ${identifier}`}
  }
  if (!(payload.exp > Date.now() / 1000)) return {invalid: 'it has expired', header}
  const keys = Array.isArray(payload.jwks?.keys) ? payload.jwks.keys : []
  const signer = keys.find(key => key?.kid === header.kid)
  if (!signer || !signatureIsValid(jwt, header.alg, signer)) {
    return {invalid: 'it is not signed by a key in its own jwks'}
  }
  return {jwt, header, payload, signer}
}

// The Entity Configuration the entity itself serves: the result of parseEntityConfiguration, or
// {missing: reason}. Throws UnsafeUrlError if the identifier can't or mustn't be fetched.
export async function fetchEntityConfiguration(identifier) {
  let text
  try {
    const resp = await safeFetch(entityConfigurationUrl(identifier), {signal: AbortSignal.timeout(TIMEOUT_MS)})
    if (!resp.ok) return {missing: `${entityConfigurationUrl(identifier)} returned ${resp.status}`}
    text = await resp.text()
  } catch (e) {
    if (e.name === 'UnsafeUrlError') throw e
    return {missing: `${entityConfigurationUrl(identifier)} did not respond`}
  }
  return parseEntityConfiguration(text, identifier)
}

// The Entity Configuration the registry has published for an account, as a JWT, or null if none
export async function fetchPublished(publicUrl, username) {
  const base = publicUrl.replace(/\/$/, '')
  const url = entityConfigurationUrl(username ? `${base}/${encodeURIComponent(username)}` : base)
  const resp = await fetch(url, {signal: AbortSignal.timeout(TIMEOUT_MS)})
  if (resp.status === 404) return null
  if (!resp.ok) throw new Error(`${url} returned ${resp.status}`)
  return (await resp.text()).trim()
}

// Whether two Entity Configurations say the same; iat and exp change every time one is signed
export function sameContent(payloadA, payloadB) {
  const content = ({iat, exp, ...rest}) => rest
  return isDeepStrictEqual(content(payloadA), content(payloadB))
}

// The claims of the Subordinate Statement that the registry has published about an entity, or null if none
export async function fetchPublishedStatement(publicUrl, identifier) {
  const url = `${publicUrl.replace(/\/$/, '')}/fetch?sub=${encodeURIComponent(identifier)}`
  const resp = await fetch(url, {signal: AbortSignal.timeout(TIMEOUT_MS), cache: 'no-store'})
  if (resp.status === 404) return null
  if (!resp.ok) throw new Error(`${url} returned ${resp.status}`)
  return decodePart((await resp.text()).trim().split('.')[1])
}
