// Makes signed Entity Configurations for the tests
import {createPrivateKey, generateKeyPairSync, sign} from 'node:crypto'

// {publicJwk, privateJwk} of a new Federation Entity Key
export function makeKey(kid) {
  const {publicKey, privateKey} = generateKeyPairSync('ec', {namedCurve: 'P-256'})
  const members = {kid, alg: 'ES256', use: 'sig'}
  return {publicJwk: {...publicKey.export({format: 'jwk'}), ...members}, privateJwk: {...privateKey.export({format: 'jwk'}), ...members}}
}

// claims override the defaults; keys are the public keys it lists, by default the signer's
export function signEntityConfiguration(identifier, key, {keys = [key.publicJwk], ...claims} = {}) {
  const now = Math.floor(Date.now() / 1000)
  const payload = {
    iss: identifier, sub: identifier, iat: now, exp: now + 3600,
    jwks: {keys}, metadata: {}, authority_hints: ['https://ta.example'], ...claims,
  }
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const input = `${encode({typ: 'entity-statement+jwt', alg: 'ES256', kid: key.publicJwk.kid})}.${encode(payload)}`
  const privateKey = createPrivateKey({key: key.privateJwk, format: 'jwk'})
  return `${input}.${sign('sha256', Buffer.from(input), {key: privateKey, dsaEncoding: 'ieee-p1363'}).toString('base64url')}`
}
