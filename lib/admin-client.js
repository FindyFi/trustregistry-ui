import {Admin} from '@findyfi/trustregistry-admin'

const TOKEN_TIMEOUT_MS = 10_000

/**
 * Admin API client that makes sure it has a valid access token before each request.
 *
 * The base class renews the token from a timer that is only re-armed on success, so a
 * single failed renewal leaves it sending an expired token until the process is restarted.
 * Here a failed renewal only fails the requests waiting for it; the next one tries again.
 */
export class AdminClient extends Admin {
  #credentials
  #renewAt = 0
  #pending = null

  constructor(apiUrl, {authUrl, clientId, clientSecret, scope = 'email'}) {
    super(apiUrl)
    this.#credentials = {authUrl, clientId, clientSecret, scope}
  }

  // Concurrent callers share one token request
  authenticate() {
    this.#pending ??= this.#fetchToken().finally(() => { this.#pending = null })
    return this.#pending
  }

  async #fetchToken() {
    const {authUrl, clientId, clientSecret, scope} = this.#credentials
    const requestedAt = Date.now()
    let result
    try {
      const resp = await fetch(authUrl, {
        method: 'POST',
        body: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: clientId,
          client_secret: clientSecret,
          scope,
        }),
        signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
      })
      if (!resp.ok) throw new Error(`HTTP status ${resp.status}`)
      result = await resp.json()
      if (!result.access_token) throw new Error('no access_token in the response')
    } catch (e) {
      throw new Error(`Authentication to the Trust Registry API failed: ${e.message}`, {cause: e})
    }
    this.apiKey = result.access_token
    // Renew a little early, so that a token doesn't expire on its way to the API
    const ttl = (Number(result.expires_in) || 60) * 1000
    this.#renewAt = requestedAt + ttl - Math.min(30_000, ttl / 5)
    return this.apiKey
  }

  async request(...args) {
    if (Date.now() >= this.#renewAt) await this.authenticate()
    const usedKey = this.apiKey
    try {
      return await super.request(...args)
    } catch (e) {
      // The API can reject a token before its expiry, e.g. after a key rotation.
      // A 401 means the request was not carried out, so it is safe to repeat once.
      if (!/Status code: 401$/.test(e.message)) throw e
      if (this.apiKey === usedKey) await this.authenticate()
      return super.request(...args)
    }
  }
}
