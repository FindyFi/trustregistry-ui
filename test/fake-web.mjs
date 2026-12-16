// Preloaded into the app and scripts under test (node --import): sends every request to
// https://<name>.example to the fake registry's /_web/<host>/<path> instead of the Internet.
// Needs FAKE_WEB_URL.
import dns from 'node:dns/promises'
import {syncBuiltinESMExports} from 'node:module'

const realLookup = dns.lookup
dns.lookup = async (host, options) =>
  host.endsWith('.example') ? [{address: '93.184.216.34', family: 4}] : realLookup(host, options)
syncBuiltinESMExports()

const realFetch = globalThis.fetch
globalThis.fetch = (input, options) => {
  const url = new URL(input)
  if (url.protocol !== 'https:' || !url.hostname.endsWith('.example')) return realFetch(input, options)
  return realFetch(`${process.env.FAKE_WEB_URL}/_web/${url.hostname}${url.pathname}${url.search}`, options)
}
