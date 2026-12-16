import {lookup} from 'node:dns/promises'
import {BlockList, isIP} from 'node:net'

// Addresses the server must never fetch on a user's behalf: loopback, private,
// link-local (incl. cloud metadata at 169.254.169.254), CGNAT, multicast, reserved.
const blocked = new BlockList()
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) blocked.addSubnet(net, prefix, 'ipv4')
for (const [net, prefix] of [
  // No ::ffff:0:0/96 rule: BlockList would match it against every IPv4 address.
  // IPv4-mapped addresses are unwrapped in isBlockedAddress instead.
  ['::', 128], ['::1', 128], ['64:ff9b::', 96],
  ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
]) blocked.addSubnet(net, prefix, 'ipv6')

const MAX_REDIRECTS = 5

export class UnsafeUrlError extends Error {
  name = 'UnsafeUrlError'
}

export function isHttpsUrl(value) {
  try {
    return new URL(value).protocol === 'https:'
  } catch {
    return false
  }
}

export function isBlockedAddress(address) {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address)
  if (mapped) address = mapped[1]
  const family = isIP(address)
  if (!family) return true
  return blocked.check(address, family === 4 ? 'ipv4' : 'ipv6')
}

export async function assertPublicHttpsUrl(value) {
  if (!isHttpsUrl(value)) throw new UnsafeUrlError(`Only https URLs are allowed: ${value}`)
  const {hostname} = new URL(value)
  const host = hostname.replace(/^\[|\]$/g, '')
  const addresses = isIP(host)
    ? [{address: host}]
    : await lookup(host, {all: true}).catch(() => { throw new UnsafeUrlError(`Cannot resolve ${host}`) })
  if (addresses.some(a => isBlockedAddress(a.address))) {
    throw new UnsafeUrlError(`Refusing to fetch a non-public address: ${host}`)
  }
}

// fetch() for user-supplied URLs: https only, public addresses only, and every
// redirect hop is checked again. DNS rebinding between the check and the
// connection is not prevented; that needs a pinned-address agent.
export async function safeFetch(url, options = {}) {
  let current = url
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    await assertPublicHttpsUrl(current)
    const resp = await fetch(current, {...options, redirect: 'manual'})
    const location = resp.headers.get('location')
    if (resp.status >= 300 && resp.status < 400 && location) {
      current = new URL(location, current).toString()
      continue
    }
    return resp
  }
  throw new UnsafeUrlError(`Too many redirects: ${url}`)
}
