// Checks whether a subordinate's Trust Chain works and what in it needs attention
// (docs/design/subordinate-statements.md, 5.1 and 5.3).
//
// A finding is {level, code, message, detail?}:
// - level: "error" (the Trust Chain doesn't work), "warning" (someone has to do something) or
//   "note" (worth a look, may be deliberate);
// - message: one of MESSAGES, which public/translations.json translates;
// - detail: names, URLs and reasons, which are not translated.
import {isDeepStrictEqual} from 'node:util'
import {fetchEntityConfiguration, fetchPublished, fetchPublishedStatement, parseEntityConfiguration, sameContent, shareKey} from './entity-configuration.js'
import {safeFetch} from './safe-fetch.js'
import {splitMetadata} from './statement-metadata.js'

const LINK_TIMEOUT_MS = 10_000

const MESSAGES = {
  no_entity_configuration: ['error', 'Its Entity Configuration could not be read'],
  invalid_entity_configuration: ['error', 'Its Entity Configuration is not valid'],
  signing_key_missing: ['error', 'The key that signs its Entity Configuration is not in our statement'],
  authority_hint_missing: ['error', "Its authority_hints don't include our Trust Anchor"],
  no_statement: ['error', 'We have not published a statement about it'],
  statement_expired: ['error', 'Our statement has expired'],
  statement_expiring: ['warning', 'Our statement expires soon'],
  copy_expiring: ['warning', 'Its copy of the Entity Configuration that we signed expires soon'],
  not_installed: ['warning', 'It does not serve the latest Entity Configuration that we signed'],
  new_key: ['warning', 'Its Entity Configuration has keys that are not in our statement'],
  old_key: ['warning', 'Our statement has keys that are not in its Entity Configuration'],
  entity_type_missing: ['warning', 'Its Entity Configuration lacks some of the selected roles'],
  broken_link: ['warning', 'A link does not work'],
  value_differs: ['note', 'Our statement overrides a different value of its own'],
}

function finding(code, detail) {
  const [level, message] = MESSAGES[code]
  return {level, code, message, ...(detail && {detail})}
}

// fetchEntityConfiguration, but an address that can't be fetched is reported like a missing one
export async function readEntityConfiguration(identifier) {
  try {
    return await fetchEntityConfiguration(identifier)
  } catch (e) {
    if (e.name === 'UnsafeUrlError') return {missing: e.message}
    throw e
  }
}

// Resolvers find a key by its kid, so that has to be the same too
const hasKey = (keys, key) => keys.some(candidate => candidate.kid === key.kid && shareKey([candidate], [key]))
const show = value => {
  const text = JSON.stringify(value)
  return text.length > 200 ? `${text.slice(0, 200)}…` : text
}
// https://a.example and https://a.example/ are the same address
const normalized = value => typeof value === 'string' && URL.canParse(value) ? new URL(value).href : value
const sameValue = (a, b) => isDeepStrictEqual(normalized(a), normalized(b))
const kids = keys => keys.map(key => key.kid || '(no kid)').join(', ')

// What prevents a Trust Chain from the Entity Configuration, as readEntityConfiguration returned it,
// to the Trust Anchor whose statement has these keys
export function chainProblems(config, keys, trustAnchor) {
  if (config.missing) return [finding('no_entity_configuration', config.missing)]
  if (config.invalid) return [finding('invalid_entity_configuration', config.invalid)]
  const problems = []
  if (!hasKey(keys, config.signer)) problems.push(finding('signing_key_missing', kids([config.signer])))
  const hints = config.payload.authority_hints
  if (!Array.isArray(hints) || !hints.includes(trustAnchor)) problems.push(finding('authority_hint_missing', trustAnchor))
  return problems
}

// Less than a tenth of the lifetime is left, so this works for lifetimes of a day and of a year
function expiresSoon({iat, exp}) {
  return exp - Date.now() / 1000 < (exp - iat) / 10
}
const date = seconds => new Date(seconds * 1000).toISOString().slice(0, 10)

// Why a link doesn't work, or null if it does or can't be told
async function linkProblem(link) {
  if (typeof link !== 'string' || !URL.canParse(link)) return 'not a valid URL'
  const {protocol, hostname} = new URL(link)
  if (protocol === 'data:') return null // an embedded logo
  if (/(^|\.)example\.(com|net|org)$/.test(hostname)) return 'a placeholder address'
  try {
    const resp = await safeFetch(link, {signal: AbortSignal.timeout(LINK_TIMEOUT_MS)})
    await resp.body?.cancel()
    // others, e.g. 403 and 429, may only mean that the site doesn't like automated requests
    return [404, 410].includes(resp.status) || resp.status >= 500 ? `returned ${resp.status}` : null
  } catch (e) {
    return e.name === 'UnsafeUrlError' ? e.message : 'did not respond'
  }
}

// The links among the parameters the Trust Anchor asserts, as {url: [names of the parameters]}
function assertedLinks(metadata) {
  const links = new Map()
  const add = (link, name) => links.set(link, [...links.get(link) || [], name])
  for (const [type, parameters] of Object.entries(splitMetadata(metadata).asserted)) {
    for (const [name, value] of Object.entries(parameters)) {
      if (name.split('#')[0].endsWith('_uri')) add(value, `${type}.${name}`)
      if (name === 'display' && Array.isArray(value)) {
        for (const entry of value) if (entry?.logo?.uri) add(entry.logo.uri, `${type}.display logo`)
      }
    }
  }
  return links
}

async function linkFindings(metadata) {
  const results = await Promise.all([...assertedLinks(metadata)].map(async ([link, names]) => {
    const problem = await linkProblem(link)
    return problem && finding('broken_link', `${names.join(', ')}: ${link} (${problem})`)
  }))
  return results.filter(Boolean)
}

// Checks a subordinate {identifier} as others see it, from its published statement.
// registryKeys are the keys in its registry account, if it has one, and accountName the account's name;
// entityTypes are the ones recorded in this UI's database, if any.
// Returns the findings, the most serious first. Throws if the registry doesn't respond.
export async function checkSubordinate(identifier, {trustAnchor, registryKeys = [], accountName = null, entityTypes = null}) {
  const [statement, config] = await Promise.all([
    fetchPublishedStatement(trustAnchor, identifier),
    readEntityConfiguration(identifier),
  ])
  const findings = []
  const keys = statement?.jwks?.keys || []
  if (!statement) findings.push(finding('no_statement'))
  else if (!(statement.exp > Date.now() / 1000)) findings.push(finding('statement_expired', date(statement.exp)))
  else if (expiresSoon(statement)) findings.push(finding('statement_expiring', date(statement.exp)))

  // without a statement, its missing keys are not a separate problem
  findings.push(...chainProblems(config, keys, trustAnchor).filter(({code}) => statement || code !== 'signing_key_missing'))

  if (!config.missing && !config.invalid) {
    const {payload, signer} = config
    const own = payload.metadata || {}
    if (statement) {
      const ownKeys = payload.jwks.keys.filter(key => key && typeof key === 'object')
      const newKeys = ownKeys.filter(key => !hasKey(keys, key) && key !== signer)
      if (newKeys.length) findings.push(finding('new_key', kids(newKeys)))
      const oldKeys = keys.filter(key => !hasKey(ownKeys, key))
      if (oldKeys.length) findings.push(finding('old_key', kids(oldKeys)))
    }
    if (shareKey(registryKeys, [signer])) {
      if (expiresSoon(payload)) findings.push(finding('copy_expiring', date(payload.exp)))
      const jwt = await fetchPublished(trustAnchor, accountName)
      const published = jwt ? parseEntityConfiguration(jwt, identifier) : {}
      if (!published.payload || !sameContent(published.payload, payload)) findings.push(finding('not_installed'))
    }
    const missingTypes = (entityTypes || []).filter(type => !Object.hasOwn(own, type))
    if (missingTypes.length) findings.push(finding('entity_type_missing', missingTypes.join(', ')))

    // what a resolver ends up with: the statement's parameters, for the entity types the entity has, over its own
    const resolved = {}
    for (const [type, parameters] of Object.entries(own)) {
      const asserted = statement?.metadata?.[type] || {}
      resolved[type] = {...parameters, ...asserted}
      for (const [name, value] of Object.entries(asserted)) {
        if (parameters && Object.hasOwn(parameters, name) && !sameValue(parameters[name], value)) {
          findings.push(finding('value_differs', `${type}.${name}: ${show(value)} / ${show(parameters[name])}`))
        }
      }
    }
    findings.push(...await linkFindings(resolved))
  }
  const levels = ['error', 'warning', 'note']
  return findings.sort((a, b) => levels.indexOf(a.level) - levels.indexOf(b.level))
}
