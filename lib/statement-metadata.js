// What the Trust Anchor asserts in a Subordinate Statement's metadata
// (docs/design/subordinate-statements.md, 5.3). Each parameter overrides the entity's own value for
// everyone who resolves its Trust Chain, so only parameters that are checked at onboarding belong here.
// Never add endpoints, keys, algorithms or credential configurations: copies of them go stale and
// break the entity.
const ASSERTED = {
  federation_entity: ['display_name', 'organization_name', 'organization_uri', 'policy_uri', 'contacts'],
  openid_credential_verifier: ['client_name', 'logo_uri', 'tos_uri', 'policy_uri'],
  openid_credential_issuer: ['display'],
}

// Includes the language variants, e.g. client_name#fi
const isAsserted = (type, parameter) =>
  Object.hasOwn(ASSERTED, type) && ASSERTED[type].includes(parameter.split('#')[0])

// Splits metadata into what goes into the statement and the names of what doesn't:
// {asserted: {type: {parameter: value}}, leftOut: ["type" or "type.parameter"]}
export function splitMetadata(metadata) {
  const asserted = {}
  const leftOut = []
  for (const [type, parameters] of Object.entries(metadata || {})) {
    const entries = parameters && typeof parameters === 'object' ? Object.entries(parameters) : []
    const kept = entries.filter(([name]) => isAsserted(type, name))
    if (!kept.length) {
      leftOut.push(type)
      continue
    }
    asserted[type] = Object.fromEntries(kept)
    leftOut.push(...entries.filter(([name]) => !isAsserted(type, name)).map(([name]) => `${type}.${name}`))
  }
  return {asserted, leftOut}
}
