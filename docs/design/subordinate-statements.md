# Subordinate Statements: what the Trust Anchor signs

Status: proposal for review, 16 December 2026.
Scope: the Subordinate Statements that `https://findy.trustregistry.eu` publishes about its subordinates, and what this UI writes into them.
Out of scope: approving entities as issuers or verifiers. That will use Trust Marks once the Sphereon server can be upgraded (section 5.5).

## Summary

| Claim | Today | Proposed | When |
| --- | --- | --- | --- |
| `iss`, `sub`, `iat`, `source_endpoint` | Set by the server | Unchanged | — |
| `jwks` | The subject's Federation Entity Keys | Unchanged, but checked before publishing and monitored afterwards | Now |
| `metadata`, protocol types (`openid_credential_issuer`, `openid_provider`, …) | Full copies of the entity's metadata | Nothing | Now (UI change + migration) |
| `metadata.federation_entity` | All the form fields | Only the fields the Trust Anchor vouches for (Q1) | Now |
| `metadata.roles` | A made-up entity type | Removed; the entity types are kept in this UI's database | Branch `subordinate-info` |
| `metadata_policy` | Always `{}` | A federation-wide policy, only if the federation agrees on concrete requirements | After the server upgrade |
| `metadata_policy_crit` | Always `{}`, which the spec doesn't allow | Omitted | After the server upgrade, or a patch to the deployed version (Q5) |
| `constraints` | Not supported by the server | Not used; revisit if we admit Intermediates | After the server upgrade |
| `exp` | 365 days, fixed in the server | Days, with the UI re-signing every statement daily (Q4) | After the server upgrade |

## 1. Principle

A Subordinate Statement is the Trust Anchor's signed assertion about its subject. Everything in it is published to every federation participant, and resolvers apply it:

- `metadata` overrides the subject's own values, parameter by parameter.
- `metadata_policy` and `constraints` restrict the subject's metadata.

So a statement should contain only what the Trust Anchor deliberately asserts and will keep up to date. The rest goes elsewhere:

- **Data the entity owns,** such as its protocol metadata, stays in the entity's own Entity Configuration.
- **This UI's own bookkeeping,** such as a subordinate's tenant, the entity types to fetch and check, and labels for the list, stays in this UI's database.

## 2. What the specification says

Source: [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html), Final, February 2026.

**Claims.** A Subordinate Statement has REQUIRED `iss`, `sub`, `iat`, `exp` and `jwks`, and OPTIONAL `metadata`, `crit`, `metadata_policy`, `metadata_policy_crit`, `constraints` and `source_endpoint` (3.1.1, 3.1.3). The following belong only in Entity Configurations (3.2):

- `authority_hints`;
- `trust_marks`, `trust_mark_issuers` and `trust_mark_owners`.

**`jwks`.** The subject's Federation Entity signing keys. The subject's Entity Configuration must be signed by a key in its superior's statement: "`ES[j]` is signed by a key in `ES[j+1]["jwks"]`" (4). The spec doesn't require the statement's `jwks` to be identical to the Entity Configuration's.

**`metadata`.** The rules (3.1.1, 6.1.4.2):

- **Per parameter:** "Metadata parameters in a Subordinate Statement have precedence and override identically named parameters under the same Entity Type." A copied parameter therefore freezes the subject's value.
- **Only the subject's own types:** it "applies only to those Entity Types that are present in the subject's Entity Configuration". Anything else has no effect.
- **Only the immediate superior:** only the statement about the subject counts. Statements higher up the chain don't add metadata.
- **Before policy:** it is applied before `metadata_policy`.
- **When to use it:** the spec gives no guidance beyond "MAY provide selected or all metadata parameters". Its example overrides `sector_identifier_uri` and `policy_uri`.

**`metadata_policy`.** Policies from every level are merged, from the Trust Anchor down. They apply to top-level parameters of an Entity Type. "If a policy error … is encountered … the Trust Chain MUST be considered invalid" (6.1.4).

**`metadata_policy_crit`.** "Array of strings … When included its value MUST NOT be the empty array" (3.1.3).

**`constraints`.** They "apply to the Entity that is the subject of this Subordinate Statement as well as to all Entities that are Subordinate to it" (3.1.3):

- `max_path_length` limits the number of Intermediates below the subject.
- `naming_constraints` limits the subordinates' Entity Identifiers.
- `allowed_entity_types` makes resolvers *remove* other Entity Types from the metadata, rather than reject the chain (6.2.3). It says "Subordinate Entities", which leaves unclear whether it also applies to the subject itself.

**Expiry.** A Trust Chain expires at the earliest `exp` in it (10.4). Participants "MUST support refreshing a Trust Chain when it expires" (11). The spec recommends no lifetime; its example uses 7 days.

**Unknown entity types.** These "MAY be defined" (5.1). The spec doesn't say what a resolver does with one it doesn't know.

**Onboarding.** How a superior obtains and checks a subordinate's keys and metadata is out of scope (10.1). However, the subject must list the superior in its `authority_hints` (3.2, step 6), or the statement is never used in its chains.

## 3. What we publish today

Measured on 16 December 2026 by comparing each statement from the fetch endpoint with the subject's own Entity Configuration.

**Every statement has the same shape.** Each one has these claims:

- `iss`, `sub`, `iat`, `exp`, `jwks`, `metadata`, `source_endpoint`;
- an empty `metadata_policy` and an empty `metadata_policy_crit` (`{}`).

Every statement is valid for 365 days. Each `jwks` contains the key that signs the subject's Entity Configuration, so all chains verify. Where a `jwks` differs from the Entity Configuration's, it's only in key order or an added `alg`.

| Subordinate | Hosting | `roles` | Statement metadata that overrides the entity's own |
| --- | --- | --- | --- |
| shibboleth-idp-vci-vp.2.rahtiapp.fi | self | `{}` | `credential_configurations_supported`: 2 old configurations, while the entity's own has 21. Also `token_endpoint` (absent from its own), `grant_types_supported`, `token_endpoint_auth_methods_supported` and `vc_issuer.jwks` |
| idp.mivanci.incubator.hexaa.eu | self | issuer, verifier, OP, AS | Nothing differs. `oauth_authorization_server` isn't in its Entity Configuration, so it has no effect |
| opintotodiste-issuer.development.findy.fi | self | `{}` | `credential_configurations_supported`: stale `vct` and `vct#integrity` in 2 of 3 configurations. Also `federation_entity` `display_name`, `description`, `organization_uri` and `information_uri` |
| issuer.opintotodiste.findy.fi | self | issuer, verifier, AS | `credential_configurations_supported`: stale `vct` and `vct#integrity` in 2 of 3 configurations. Also `federation_entity` `description`, `organization_uri` and `information_uri` |
| tarkasta.todiste.fi | self | `{}` | `client_name` (verifier and RP), and 8 of 9 `federation_entity` fields |
| 3 × procivis.staging.findy.fi/… | registry | `{}`, issuer, issuer + AS | Nothing differs: the statement and the Entity Configuration come from the same account data |
| test.catalog.findy.fi | self | resource | Nothing differs |
| joulu.todiste.fi | self | issuer, AS | `federation_entity` `information_uri` and `keywords` |

Findings:

1. **Copied protocol metadata goes stale and then overrides the entity.** Any consumer that uses the resolved metadata gets old values:
   - for the GÉANT Shibboleth issuer, 2 old credential configurations instead of 21, and a token endpoint the entity no longer advertises;
   - for both Opintotodiste issuers, old `vct` values.

   This is the main problem, and the `roles` entry is a minor part of it.
2. **`federation_entity` overrides are partly deliberate and partly drift.** Opintotodiste's "(kehitysympäristö)" display name was entered on purpose. Other values are simply ones the entity has since changed.
3. **The recorded roles don't match the entities' own entity types.**
   - Four subordinates have `{}` although their Entity Configurations declare entity types.
   - Hexaa's record includes types its Entity Configuration doesn't have.

   A list kept by hand drifts unless something checks it.
4. **Revocation is slow.** A statement lives for 365 days and is re-signed only when someone edits the subordinate. Deleting a subordinate or replacing a compromised key doesn't invalidate chains that are already resolved and cached until the old statement expires.
5. **`metadata_policy_crit: {}` breaks the spec.** It must be a non-empty array of strings, or be omitted. A strict resolver may reject every chain through our Trust Anchor. Today's consumers evidently accept it.

## 4. What the server lets us control

**Deployed version.** This is based on the local checkout `~/github/OpenID-Federation` (v0.22.2-beta plus one commit, May 2025), whose behaviour matches what production publishes:

- We set: `jwks`, and `metadata` as one entry per entity type.
- The server sets `iss`, `sub`, `iat` and `source_endpoint`. It sets `exp` to iat + 365 days, fixed in `SubordinateService`.
- It always emits `metadata_policy: {}` and `metadata_policy_crit: {}`.
- The admin API can store metadata policies, but this version doesn't put them in statements.
- There are no constraints and no `crit`.

**Upstream `develop`** (can't be deployed yet because it doesn't build):

- `metadata_policy_crit` is an array.
- Each account's metadata policies are validated and included in statements.
- Per-subordinate constraints have their own endpoint (`/subordinates/{id}/constraints`).
- The statement lifetime is configurable (`statementLifetimeSeconds`).
- Trust Marks follow the current spec.

## 5. Decisions, claim by claim

### 5.1 `jwks`

Options:

- **a. Copy the Entity Configuration's `jwks` when the subordinate is added (current).** For a registry-hosted entity, use the account's registry keys instead.
- **b. Also add keys from the protocol `jwks_uri`.** Rejected. These are protocol keys, not Federation Entity Keys. This was the hexaa bug.
- **c. Copy the keys automatically from the Entity Configuration on a schedule.** Rejected. The statement is the Trust Anchor vouching for the binding between the identifier and its keys. Copying automatically would let anyone who controls the entity's web server change the keys without the Trust Anchor reviewing it.
- **d. Option a, plus checks (chosen).** Before publishing:
  - fetch the Entity Configuration;
  - verify that `iss` = `sub` = the identifier;
  - verify that it is signed by a key in the submitted `jwks`;
  - verify that its `authority_hints` include our Trust Anchor.

  After publishing, a periodic check reports two conditions:
  - the Entity Configuration is signed by a key that isn't in our statement, which means the chain is broken;
  - the Entity Configuration lists keys that aren't in our statement, which means a rotation is under way.

**Key rotation:**

1. The entity adds its new key to its Entity Configuration and keeps signing with the old one.
2. The operator updates the statement.
3. The entity switches to the new key and removes the old one.

The `alg` this UI adds to keys without one (the server requires it) is harmless.

### 5.2 `metadata`: protocol entity types

Options:

- **a. Full copies (current).** Rejected. They freeze the entity's values and override them, and the measurements in section 3 show real stale overrides.
- **b. Copies that a scheduled job keeps in sync.** Rejected. Each sync still copies whatever the entity serves, so the statement adds no assertion of the Trust Anchor's own. Between syncs, the overrides are stale. And it still blocks the entity from changing its own metadata.
- **c. Nothing, unless the operator deliberately overrides a parameter (chosen).** The spec's example of a deliberate override is `policy_uri`. The UI should make an override an explicit act on a named parameter, not the default.

Consequences:

- **Self-hosted entities:** the protocol metadata the UI fetches from `.well-known` is used only to *check* the entity. The UI compares it with the Entity Configuration and shows the differences. It isn't written anywhere.
- **Registry-hosted entities** (the Procivis issuers): the protocol metadata belongs in the account metadata, which the registry publishes as the entity's Entity Configuration. The UI already writes it there. It just stops writing a second copy into the statement.
- **Hosting mode:** the UI needs to know which kind each subordinate is. Today it treats them the same. Record it in the `subordinates` table: detect it when the subordinate is added (an Entity Configuration signed by a registry key means registry-hosted), and let the administrator change it.

### 5.3 `metadata.federation_entity`

Overrides apply per parameter, so the Trust Anchor can assert individual fields without touching the entity's endpoints.

Options:

- **a. All the form's fields (current).** These are `display_name`, `description`, `logo_uri`, `organization_name`, `organization_uri`, `information_uri`, `keywords`, `contacts` and `policy_uri`. The Trust Anchor fully controls how participants appear. But it freezes the entity's self-description, and the operator has to keep it up to date. tarkasta.todiste.fi, for example, has 8 of 9 fields overridden.
- **b. Only fields the Trust Anchor verifies at onboarding (recommended).** These are `organization_name`, possibly `organization_uri`, and fields the operator explicitly marks as asserted. A vetted legal name is what a trust registry is uniquely placed to vouch for. Display name, logo, description and keywords are the entity's own presentation, which it should be able to change without asking the Trust Anchor.
- **c. Nothing.** This is the simplest option, but it gives up the one identity assertion that adds value.

With option b, the subordinate list takes its labels from the entity's own Entity Configuration, or from a label kept in this UI's database, instead of from the statement. For registry-hosted entities, all the form's fields still go into the account metadata, i.e. their Entity Configuration. **Open question Q1.**

### 5.4 Entity types (the "roles")

They are this UI's record of which metadata to fetch and check, not an assertion.

Options:

- **a. A made-up `roles` entity type in the statement (old).** Rejected. It is published and signed, no resolver knows what to do with it, and section 3 shows it drifts.
- **b. This UI's database (chosen; done on branch `subordinate-info`).** The `subordinates` table also holds the tenant. `scripts/migrate-roles.js` moves the existing `roles` entries into it and removes them from the statements.
- **c. Derive the types from the Entity Configuration's `metadata` keys.** This is a good default when adding a subordinate. The stored list remains useful as the types we *expect*, so a check can flag a mismatch.
- **d. `constraints.allowed_entity_types`.** This is standard and signed, but it enforces: resolvers silently remove every other type. A wrong record would hide real metadata. The deployed server doesn't support it either. Revisit after the upgrade (5.7), using a list that has been checked against the Entity Configuration.

### 5.5 Approving issuers and verifiers

Use Trust Marks, one type per approval, once the upgraded server supports the current Trust Mark specification. They belong in Entity Configurations and are checked through the Trust Anchor's status endpoint. They never go in Subordinate Statements. The Trust Anchor's Entity Configuration already advertises the Trust Mark endpoints, with an empty `trust_mark_issuers`.

### 5.6 `metadata_policy`

Options:

- **a. None (current, and the only option with the deployed server).**
- **b. A federation-wide policy in the Trust Anchor account, included in every statement after the upgrade.** For example, require a `policy_uri`, or restrict signing algorithms with `subset_of`. A policy error invalidates the whole chain, so every subordinate has to be checked against a policy before it goes live.

Decision: option a for now. Option b only when the federation agrees on concrete requirements.

Remove the unused `addPolicy`, `addMetadataPolicy` and `deleteMetadataPolicy` from `index.js`:

- `addPolicy` targets a parameter nested inside `credential_configurations_supported`, which policy operators can't reach.
- `addMetadataPolicy` refers to an undefined variable.

### 5.7 `constraints`

These matter mainly for Intermediates, and all our subordinates are Leaves today.

- If a tenant ever runs its own Intermediate under us, give it `naming_constraints` for its own domains, and `max_path_length` to limit the depth below it.
- `allowed_entity_types` is covered in 5.4, option d.

Decision: not used now. The deployed server doesn't support constraints. Revisit after the upgrade if we admit an Intermediate.

### 5.8 Lifetime (`exp`) and re-signing

Options:

- **a. 365 days (current; fixed in the deployed server).** Deletions and key changes take up to a year to reach caches. The Trust Anchor's Entity Configuration has the same lifetime.
- **b. Short-lived statements that the UI re-signs on a schedule (recommended after the upgrade).** For example, 7 days with a daily republish of every statement, which gives 6 days to notice that re-signing has stopped. The trade-off is a new operational dependency: if re-signing stops for longer than the lifetime, every chain expires. It needs monitoring.
- **c. Re-sign daily but keep 365 days.** Rejected. This only refreshes `iat` and shortens nothing.

**Open question Q4** (the lifetime).

### 5.9 Claims the server sets

- `source_endpoint` is set correctly (`https://findy.trustregistry.eu/fetch`).
- `metadata_policy_crit: {}` is non-conformant (section 3, finding 5). The upgrade fixes it. Until then, it could be fixed in the deployed version by emitting the claim only when it has values, which is a one-line change in `SubordinateStatementObjectBuilder`. **Open question Q5.**

## 6. Implementation plan

1. **Entity types and tenants in this UI's database.** Done on branch `subordinate-info`, not yet merged. After deploying it, run `node scripts/migrate-roles.js`, then `--apply`. The dry run against production lists all 10 subordinates.
2. **Hosting mode in the `subordinates` table,** detected when a subordinate is added and editable by administrators (5.2).
3. **Stop copying protocol metadata into statements:**
   - The role chips' fetch becomes a check that shows how the `.well-known` metadata differs from the Entity Configuration.
   - Statements carry only the vetted `federation_entity` fields (5.3) and any explicit overrides.
   - For registry-hosted entities, the protocol metadata goes into the account metadata only.
4. **Checks before publishing,** and a check report afterwards (5.1).
5. **Migration of the 10 published statements.** Remove the protocol metadata copies and keep the vetted `federation_entity` fields. Like `migrate-roles.js`, it does a dry run first and changes things only with `--apply`. This fixes the stale overrides of the Shibboleth and Opintotodiste issuers, and removes hexaa's ineffective `oauth_authorization_server`.
6. **After the Sphereon upgrade:**
   - `metadata_policy_crit` is fixed;
   - a short lifetime, with daily re-signing;
   - Trust Marks for approval;
   - possibly a metadata policy and constraints.

## 7. Open questions

- **Q1.** Which `federation_entity` fields does the Trust Anchor vouch for: everything (as today), only `organization_name` (and `organization_uri`), or a per-field choice in the form?
- **Q2.** Do self-hosted subordinates need a registry account at all? Today every subordinate gets one, with a copy of its metadata and an authority hint. For a self-hosted entity, that copy isn't its Entity Configuration and only drifts.
- **Q3.** Should we fix the stale overrides of the Shibboleth and the two Opintotodiste statements now? That means a manual edit of the production registry, ahead of steps 3–5.
- **Q4.** After the upgrade, what statement lifetime and re-signing interval: 7 days and daily?
- **Q5.** Should `metadata_policy_crit: {}` be patched in the deployed server, or should we wait for the upgrade?
