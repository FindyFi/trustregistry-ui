# Subordinate Statements: what the Trust Anchor signs

Status: proposal for review, 16 December 2026. Updated the same day with the answers to Q1–Q5 (section 7).
Scope: the Subordinate Statements that `https://findy.trustregistry.eu` publishes about its subordinates, and what this UI writes into them.
Out of scope: approving entities as issuers or verifiers. That will use Trust Marks once the Sphereon server can be upgraded (section 5.5).

## Summary

| Claim | Today | Proposed | When |
| --- | --- | --- | --- |
| `iss`, `sub`, `iat`, `source_endpoint` | Set by the server | Unchanged | — |
| `jwks` | The subject's Federation Entity Keys | Unchanged, but checked before publishing and monitored afterwards | Now |
| `metadata`, protocol types (`openid_credential_issuer`, `openid_provider`, …) | Full copies of the entity's metadata | Nothing | Now (UI change + migration) |
| `metadata` (informational and user-facing parameters) | All the `federation_entity` form fields | Only parameters the Trust Anchor verifies, as its federation policy describes: `display_name`, `organization_name`, `organization_uri`, `policy_uri`, `contacts`; for verifiers also `client_name`, `logo_uri`, `tos_uri`, `policy_uri`; for issuers `display` (Q1) | Now |
| `metadata.roles` | A made-up entity type | Removed; the entity types are kept in this UI's database | Done in this UI (merged); the migration was run on 16 December 2026 |
| `metadata_policy` | Always `{}` | A federation-wide policy, only if the federation agrees on concrete requirements | After the server upgrade |
| `metadata_policy_crit` | Always `{}`, which the spec doesn't allow | Omitted | After the server upgrade (Q5: no patch in the meantime) |
| `constraints` | Not supported by the server | Not used; revisit if we admit Intermediates | After the server upgrade |
| `exp` | 365 days, fixed in the server | Our revocation time, e.g. 24 hours; the upgraded server renews statements itself (Q4) | After the server upgrade |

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

| Subordinate | Entity Configuration signed by | `roles` | Statement metadata that overrides the entity's own |
| --- | --- | --- | --- |
| shibboleth-idp-vci-vp.2.rahtiapp.fi | itself | `{}` | `credential_configurations_supported`: 2 old configurations, while the entity's own has 21. Also `token_endpoint` (absent from its own), `grant_types_supported`, `token_endpoint_auth_methods_supported` and `vc_issuer.jwks` |
| idp.mivanci.incubator.hexaa.eu | itself | issuer, verifier, OP, AS | Nothing differs. `oauth_authorization_server` isn't in its Entity Configuration, so it has no effect |
| opintotodiste-issuer.development.findy.fi | itself | `{}` | `credential_configurations_supported`: stale `vct` and `vct#integrity` in 2 of 3 configurations. Also `federation_entity` `display_name`, `description`, `organization_uri` and `information_uri` |
| issuer.opintotodiste.findy.fi | itself | issuer, verifier, AS | `credential_configurations_supported`: stale `vct` and `vct#integrity` in 2 of 3 configurations. Also `federation_entity` `description`, `organization_uri` and `information_uri` |
| tarkasta.todiste.fi | itself | `{}` | `client_name` (verifier and RP), and 8 of 9 `federation_entity` fields |
| 3 × procivis.staging.findy.fi/… | registry | `{}`, issuer, issuer + AS | Nothing differs: the statement and the Entity Configuration come from the same account data |
| test.catalog.findy.fi | itself | resource | Nothing differs |
| joulu.todiste.fi | itself | issuer, AS | `federation_entity` `information_uri` and `keywords` |

Findings:

1. **Copied protocol metadata goes stale and then overrides the entity.** Any consumer that uses the resolved metadata gets old values:
   - for the GÉANT Shibboleth issuer, 2 old credential configurations instead of 21, and a token endpoint the entity no longer advertises;
   - for both Opintotodiste issuers, old `vct` values.

   This is the main problem, and the `roles` entry is a minor part of it.

   *Fixed on 16 December 2026 (Q3):* the copied protocol metadata was deleted from the Shibboleth and both Opintotodiste statements, which were then republished and verified. They now contain only `federation_entity` and `roles`. The other copies are still there but have no effect, since they equal the entities' own values.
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

- **a. Copy the Entity Configuration's `jwks` when the subordinate is added (current).** If the registry signs the Entity Configuration, use the account's registry keys instead.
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

  An administrator can publish a statement that fails the checks, after seeing why: a compromised key has to be removed at once, even if the entity still signs with it. For an entity the registry signs for, only the signing key is checked, since saving is what replaces an outdated copy.

**Key rotation:**

1. The entity adds its new key to its Entity Configuration and keeps signing with the old one.
2. The operator updates the statement.
3. The entity switches to the new key and removes the old one.

The `alg` this UI adds to keys without one (the server requires it) is harmless.

### 5.2 `metadata`: protocol entity types

Options:

- **a. Full copies (current).** Rejected. They freeze the entity's values and override them, and the measurements in section 3 show real stale overrides.
- **b. Copies that a scheduled job keeps in sync.** Rejected. Each sync still copies whatever the entity serves, so the statement adds no assertion of the Trust Anchor's own. Between syncs, the overrides are stale. And it still blocks the entity from changing its own metadata.
- **c. Nothing, unless the operator deliberately overrides a parameter (chosen).** The spec's example of a deliberate override is `policy_uri`. The UI allows only the parameters in 5.3, listed in `lib/statement-metadata.js`. Overriding any other parameter means adding it there.

Consequences:

- **Entities that sign their own Entity Configuration:** the protocol metadata the UI fetches from `.well-known` is used only to *check* the entity. The UI compares it with the Entity Configuration and shows the differences. It isn't written anywhere.
- **Entities whose Entity Configuration the registry signs** (the Procivis issuers): the protocol metadata belongs in the account metadata, which the registry publishes as the entity's Entity Configuration. The UI already writes it there. It just stops writing a second copy into the statement.
- **Telling them apart:** by whether the entity has a registry account (5.10).

### 5.3 Informational parameters (`organization_name`, `policy_uri`, …)

The spec defines informational parameters that "MAY be present in the Entity's metadata for any Entity Types that it uses" (5.2.2): `organization_name`, `display_name`, `description`, `keywords`, `contacts`, `logo_uri`, `policy_uri`, `information_uri` and `organization_uri`. A superior can override them per parameter without touching the entity's endpoints.

**What an override says.** A resolver only sees that the Trust Anchor's value wins. It can't tell a value the Trust Anchor verified from one it merely copied. The meaning has to come from the federation's published policy: the document at the Trust Anchor's own `policy_uri`. That document should say which parameters our statements assert and what we checked, for example "`organization_name` is the legal name in the Finnish Trade Register, and `policy_uri` was checked to resolve to the entity's privacy policy at onboarding".

**Criteria.** Include a parameter only if:

- the Trust Anchor actually verifies it at onboarding;
- users or relying parties base trust decisions on it;
- it is stable;
- pinning it can't break the protocol.

Endpoints, keys, credential configurations, algorithms and grant types fail the last two criteria: pinning them caused the stale overrides in section 3.

| Parameter | Assert? | Why |
| --- | --- | --- |
| `display_name` (under `federation_entity`) | Yes | DIIP v5 requires wallets to show it as the name of both issuers and verifiers, so it is the name users see. Opintotodiste's "(kehitysympäristö)" override is already such an assertion |
| `organization_name` | Yes | The vetted legal name, which is what a trust registry is uniquely placed to vouch for |
| `organization_uri` | Yes, if verified | Ties the entity to the organisation's own web site |
| `policy_uri` | Yes (your suggestion) | States that we checked a policy exists at that URL. The content can still change, so a periodic check should confirm that the URL still resolves. The spec's own example (6.1.5, Figure 11) has a superior set `policy_uri` in its statement |
| `logo_uri`, `description`, `keywords`, `information_uri` (under `federation_entity`) | No; check, don't pin | The entity's own presentation, which DIIP doesn't use. The periodic check flags changes so that the operator can review them, without freezing the values |
| `contacts` | Yes | The federation rulebook requires organisational addresses only, with no personal data. The Trust Anchor checks this at onboarding and that the address is reachable |
| Verifiers' `client_name`, `logo_uri`, `tos_uri`, `policy_uri` (under `openid_credential_verifier`) | Yes, now | Wallets show these when asking the user to present credentials, so vetting them protects users from a verifier posing as another organisation. With the `openid_federation:` client identifier prefix, the wallet takes the verifier's metadata only from the Trust Chain and ignores `client_metadata` in the request (OpenID4VP 5.9.3). We lead by example rather than wait for wallets |
| Issuers' `display` (under `openid_credential_issuer`) | Yes, now | The issuer's name and logo per language, which OpenID4VCI wallets show. DIIP wallets show `federation_entity.display_name` instead |
| An organisation identifier (business ID, LEI) | Not yet | OpenID Federation 1.0 defines no parameter for it. A made-up one would have the same problem as `roles` |

Options considered:

- **a. All the form's fields (current).** These are the 9 informational parameters under `federation_entity`. It freezes the entity's self-description, and the operator has to keep it up to date. tarkasta.todiste.fi, for example, has 8 of 9 fields overridden.
- **b. The parameters in the table above, as described in the federation policy (recommended).**
- **c. Nothing.** This is the simplest option, but it gives up the identity assertion that adds value.

With option b, the subordinate list can keep taking its labels from the statement's `display_name`, which every statement has. For entities whose Entity Configuration the registry signs, all the form's fields still go into the account metadata, i.e. their Entity Configuration.

**Verifiers and issuers differ here:**

- **Verifiers** (`openid_credential_verifier`, from OpenID Federation for Wallet Architectures 6.4) use OAuth client metadata (OpenID4VP section 11, OpenID Connect Dynamic Client Registration). The user-facing parameters are separate top-level parameters, and each language variant is its own parameter (`client_name#fi`, `client_name#sv`, …), so the Trust Anchor can pin each one individually. A verifier has no other metadata source: with the `openid_federation:` prefix, the resolved Trust Chain is authoritative.
- **Issuers** (`openid_credential_issuer`) use OpenID4VCI Credential Issuer Metadata. The name and logo are in a single `display` array with one entry per language, and an override replaces the whole array. OpenID4VCI issuer metadata has no `policy_uri` or `tos_uri`. The same metadata is also served at `.well-known/openid-credential-issuer`; DIIP v5 tells wallets to ignore that copy when the Entity Configuration has `openid_credential_issuer`.
- **Logos** are pinned only by URL: the image behind the URL can still change. To pin the image itself, the Trust Anchor could serve its vetted copy from its own domain and set `logo_uri` to that copy.

Pinned values have to be kept up to date. The periodic check (5.1) compares each pinned value with the entity's own and flags a difference for the operator to review: tarkasta.todiste.fi's stale `client_name` in section 3 shows what happens without it.

**DIIP needs two changes for this to work.** DIIP v5, approved by the FIDES Community on 15 January 2026, makes trust establishment optional and specifies it in its Appendix B, "OpenID Fed DCP". (Its `/draft` page is out of date and still describes v4.) Appendix B:

1. **Ignores the Trust Anchor's statements.** It "does not apply to and does not require conforming implementations to support" Chapter 6 (Federation Policy) of OpenID Federation, and its requirements read metadata "in the Entity Configuration": the issuer metadata, the `vc_issuer` keys and `display_name`. But the rule that the immediate superior's `metadata` overrides the subject's own is in Chapter 6 (6.1.4.2, besides 3.1.1). Read literally, a DIIP wallet ignores everything the Trust Anchor sets in its Subordinate Statement. Appendix B should require wallets to use the *resolved* metadata, i.e. to apply the immediate superior's `metadata`, even if metadata policies stay out of scope. OpenID4VP already requires this for verifiers ("The final Verifier metadata is obtained from the Trust Chain after applying the policies").
2. **Suggests authorising credential types with metadata overrides.** Its section "Subordinate Statements" says Trust Anchors MAY authorise credential types by putting `openid_credential_issuer.credential_configurations_supported` or `openid_credential_verifier.dcql_query` in Subordinate Statements. An override replaces the issuer's whole list, so the issuer can't add or change a credential configuration without the Trust Anchor re-approving it. A forgotten update breaks issuance, as Opintotodiste's stale `vct` shows. `dcql_query` isn't a verifier metadata parameter in OpenID4VP. Approving credential types fits Trust Marks better (5.5); until then, Appendix B could present this as a deliberate override with these consequences, rather than as the way to authorise.

The local draft `~/github/openid-federation-digital-credentials-profile` (0.0.1) has the same two passages.

The Trust Anchor's own Entity Configuration uses `homepage_uri`, which the spec doesn't define; `organization_uri` is the standard parameter.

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

What the specifications say:

- **OpenID Federation 1.0:**
  - Participants "MAY cache Entity Statements and signature verification results until they expire" (10.2), and a Trust Chain expires at its earliest `exp` (10.4).
  - "How often a participant reevaluates the Trust Chain depends on how quickly it wants to find out that something has changed" (11). It recommends no lifetime.
  - "Since the participants in federations are expected to check the Trust Chain on a regular frequent basis, this specification does not define a revocation process. Specific federations MAY make a different choice" (11.4).
  - Key rollover works through expiry: the `exp` of an Entity Configuration "is used to control how often it needs to be retrieved to fetch an updated set of Federation Keys" (11.1). A Trust Anchor adds its new keys, keeps signing with the old ones long enough, switches, and later removes the old ones (11.2).
  - The historical keys endpoint (8.7) lists an entity's expired and revoked keys, with a reason such as `compromised`, so that old chains stay verifiable "unless the key becomes revoked for a security reason".
  - Nothing invalidates caches. A cached chain stays valid until its `exp`, even after a key is replaced.
- **OpenID Federation for OpenID Connect 1.1:** a registration may not outlive the Trust Chain it was based on. An RP can send a fresh Trust Chain in its request so that an OP replaces stale cached metadata (12.5).
- **OpenID Federation for Wallet Architectures 1.0, draft 06:** "Using short-lived Trust Chains ensures compatibility with required revocation administrative protocols… For example, if a revocation must be propagated in less than 24 hours, the Trust Chain should not be valid for more than that period." Individual wallet and verifier instances are revoked with Token Status Lists, without waiting for `exp`.
- **Italian IT-Wallet trust infrastructure 1.3.3:** "The revocation of an Entity is made with the unavailability of the Subordinate Statement related to it"; an expired or missing statement means the entity is revoked. Trust Anchors MUST publish historical keys, and the same 24-hour example appears.

In short, the statement lifetime *is* the federation's revocation time, and it is ours to choose.

**What the server allows.** `exp` is REQUIRED in every Entity Statement (3.1.1), so it can't be left out.

- **Deployed version:** the lifetime is fixed in the code at one year, for Subordinate Statements (`SubordinateService`) and Entity Configurations (`EntityConfigurationStatementService`). The admin API can't change it.
- **Upstream:** the lifetime is a required setting, `oidf.federation.statement.lifetime.seconds` (environment variable `OIDF_FEDERATION_STATEMENT_LIFETIME_SECONDS`), with no default. It applies to both kinds of statement. The admin server also renews every published statement itself before it expires, by default once less than half the lifetime remains (`oidf.federation.statement.renewal.*`), and it skips deleted subordinates. So the UI doesn't need its own re-signing job: deleting a subordinate revokes it within one lifetime.
- **Copies served elsewhere:** the registry renews only its own copies. An Entity Configuration that someone downloads and serves from another location, like the Procivis issuers' (Q2), expires there unless it's fetched again within each lifetime.

Options:

- **a. 365 days (current; fixed in the deployed server).** Deletions and key changes take up to a year to reach caches. The Trust Anchor's Entity Configuration has the same lifetime.
- **b. Short-lived statements, renewed by the upgraded server (recommended after the upgrade).** Choose the lifetime as the time within which a removal or key change must take effect: 24 hours, as in both wallet profiles. With the default renewal margin, the server renews each statement after 12 hours, which leaves 12 hours to notice that renewal has stopped. A longer lifetime, such as 7 days, is safer to operate but revokes more slowly. Either way it's an operational dependency: if renewal stops for longer than the lifetime, every chain expires, so it needs monitoring. The same setting shortens the Trust Anchor's own Entity Configuration lifetime, which also bounds every chain and controls how fast our own key rollover reaches participants. Before shortening it, the Procivis issuers must fetch their Entity Configurations from the registry within each lifetime, or proxy them (Q2).
- **c. Re-sign often but keep 365 days.** Rejected. This only refreshes `iat` and shortens nothing.
- **d. Patch the lifetime in the deployed server.** Possible (two constants), but rejected for the same reason as Q5: wait for the upgrade.

A compromised subordinate key: remove it from the statement and republish at once. Caches keep trusting the old statement until its `exp`, which is exactly why the lifetime matters. The subordinate should also list the key as revoked at its own historical keys endpoint, if it has one.

**Open question Q4** (the lifetime).

### 5.9 Claims the server sets

- `source_endpoint` is set correctly (`https://findy.trustregistry.eu/fetch`).
- `metadata_policy_crit: {}` is non-conformant (section 3, finding 5). The upgrade fixes it. Until then, it could be fixed in the deployed version by emitting the claim only when it has values, which is a one-line change in `SubordinateStatementObjectBuilder`. *Decision (Q5): wait for the upgrade.*

### 5.10 Who signs the Entity Configuration

All subordinates serve their own Entity Configuration, including the Procivis issuers. They differ in who holds the federation key and signs it: the entity itself, or the registry on its behalf. So "self-hosted" and "registry-hosted" would be misleading names.

Options:

- **a. A mode stored in the `subordinates` table.** Rejected. It repeats what the registry already knows, and can drift from it as `roles` did.
- **b. The registry account (chosen).** An entity has a registry account if and only if the registry signs its Entity Configuration.

Having the registry sign is a stopgap for software without federation support. The Trust Anchor then holds the entity's private key, so the signature doesn't prove that the entity itself controls it. Only administrators can choose it, for now.

**Adding a subordinate.** The UI fetches the Entity Configuration from the identifier:

| What it finds | What it does |
| --- | --- |
| A valid one, signed by the entity's own key | Uses its keys (after the checks in 5.1). Creates no account |
| None | Stops, since the identifier may be mistyped. An administrator can choose "Create an Entity Configuration for this entity", which creates the account and its keys |
| One signed by a key in the entity's registry account | We created it earlier. Keeps the account and its keys, and continues as in an update |
| An account exists, but another key signed it | Stops and shows both. The entity has probably started signing for itself |

**Updating an Entity Configuration we created.** The administrator edits it with Edit:

1. The metadata goes into the account, and the registry signs a new Entity Configuration with the **same key**. The Subordinate Statement's `jwks` therefore stays valid. (The statement is republished too, as on every save.)
2. The entity still serves its old copy. The UI offers the new one for download and shows "waiting for the entity to install it" until the copy at the entity's address matches. The comparison ignores `iat` and `exp`, which change every time.
3. Until then the old copy stays valid, so nothing breaks, but its metadata is out of date.

Replacing the key is a separate action, because both the statement and the entity's copy have to change. It follows the key rotation steps in 5.1: both keys are in the statement until the new copy is in place.

The subordinate list's "get" link downloads the published Entity Configuration, and is shown only for entities the registry signs for. Only saving publishes a new one. (Earlier, opening the link did, and it created a key if there was none.)

**How the UI tells.** The registry signs for an entity if a key in its Subordinate Statement is one of the keys in its account. An account alone doesn't tell until the unused ones are deleted.

**When the entity starts signing for itself:** add its own key to the statement, wait until it serves its own Entity Configuration, then remove the registry's key from the statement and delete the account with `scripts/delete-unused-accounts.js`.

## 6. Implementation plan

1. **Entity types and tenants in this UI's database.** Done and merged to `main` on 16 December 2026. `scripts/migrate-roles.js --apply` was run in production the same day, and all 10 statements and their chains were verified.
2. **Registry accounts only for the entities the registry signs for** (5.10). Implemented. An identifier can no longer be changed by editing: the entity is added again instead. After deploying it, delete the 7 unused accounts (Q2) with `node scripts/delete-unused-accounts.js`, then `--apply`.
3. **Stop copying protocol metadata into statements.** Implemented; published statements change when they are saved, or with the migration (5):
   - The role chips' fetch becomes a check that shows how the `.well-known` metadata differs from the Entity Configuration.
   - Statements carry only the parameters in 5.3. The server leaves out everything else, and the edit form lists the old copies that saving removes.
   - For entities with a registry account, the protocol metadata goes into the account metadata only.
4. **Checks before publishing,** and a check report afterwards (5.1). Implemented in `lib/subordinate-checks.js`. The subordinate list shows the findings, and `scripts/check-subordinates.js` updates them when run daily. Besides the two conditions in 5.1, it reports:
   - an Entity Configuration that is missing, not valid or without our Trust Anchor in `authority_hints`;
   - keys in our statement that the Entity Configuration no longer lists (step 3 of a key rotation);
   - statements, and copies of Entity Configurations we signed, with less than a tenth of their lifetime left;
   - recorded entity types that the Entity Configuration lacks (5.4);
   - asserted values that differ from the entity's own, as notes, since they can be deliberate;
   - asserted links that don't work or are placeholders, in the resolved metadata.

   It doesn't yet flag changes in the parameters we don't assert, such as `description` (5.3).
5. **Migration of the 10 published statements.** Run in production on 17 December 2026, and all 10 statements and their chains were verified. `scripts/trim-statements.js` keeps only the parameters in 5.3 and drops blank values. It copies an issuer's `display` from its Entity Configuration if the statement has none (the Shibboleth and both Opintotodiste issuers). Like `migrate-roles.js`, it does a dry run first and changes things only with `--apply`. The dry run also shows what changes in the resolved metadata.
6. **After the Sphereon upgrade:**
   - `metadata_policy_crit` is fixed;
   - a short lifetime, with the server's automatic renewal, once the Procivis issuers fetch their Entity Configurations often enough;
   - Trust Marks for approval;
   - possibly a metadata policy and constraints.

## 7. Open questions

- **Q1.** Which parameters does the Trust Anchor assert? *Decided (5.3):* `display_name`, `organization_name`, `organization_uri`, `policy_uri` and organisational `contacts` (the rulebook forbids personal data); for verifiers also `client_name`, `logo_uri`, `tos_uri` and `policy_uri`; for issuers `display`. They are described in the federation policy at the Trust Anchor's `policy_uri`. The other parameters are checked but not pinned. Still open: the two changes to DIIP v5 Appendix B in 5.3.
- **Q2.** Do subordinates that sign their own Entity Configuration need a registry account at all? *Decided: no (5.10).* Older versions of the UI also created a registry account for every subordinate, and wrote a copy of the metadata and an authority hint into it. The 7 unused accounts are deleted after a dry run (plan step 2). Checked on 16 December 2026:
  - **The 3 Procivis issuers:** the account *is* the entity. The registry signs their Entity Configurations with keys it holds. Their `iss` and `sub` are the Procivis URLs (`https://procivis.staging.findy.fi/ssi/openid4vci/…`), not under `findy.trustregistry.eu`, and their `authority_hints` point to `https://findy.trustregistry.eu`. The registry also serves each one at `https://findy.trustregistry.eu/<account>/.well-known/openid-federation`, but resolvers never look there: they fetch an Entity Configuration from its `sub` plus `/.well-known/openid-federation`, which Procivis serves from its downloaded copy. One of the three copies is older than the registry's current version, but only `iat` and `exp` differ.
  - **The 7 subordinates that sign their own:** the registry publishes nothing for the account (HTTP 404), but the account still holds full metadata copies, including the stale ones removed from the statements in Q3. The Shibboleth and Opintotodiste development accounts also hold registry keys (3 and 1). The subordinate list's "get" link for such an entity would create a registry key and a registry-signed Entity Configuration for an identifier the registry doesn't serve.
- **Q3.** *Done, 16 December 2026:* the stale protocol metadata copies were deleted from the Shibboleth and both Opintotodiste statements, which were then republished and their chains verified.
- **Q4.** After the upgrade, what statement lifetime? `exp` can't be left out, and the deployed server fixes it at one year. Upstream, it is a server setting, and the server renews statements itself (5.8). *Proposal: 24 hours, once the Procivis issuers fetch their Entity Configurations from the registry within each lifetime.*
- **Q5.** *Decision: wait for the upgrade;* no patch to the deployed server.
