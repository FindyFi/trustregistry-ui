# trustregistry-ui

Admin UI and Express backend for the OpenID Federation Trust Anchor `https://findy.trustregistry.eu`. The backend drives a Sphereon OpenID Federation server through the `@findyfi/trustregistry-admin` SDK. Deployment (an Azure VM with nginx and pm2, `sandbox.trustregistry.eu`) is described in README.md.

## Layout

- `index.js`: all HTTP routes.
- `db.js`: Knex on SQLite or Postgres. Tables: `users`, `sessions`, and `subordinates` (each subordinate's tenant, entity types and latest check results).
- `lib/entity-configuration.js`: fetches and checks Entity Configurations, and tells whose key signed them.
- `lib/safe-fetch.js`: fetches external URLs (https only, public addresses only).
- `lib/statement-metadata.js`: the list of parameters that Subordinate Statements may carry.
- `lib/subordinate-checks.js`: checks the Trust Chain before publishing, and published statements for the list and the daily report. Its messages need Finnish translations.
- `lib/well-known.js`: fetches an entity's protocol metadata and compares it with its Entity Configuration.
- `lib/subordinate-info.js`: reads and writes the `subordinates` table.
- `public/`: the frontend, with no build step. `index.html` has the JavaScript inline.
- `scripts/`: `add-user.js`, `check-subordinates.js` (the daily report; writes only to the app's database), and `migrate-roles.js`, `delete-unused-accounts.js` and `trim-statements.js` (dry runs unless `--apply`).
- `test/`: `npm test`. It runs against `test/fake-registry.mjs`, never a real registry. `test/fake-web.mjs` sends requests for `https://*.example` to it.
- `docs/design/subordinate-statements.md`: what the Trust Anchor signs in Subordinate Statements, with the decisions made and the options considered.

## Commands

- `npm ci`: install. npm 11 runs `better-sqlite3`'s install script only because `allowScripts` in package.json approves it.
- `npm test`: all tests. The UI tests use the installed Google Chrome (or `CHROME_PATH`), and are skipped without one.
- Running locally needs the environment variables listed in README.md.

## Conventions

- **Server-side fetches** of URLs that users enter go through `safeFetch`.
- **Route errors** go through `serverError(res, e)`.
- **Tenant users** may only reach their own tenant's subordinates: check `canAccessSubordinate`.
- **Database changes** go in `initDb` and must work on both SQLite and Postgres.
- **When the app uses a new admin API endpoint,** add it to `test/fake-registry.mjs`.
- **UI text** is in English in elements with `lang="en"`, and `public/translations.json` needs a Finnish translation for each string. `translate-element` translates a copy of each element and ignores later `textContent` changes. To switch a label, keep both labels in the page and toggle a CSS class, as `.when-adding` and `.when-editing` do.

## OpenID Federation rules

Read the design note before changing what goes into Subordinate Statements. In short:

- **Keys:** a Subordinate Statement's `jwks` is the entity's Federation Entity Keys, i.e. the `jwks` of its Entity Configuration. Never use keys from a protocol `jwks_uri`.
- **Bookkeeping:** this UI's own data, such as tenants, entity types ("roles") and labels, never goes into anything the registry publishes. It belongs in the `subordinates` table.
- **Metadata:** don't copy an entity's protocol metadata into its statement. Statement `metadata` overrides the entity's own values parameter by parameter, so copies go stale. Only the parameters in `lib/statement-metadata.js` go in. For an entity the registry signs for, the full metadata goes into its account.
- **Registry accounts:** an entity has one only if the registry signs its Entity Configuration. Never create one for an entity that signs its own. Only administrators can have the registry sign.
- **No re-adding:** an existing subordinate is never added again. POST returns 409, because re-adding once wiped the account's metadata.

## Production registry

- **Credentials** come from a local, gitignored env file (`*.env`, e.g. `trustregistry.eu.env`) with `API_URL`, `AUTH_URL`, `CLIENT_ID` and `CLIENT_SECRET`. Load it in a subshell with `set -a` and never print the secrets.
- **Reading** production is fine. **Any write needs the user's explicit go-ahead.** This includes running a script with `--apply`, and any admin API call that changes data. Do it as a script: a dry run first, then a JSON backup of what will change, then `--apply`. Afterwards, verify through the public fetch endpoint (`https://findy.trustregistry.eu/fetch?sub=<identifier>`), including the chain's signatures.
