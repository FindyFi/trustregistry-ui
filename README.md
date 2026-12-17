# OpenID Federation Trust Registry Admin UI

A web-based administration interface for managing an [OpenID Federation](https://openid.net/specs/openid-federation-1_0.html) Trust Registry. It allows federation operators to onboard and manage subordinate entities — issuers, verifiers, relying parties, and other federation participants — by maintaining their metadata, cryptographic keys, and authority hints.

## Architecture

```text
Browser (HTML/CSS/JS)
        │  HTTP
        ▼
Express.js server (index.js)
        │  @findyfi/trustregistry-admin SDK
        ▼
Trust Registry API (API_URL)
        │  OAuth 2.0 client credentials
        ▼
Auth Server (AUTH_URL)
```

**Backend** (`index.js`) — Node.js/Express. Authenticates with the Trust Registry API using OAuth 2.0 client credentials, renewing the access token as needed, and exposes a REST API consumed by the frontend. Handles session-based user authentication backed by a local database.

**Frontend** (`public/`) — Vanilla HTML/CSS/JS. No build step. Displays a table of subordinate entities with add/edit/delete actions and fills in the form from the entity's Entity Configuration. Our statement carries only the parameters that the Trust Anchor asserts; the role chips show how the metadata the entity serves at `.well-known` differs from its Entity Configuration.

**Database** (`db.js`) — Knex query builder with SQLite (development) or PostgreSQL (production). Stores this UI's own data: users, login sessions, and each subordinate's tenant, entity types and latest check results. Everything the federation publishes lives in the Trust Registry API.

**Tenant model** — The Trust Registry supports multiple tenants (federation operators), each identified by an account username. Users are assigned to a tenant and can only see and manage that tenant's subordinates. Admin users can see all tenants.

**Entity Configurations** — Most subordinates sign their own Entity Configuration, and the UI only publishes a Subordinate Statement with their keys. For software without federation support, an administrator can have the registry create and sign one: the registry then holds the entity's key in an account, and the entity serves a copy it downloads with the list's "get" link. After each change the list shows "waiting for the entity to install it" until the entity serves the new version.

**Checks** — Before publishing a statement, the server checks that the Trust Chain would work: the Entity Configuration is signed by a key in the statement, and its `authority_hints` include this Trust Anchor. If not, only an administrator can save anyway. The subordinate list shows what the latest check of each published statement found: broken chains, key rotations under way, values that differ from the entity's own, and links that don't work. A subordinate is checked after it is saved, with **Check now**, and daily if `scripts/check-subordinates.js` is scheduled (see [Daily checks](#daily-checks)).

## Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `API_URL` | Yes | Trust Registry admin API base URL |
| `PUBLIC_URL` | Yes | Public URL of this federation's trust anchor |
| `AUTH_URL` | Yes | OAuth 2.0 token endpoint for API authentication |
| `CLIENT_ID` | Yes | OAuth client ID (stored in 1Password) |
| `CLIENT_SECRET` | Yes | OAuth client secret (stored in 1Password) |
| `SESSION_SECRET` | Recommended | Secret for signing session cookies; random per-startup if not set, which logs everyone out on every restart |
| `SESSION_MAX_AGE_HOURS` | No | Idle time after which a login expires; defaults to `8` |
| `TRUST_PROXY` | No | Which reverse proxies may set `X-Forwarded-For`/`X-Forwarded-Proto` ([Express `trust proxy`](https://expressjs.com/en/guide/behind-proxies.html)); defaults to `loopback`, i.e. nginx on the same host |
| `DB_TYPE` | No | Set to `postgres` to use PostgreSQL; defaults to SQLite |
| `DATABASE_URL` | If Postgres | PostgreSQL connection string |
| `DB_PATH` | No | SQLite file path; defaults to `./users.db`. Holds users, login sessions and subordinates' tenants and entity types |
| `PORT` | No | HTTP port; defaults to `3000` |

## Installation

```bash
npm ci
```

`npm ci` installs exactly the versions in `package-lock.json`. To upgrade a dependency, run `npm install <package>@<version>` locally and commit the updated `package-lock.json`.

`better-sqlite3` builds a native module in an install script. npm 11 skips install scripts unless they are approved, so `package.json` approves it in `allowScripts` for the locked version. After upgrading `better-sqlite3`, run `npm install-scripts approve better-sqlite3` and commit the change.

### First-time setup

Create the first admin user (passwords must be at least 8 characters):

```bash
node scripts/add-user.js --username admin --password <password> --admin
```

### Users and tenants

Administrators manage users in the **Users** section of the UI: add a user, change their tenant, administrator rights or password, or delete them. Administrators can't delete themselves or remove their own administrator rights.

A *tenant* is just a name. Users with a tenant see and manage only that tenant's subordinates; administrators see all of them. A tenant exists as soon as a user or a subordinate is assigned to it, and the Tenant dropdown lists the tenants in use. If the name is also a registry account's username (see `/api/accounts`), the dropdown shows that account's display name.

- A subordinate added by a tenant user belongs to their tenant. A subordinate added by an administrator belongs to the tenant in its **Tenant** field, which defaults to the tenant selected in the header.
- An administrator can move a subordinate to another tenant, or remove it from any tenant, with the **Tenant** field in its edit form.

### Roles

The **Roles** in the subordinate form are the subordinate's Entity Types (credential issuer, authorization server, …): they tell this UI which metadata to fetch from the entity's `.well-known` locations. They are kept in this UI's database with the tenant and are not published in the Subordinate Statement.

Users can also be created from the command line:

```bash
node scripts/add-user.js --username alice --password <password> --tenant <tenant-name>
```

## Running locally

```bash
source federation.dev.findy.fi.env
node index.js
```

## Tests

```bash
npm test
```

The tests start a fake Trust Registry API (`test/fake-registry.mjs`) and the app in a temporary directory, so they need no credentials and never touch a real registry. `test/ui.test.mjs` drives the installed Google Chrome with `playwright-core`; set `CHROME_PATH` to use another Chromium-based browser. Without a browser, those tests are skipped.

## Deployment to an Azure VM

Run the commands one by one instead of copy-pasting everything.

```bash
HOSTNAME=sandbox.trustregistry.eu
APPNAME=${HOSTNAME}
LOCATION=swedencentral
VM_SIZE=Standard_B1ms
VM_IMAGE=Debian11
ADMIN_USERNAME=findy
NODE_PORT=3000

az group create --name $APPNAME --location $LOCATION

az vm create -g $APPNAME -n $APPNAME --size $VM_SIZE --image $VM_IMAGE --admin-username $ADMIN_USERNAME --generate-ssh-keys --public-ip-sku Standard
az vm open-port --port 22,80,443 -g $APPNAME --name $APPNAME

VM_IP=$(az vm show --show-details -g $APPNAME  --name $APPNAME  --query publicIps --output tsv)

ssh $ADMIN_USERNAME@$VM_IP "sudo timedatectl set-timezone Europe/Helsinki"
ssh $ADMIN_USERNAME@$VM_IP "sudo apt update"
ssh $ADMIN_USERNAME@$VM_IP "sudo apt upgrade -y"
ssh $ADMIN_USERNAME@$VM_IP "sudo apt install certbot curl git nginx python3-certbot-nginx -y"
ssh $ADMIN_USERNAME@$VM_IP "sudo curl -sL https://deb.nodesource.com/setup_22.x | sudo bash -"
ssh $ADMIN_USERNAME@$VM_IP "sudo apt install nodejs -y"
ssh $ADMIN_USERNAME@$VM_IP "sudo npm install -g npm@latest"
ssh $ADMIN_USERNAME@$VM_IP "sudo npm install -g pm2"

cat <<EOF > ${HOSTNAME}.conf
server { 
    root /var/www/html;
    server_name ${HOSTNAME};

    location / {
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_pass http://localhost:${NODE_PORT};
        proxy_ssl_server_name on;
    }
}
EOF

scp ${HOSTNAME}.conf $ADMIN_USERNAME@$VM_IP:

ssh $ADMIN_USERNAME@$VM_IP "sudo mv ${HOSTNAME}.conf /etc/nginx/conf.d/"
rm ${HOSTNAME}.conf

ssh $ADMIN_USERNAME@$VM_IP "sudo systemctl reload nginx"
ssh $ADMIN_USERNAME@$VM_IP "sudo certbot run -m "admin@findy.fi" -d $HOSTNAME"

ssh $ADMIN_USERNAME@$HOSTNAME "mkdir -p github && cd github && git clone 'https://github.com/FindyFi/trustregistry-ui.git'"

scp env.sh ${ADMIN_USERNAME}@${HOSTNAME}:github/trustregistry-ui
ssh $ADMIN_USERNAME@$HOSTNAME "cd github/trustregistry-ui && npm ci && source env.sh && pm2 start --name ${HOSTNAME} index.js && pm2 save"

ssh $ADMIN_USERNAME@$HOSTNAME "pm2 logs"

ssh $ADMIN_USERNAME@$HOSTNAME "cd github/trustregistry-ui && git stash && git pull && source env.sh && npm ci && pm2 restart ${HOSTNAME} --update-env"
```

## Updating a running deployment

Log on to the server:

```sh
HOSTNAME=sandbox.trustregistry.eu
ADMIN_USERNAME=findy
ssh $ADMIN_USERNAME@$HOSTNAME
```

Reset environment variables if needed:

```sh
export API_URL='https://admin.findy.trustregistry.eu'
export PUBLIC_URL='https://findy.trustregistry.eu'
export AUTH_URL='https://auth.staging.findy.fi/realms/trustregistry-eu/protocol/openid-connect/token'
export CLIENT_ID='... (stored in 1Password) ...'
export CLIENT_SECRET='... (stored in 1Password) ...'
export SESSION_SECRET='... (stored in 1Password) ...'
```

Update service:

```sh
cd ~/github/trustregistry-ui
git stash
git pull
npm ci
pm2 restart ${HOSTNAME} --update-env
```

### Daily checks

`scripts/check-subordinates.js` checks every subordinate, prints a report and saves the results for the subordinate list. It changes nothing in the registry. It exits with 1 if a Trust Chain doesn't work or a subordinate could not be checked.

Try it in the app's directory, with the environment variables set. Start the new version of the app once before that, since it adds a column to the database.

```sh
node scripts/check-subordinates.js
```

To run it every morning, add this with `crontab -e`. It expects the `export` lines of the environment variables in `env.sh` in the app's directory:

```text
0 6 * * * cd $HOME/github/trustregistry-ui && . ./env.sh && node scripts/check-subordinates.js > $HOME/subordinate-checks.log 2>&1
```

### Upgrading to the subordinates table

Older versions kept subordinates' tenants in `tenant-map.json` and recorded the roles as a non-standard `roles` entry in the published Subordinate Statements. On its first start, the new version imports `tenant-map.json` into the database and renames it to `tenant-map.json.imported`; keep that file until you have checked the tenants in the UI. Until a subordinate is saved again, its roles are read from its old `roles` entry. To move them all into the database, delete the `roles` entries and republish the statements, run (with the environment variables set):

```sh
node scripts/migrate-roles.js           # shows what it would do
node scripts/migrate-roles.js --apply   # saves a backup (roles-backup-<time>.json) and makes the changes
```

If `git pull` refuses because an untracked `package-lock.json` would be overwritten (deployments made before the lockfile was committed), run `rm package-lock.json` and pull again.

The session cookie gets the `Secure` flag only when nginx passes `X-Forwarded-Proto` (see the nginx configuration above). On an older deployment, add `proxy_set_header X-Forwarded-Proto $scheme;` to the `location /` block in `/etc/nginx/conf.d/<hostname>.conf` and run `sudo systemctl reload nginx`.

### Trimming the published statements

Older versions copied entities' own metadata into their Subordinate Statements. To keep only the parameters the Trust Anchor asserts, and to add issuers' missing `display` from their Entity Configurations, run (with the environment variables set):

```sh
node scripts/trim-statements.js           # shows what it would change, and what wallets would see differently
node scripts/trim-statements.js --apply   # saves a backup (statements-backup-<time>.json) and makes the changes
```

The new version must be running first: older ones fill the edit form from the statement, so saving an entity the registry signs for would strip its Entity Configuration. If the script stops, fix the problem and run it again.

### Deleting unused registry accounts

Older versions created a registry account for every subordinate, also for those that sign their own Entity Configuration. To delete the unused accounts, run this on the server, in the app's directory (with the environment variables set):

```sh
node scripts/delete-unused-accounts.js           # shows what it would delete, and why it keeps the rest
node scripts/delete-unused-accounts.js --apply   # saves a backup (accounts-backup-<time>.json) and deletes them
```

The backup doesn't include private keys, which the registry never reveals, so a deleted account's keys can't be restored.
