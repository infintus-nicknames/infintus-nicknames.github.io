# Infintus Network API

This Cloudflare Worker provides GitHub OAuth sign-in, a D1-backed session, and
an optional public member profile. GitHub Pages remains the static frontend.
OAuth access tokens are used only to fetch the GitHub profile and are never
stored. Session tokens are random, held in browser `sessionStorage`, and only
their SHA-256 hashes are stored in D1. Login-only GitHub profile rows are
deleted after their sessions expire; active public member profiles remain until
the member chooses to leave the network.

## One-time setup

Run all commands below from the `network/` directory.

1. Install Wrangler and sign in to the Cloudflare account that will host the
   Worker:

   ```sh
   npx wrangler login
   ```

2. Create the D1 database and copy the returned ID into `database_id` in
   `wrangler.toml`:

   ```sh
   npx wrangler d1 create infintus-nicknames-network
   ```

3. Apply the schema:

   ```sh
   npx wrangler d1 execute infintus-nicknames-network --remote --file=./schema.sql
   ```

4. Enable a `workers.dev` subdomain in Cloudflare if it is not already enabled.
   Update `GITHUB_CALLBACK_URL` in `wrangler.toml` to:

   ```text
   https://infintus-network-api.YOUR_WORKERS_SUBDOMAIN.workers.dev/auth/github/callback
   ```

5. Create a GitHub OAuth App under GitHub **Settings → Developer settings →
   OAuth Apps**. Set its homepage URL to `https://infintus-nicknames.github.io`
   and its callback URL to the exact Worker callback URL from step 4.

6. Store the OAuth App credentials as Worker secrets. Never add them to this
   repository or send them in chat:

   ```sh
   npx wrangler secret put GITHUB_CLIENT_ID
   npx wrangler secret put GITHUB_CLIENT_SECRET
   ```

7. Deploy from this directory:

   ```sh
   npx wrangler deploy
   ```

8. Copy the deployed Worker base URL (for example
   `https://infintus-network-api.YOUR_WORKERS_SUBDOMAIN.workers.dev`) into
   `window.INFINTUS_API_URL` in the repository's `network-config.js`, then
   publish the updated GitHub Pages site.

The public profile form requires the user to confirm that their display name,
GitHub username, avatar, and short description will appear in the public
member directory. `DELETE /api/membership` removes that public profile;
`POST /api/logout` revokes the current browser session.

## Tests

Run the API tests with Node.js:

```sh
node --test
```
