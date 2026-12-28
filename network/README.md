# Infintus Network API

This Cloudflare Worker provides Google sign-in, D1-backed sessions, and a
public member directory. GitHub Pages remains the static frontend. OAuth
access tokens are used only to fetch the Google profile and are never stored.
The app requests only the `openid` and `profile` scopes; it does not request or
store email addresses. Session tokens are random, held in browser
`sessionStorage`, and only their SHA-256 hashes are stored in D1.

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
   Update `GOOGLE_CALLBACK_URL` in `wrangler.toml` to:

   ```text
   https://infintus-network-api.YOUR_WORKERS_SUBDOMAIN.workers.dev/auth/google/callback
   ```

5. In Google Cloud Console, create a project, configure the OAuth consent
   screen, and create an OAuth client ID of type **Web application**. Set its
   authorized redirect URI to the exact callback URL from step 4. The app
   homepage is `https://infintus-nicknames.github.io`. Google may restrict
   sign-in to test users until the consent screen is published.

6. Store the OAuth client credentials as Worker secrets. Never add them to
   this repository or send them in chat:

   ```sh
   npx wrangler secret put GOOGLE_CLIENT_ID
   npx wrangler secret put GOOGLE_CLIENT_SECRET
   ```

7. Deploy from this directory:

   ```sh
   npx wrangler deploy
   ```

8. Copy the deployed Worker base URL (for example
   `https://infintus-network-api.YOUR_WORKERS_SUBDOMAIN.workers.dev`) into
   `window.INFINTUS_API_URL` in the repository's `network-config.js`, then
   publish the updated GitHub Pages site.

The public profile form requires the user to confirm that their chosen display
name and short description will be public and that their Google avatar will
appear with the profile. Google account names and email addresses are not shown
in the public directory. `DELETE /api/membership` removes a public profile;
`POST /api/logout` revokes the current browser session.

The Google tables have separate names from the earlier GitHub prototype. If
that older schema was already applied, its tables remain unused and are not
automatically deleted; review and remove any old data separately if it is no
longer needed.

## Tests

Run the API tests with Node.js:

```sh
node --test
```
