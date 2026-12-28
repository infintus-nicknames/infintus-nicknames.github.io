import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "../src/index.mjs";

class MemoryD1 {
  accounts = new Map();
  sessions = new Map();
  members = new Map();

  prepare(query) {
    return new MemoryStatement(this, query);
  }
}

class MemoryStatement {
  constructor(db, query) {
    this.db = db;
    this.query = query;
    this.values = [];
  }

  bind(...values) {
    this.values = values;
    return this;
  }

  async first() {
    if (this.query.includes("FROM google_auth_sessions s")) {
      const [tokenHash, now] = this.values;
      const session = this.db.sessions.get(tokenHash);
      if (!session || session.expires_at <= now) return null;
      const account = this.db.accounts.get(session.google_sub);
      return account ? { ...account, tokenHash } : null;
    }
    if (this.query.includes("FROM google_network_members WHERE google_sub")) {
      return this.db.members.get(this.values[0]) || null;
    }
    if (this.query.includes("RETURNING joined_at")) {
      const [googleSub, displayName, bio, joinedAt, updatedAt] = this.values;
      const existing = this.db.members.get(googleSub);
      const member = {
        display_name: displayName,
        bio,
        joined_at: existing?.joined_at || joinedAt,
        updated_at: updatedAt,
      };
      this.db.members.set(googleSub, member);
      return { joined_at: member.joined_at };
    }
    return null;
  }

  async all() {
    return {
      results: [...this.db.members.entries()]
        .map(([googleSub, member]) => ({
          display_name: member.display_name,
          bio: member.bio,
          joined_at: member.joined_at,
          avatar_url: this.db.accounts.get(googleSub).avatar_url,
        }))
        .sort((left, right) => left.joined_at - right.joined_at),
    };
  }

  async run() {
    const [first, second, third] = this.values;
    if (this.query.includes("INSERT INTO google_accounts")) {
      this.db.accounts.set(first, {
        google_sub: first,
        google_name: second,
        avatar_url: third,
      });
    } else if (this.query.includes("INSERT INTO google_auth_sessions")) {
      this.db.sessions.set(first, { google_sub: second, expires_at: third });
    } else if (this.query.includes("DELETE FROM google_auth_sessions WHERE expires_at")) {
      for (const [hash, session] of this.db.sessions) {
        if (session.expires_at <= first) this.db.sessions.delete(hash);
      }
    } else if (this.query.includes("DELETE FROM google_network_members")) {
      this.db.members.delete(first);
    } else if (this.query.includes("DELETE FROM google_auth_sessions WHERE token_hash")) {
      this.db.sessions.delete(first);
    } else if (this.query.includes("DELETE FROM google_accounts")) {
      for (const [googleSub] of this.db.accounts) {
        const hasMember = this.db.members.has(googleSub);
        const hasSession = [...this.db.sessions.values()]
          .some(session => session.google_sub === googleSub);
        if (!hasMember && !hasSession) this.db.accounts.delete(googleSub);
      }
    }
    return { success: true };
  }
}

function makeEnv() {
  return {
    SITE_ORIGIN: "https://infintus-nicknames.github.io",
    GOOGLE_CALLBACK_URL: "https://infintus-network-api.example.workers.dev/auth/google/callback",
    GOOGLE_CLIENT_ID: "test-client",
    GOOGLE_CLIENT_SECRET: "test-secret",
    DB: new MemoryD1(),
  };
}

test("Google OAuth validates state and issues a hashed server-side session", async t => {
  const env = makeEnv();
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  globalThis.fetch = async url => {
    if (String(url).includes("oauth2.googleapis.com/token")) {
      return Response.json({ access_token: "google-access-token" });
    }
    return Response.json({
      sub: "google-sub-1234",
      name: "Test Member",
      picture: "https://lh3.googleusercontent.com/a/test-avatar",
    });
  };

  const login = await worker.fetch(new Request("https://api.example.workers.dev/auth/google"), env);
  const authorizationUrl = new URL(login.headers.get("Location"));
  const state = authorizationUrl.searchParams.get("state");
  const cookie = login.headers.get("Set-Cookie").split(";")[0];
  assert.equal(authorizationUrl.origin, "https://accounts.google.com");
  assert.equal(authorizationUrl.searchParams.get("scope"), "openid profile");
  assert.match(login.headers.get("Set-Cookie"), /Secure; HttpOnly; SameSite=Lax/);

  const rejected = await worker.fetch(
    new Request(`https://api.example.workers.dev/auth/google/callback?code=bad&state=wrong`, {
      headers: { Cookie: cookie },
    }),
    env,
  );
  assert.equal(new URL(rejected.headers.get("Location")).hash, "#infintus_auth=failed");
  assert.equal(env.DB.accounts.size, 0);

  const callback = await worker.fetch(
    new Request(`https://api.example.workers.dev/auth/google/callback?code=valid&state=${state}`, {
      headers: { Cookie: cookie },
    }),
    env,
  );
  const callbackUrl = new URL(callback.headers.get("Location"));
  const token = new URLSearchParams(callbackUrl.hash.slice(1)).get("infintus_token");
  assert.equal(callbackUrl.origin, env.SITE_ORIGIN);
  assert.ok(token);
  assert.equal(env.DB.sessions.size, 1);
  assert.equal([...env.DB.sessions.keys()][0].includes(token), false);

  const me = await worker.fetch(
    new Request("https://api.example.workers.dev/api/me", {
      headers: { Authorization: `Bearer ${token}`, Origin: env.SITE_ORIGIN },
    }),
    env,
  );
  assert.equal(me.status, 200);
  assert.equal((await me.json()).account.googleName, "Test Member");

  const invalidBody = await worker.fetch(
    new Request("https://api.example.workers.dev/api/register", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: env.SITE_ORIGIN,
        "Content-Type": "application/json",
      },
      body: "null",
    }),
    env,
  );
  assert.equal(invalidBody.status, 400);

  const missingConsent = await worker.fetch(
    new Request("https://api.example.workers.dev/api/register", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: env.SITE_ORIGIN,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ displayName: "Member", bio: "Hello", publicConsent: false }),
    }),
    env,
  );
  assert.equal(missingConsent.status, 400);
  assert.equal(env.DB.members.size, 0);

  const registration = await worker.fetch(
    new Request("https://api.example.workers.dev/api/register", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: env.SITE_ORIGIN,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        displayName: "Test Member",
        bio: "Profile description",
        publicConsent: true,
      }),
    }),
    env,
  );
  assert.equal(registration.status, 201);
  assert.equal((await registration.json()).member.display_name, "Test Member");

  const directory = await worker.fetch(
    new Request("https://api.example.workers.dev/api/members", {
      headers: { Origin: env.SITE_ORIGIN },
    }),
    env,
  );
  const directoryData = await directory.json();
  assert.equal(directoryData.members.length, 1);
  assert.deepEqual(Object.keys(directoryData.members[0]).sort(), [
    "avatar_url",
    "bio",
    "display_name",
    "joined_at",
  ]);

  const leave = await worker.fetch(
    new Request("https://api.example.workers.dev/api/membership", {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: env.SITE_ORIGIN,
      },
    }),
    env,
  );
  assert.equal(leave.status, 200);
  assert.equal(env.DB.members.size, 0);

  const logout = await worker.fetch(
    new Request("https://api.example.workers.dev/api/logout", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        Origin: env.SITE_ORIGIN,
      },
    }),
    env,
  );
  assert.equal(logout.status, 200);
  assert.equal(env.DB.accounts.size, 0);
});

test("CORS only permits the configured site origin", async () => {
  const env = makeEnv();
  const allowed = await worker.fetch(
    new Request("https://api.example.workers.dev/api/members", {
      headers: { Origin: env.SITE_ORIGIN },
    }),
    env,
  );
  assert.equal(allowed.headers.get("Access-Control-Allow-Origin"), env.SITE_ORIGIN);

  const blocked = await worker.fetch(
    new Request("https://api.example.workers.dev/api/members", {
      headers: { Origin: "https://attacker.example" },
    }),
    env,
  );
  assert.equal(blocked.headers.get("Access-Control-Allow-Origin"), null);

  const preflight = await worker.fetch(
    new Request("https://api.example.workers.dev/api/register", {
      method: "OPTIONS",
      headers: { Origin: env.SITE_ORIGIN },
    }),
    env,
  );
  assert.equal(preflight.status, 204);
  assert.match(preflight.headers.get("Access-Control-Allow-Headers"), /Authorization/);
});
test("public registration requires a same-origin request, a session, and explicit consent", async () => {
  const env = makeEnv();
  const outsider = await worker.fetch(
    new Request("https://api.example.workers.dev/api/register", {
      method: "POST",
      headers: {
        Origin: "https://attacker.example",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ displayName: "Visitor", bio: "", publicConsent: true }),
    }),
    env,
  );
  assert.equal(outsider.status, 403);

  const unauthorized = await worker.fetch(
    new Request("https://api.example.workers.dev/api/register", {
      method: "POST",
      headers: { Origin: env.SITE_ORIGIN, "Content-Type": "application/json" },
      body: JSON.stringify({ displayName: "Visitor", bio: "", publicConsent: true }),
    }),
    env,
  );
  assert.equal(unauthorized.status, 401);
  assert.equal(env.DB.members.size, 0);
});
