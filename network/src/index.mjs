const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const STATE_COOKIE = "__Host-infintus_oauth_state";

function jsonResponse(request, env, body, status = 200) {
  const headers = new Headers({
    "Cache-Control": "no-store",
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Vary": "Origin",
  });
  if (request.headers.get("Origin") === env.SITE_ORIGIN) {
    headers.set("Access-Control-Allow-Origin", env.SITE_ORIGIN);
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function redirectResponse(location, headers = {}) {
  return new Response(null, {
    status: 302,
    headers: {
      "Cache-Control": "no-store",
      "Location": location,
      ...headers,
    },
  });
}

function requireHttpsUrl(value, label) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`Invalid ${label} configuration`);
  }
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error(`Invalid ${label} configuration`);
  }
  return url;
}

function siteOrigin(env) {
  const url = requireHttpsUrl(env.SITE_ORIGIN, "SITE_ORIGIN");
  if (url.origin !== env.SITE_ORIGIN) {
    throw new Error("SITE_ORIGIN must not include a path");
  }
  return url.origin;
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

async function sha256(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

function cookieValue(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  for (const cookie of cookies.split(";")) {
    const separator = cookie.indexOf("=");
    if (separator < 0) continue;
    if (cookie.slice(0, separator).trim() === name) {
      return cookie.slice(separator + 1).trim();
    }
  }
  return null;
}

function equalSecret(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

function stateCookie(value, maxAge) {
  return `${STATE_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Lax`;
}

function isAllowedOrigin(request, env) {
  return request.headers.get("Origin") === env.SITE_ORIGIN;
}

function unauthorized(request, env) {
  return jsonResponse(request, env, { error: "unauthorized" }, 401);
}

async function currentSession(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const match = /^Bearer ([A-Za-z0-9_-]{40,60})$/.exec(authorization);
  if (!match) return null;

  const tokenHash = await sha256(match[1]);
  const now = Math.floor(Date.now() / 1000);
  const session = await env.DB.prepare(
    `SELECT a.google_sub, a.google_name, a.avatar_url
     FROM google_auth_sessions s
     JOIN google_accounts a ON a.google_sub = s.google_sub
     WHERE s.token_hash = ? AND s.expires_at > ?`,
  ).bind(tokenHash, now).first();

  return session ? { ...session, tokenHash } : null;
}

async function removeExpiredData(db, now) {
  await db.prepare("DELETE FROM google_auth_sessions WHERE expires_at <= ?").bind(now).run();
  await db.prepare(
    `DELETE FROM google_accounts
     WHERE NOT EXISTS (
       SELECT 1 FROM google_network_members WHERE google_network_members.google_sub = google_accounts.google_sub
     )
     AND NOT EXISTS (
       SELECT 1 FROM google_auth_sessions WHERE google_auth_sessions.google_sub = google_accounts.google_sub
     )`,
  ).run();
}

async function beginGoogleLogin(env) {
  const origin = siteOrigin(env);
  const callback = requireHttpsUrl(env.GOOGLE_CALLBACK_URL, "GOOGLE_CALLBACK_URL");
  if (callback.search || callback.hash || callback.pathname !== "/auth/google/callback") {
    throw new Error("GOOGLE_CALLBACK_URL must point to /auth/google/callback");
  }
  if (!env.GOOGLE_CLIENT_ID) throw new Error("GOOGLE_CLIENT_ID is not configured");

  const state = randomToken();
  const authorizationUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  authorizationUrl.searchParams.set("client_id", env.GOOGLE_CLIENT_ID);
  authorizationUrl.searchParams.set("redirect_uri", callback.href);
  authorizationUrl.searchParams.set("response_type", "code");
  authorizationUrl.searchParams.set("scope", "openid profile");
  authorizationUrl.searchParams.set("state", state);
  authorizationUrl.searchParams.set("access_type", "online");
  authorizationUrl.searchParams.set("include_granted_scopes", "true");
  authorizationUrl.searchParams.set("prompt", "select_account");

  return redirectResponse(authorizationUrl.href, {
    "Set-Cookie": stateCookie(state, 600),
    "Referrer-Policy": "no-referrer",
  });
}

function googleLoginFailure(origin, clearState) {
  return redirectResponse(`${origin}/#infintus_auth=failed`, {
    ...clearState,
    "Referrer-Policy": "no-referrer",
  });
}

async function finishGoogleLogin(request, env) {
  const origin = siteOrigin(env);
  const params = new URL(request.url).searchParams;
  const state = params.get("state");
  const savedState = cookieValue(request, STATE_COOKIE);
  const clearState = { "Set-Cookie": stateCookie("", 0) };

  if (params.has("error") || !equalSecret(state, savedState)) {
    return googleLoginFailure(origin, clearState);
  }

  const code = params.get("code");
  if (!code || !env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return googleLoginFailure(origin, clearState);
  }

  let tokenData;
  let profile;
  try {
    const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        code,
        grant_type: "authorization_code",
        redirect_uri: env.GOOGLE_CALLBACK_URL,
      }),
    });
    if (!tokenResponse.ok) return googleLoginFailure(origin, clearState);
    tokenData = await tokenResponse.json();
    if (!tokenData || typeof tokenData !== "object" ||
        typeof tokenData.access_token !== "string") {
      return googleLoginFailure(origin, clearState);
    }

    const profileResponse = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    if (!profileResponse.ok) return googleLoginFailure(origin, clearState);
    profile = await profileResponse.json();
  } catch {
    return googleLoginFailure(origin, clearState);
  }

  if (!profile || typeof profile !== "object" ||
      typeof profile.sub !== "string" || !/^[A-Za-z0-9_-]{1,255}$/.test(profile.sub)) {
    return googleLoginFailure(origin, clearState);
  }
  const googleName = typeof profile.name === "string" && profile.name.trim()
    ? profile.name.trim().slice(0, 100)
    : "Utilizator Google";
  let avatarUrl = null;
  if (typeof profile.picture === "string") {
    try {
      const picture = new URL(profile.picture);
      if (picture.protocol === "https:" &&
          (picture.hostname === "googleusercontent.com" ||
            picture.hostname.endsWith(".googleusercontent.com"))) {
        avatarUrl = picture.href;
      }
    } catch {
      avatarUrl = null;
    }
  }

  const googleSub = profile.sub;
  const now = Math.floor(Date.now() / 1000);
  await removeExpiredData(env.DB, now);
  await env.DB.prepare(
    `INSERT INTO google_accounts (google_sub, google_name, avatar_url, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(google_sub) DO UPDATE SET
       google_name = excluded.google_name,
       avatar_url = excluded.avatar_url,
       updated_at = excluded.updated_at`,
  ).bind(googleSub, googleName, avatarUrl, now).run();

  const sessionToken = randomToken();
  const tokenHash = await sha256(sessionToken);
  await env.DB.prepare(
    "INSERT INTO google_auth_sessions (token_hash, google_sub, expires_at) VALUES (?, ?, ?)",
  ).bind(tokenHash, googleSub, now + SESSION_TTL_SECONDS).run();

  return redirectResponse(`${origin}/#infintus_token=${encodeURIComponent(sessionToken)}`, {
    ...clearState,
    "Referrer-Policy": "no-referrer",
  });
}

async function handleApi(request, env, pathname) {
  if (request.method === "OPTIONS") {
    if (!isAllowedOrigin(request, env)) {
      return jsonResponse(request, env, { error: "origin_not_allowed" }, 403);
    }
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": env.SITE_ORIGIN,
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": "Authorization, Content-Type",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin",
      },
    });
  }

  if (request.method === "GET" && pathname === "/api/members") {
    const result = await env.DB.prepare(
      `SELECT m.display_name, m.bio, m.joined_at,
              a.avatar_url
       FROM google_network_members m
       JOIN google_accounts a ON a.google_sub = m.google_sub
       ORDER BY m.joined_at ASC, m.display_name COLLATE NOCASE ASC`,
    ).all();
    return jsonResponse(request, env, { members: result.results || [] });
  }

  if (request.method === "GET" && pathname === "/api/me") {
    const session = await currentSession(request, env);
    if (!session) return unauthorized(request, env);
    const member = await env.DB.prepare(
      `SELECT display_name, bio, joined_at
       FROM google_network_members WHERE google_sub = ?`,
    ).bind(session.google_sub).first();
    return jsonResponse(request, env, {
      account: {
        googleName: session.google_name,
        avatarUrl: session.avatar_url,
      },
      member: member || null,
    });
  }

  if (request.method === "POST" && pathname === "/api/register") {
    if (!isAllowedOrigin(request, env)) {
      return jsonResponse(request, env, { error: "origin_not_allowed" }, 403);
    }
    const session = await currentSession(request, env);
    if (!session) return unauthorized(request, env);

    let input;
    try {
      input = await request.json();
    } catch {
      return jsonResponse(request, env, { error: "invalid_json" }, 400);
    }
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return jsonResponse(request, env, { error: "invalid_profile" }, 400);
    }
    const displayName = typeof input.displayName === "string" ? input.displayName.trim() : "";
    const bio = typeof input.bio === "string" ? input.bio.trim() : null;
    const publicConsent = input.publicConsent === true;
    if (Array.from(displayName).length < 2 || Array.from(displayName).length > 40 ||
        bio === null || Array.from(bio).length > 160 || !publicConsent) {
      return jsonResponse(request, env, { error: "invalid_profile" }, 400);
    }

    const now = Math.floor(Date.now() / 1000);
    const savedMember = await env.DB.prepare(
      `INSERT INTO google_network_members (google_sub, display_name, bio, joined_at, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(google_sub) DO UPDATE SET
         display_name = excluded.display_name,
         bio = excluded.bio,
         updated_at = excluded.updated_at
       RETURNING joined_at`,
    ).bind(session.google_sub, displayName, bio, now, now).first();
    return jsonResponse(request, env, {
      member: {
        display_name: displayName,
        bio,
        joined_at: savedMember.joined_at,
        avatar_url: session.avatar_url,
      },
    }, 201);
  }

  if (request.method === "DELETE" && pathname === "/api/membership") {
    if (!isAllowedOrigin(request, env)) {
      return jsonResponse(request, env, { error: "origin_not_allowed" }, 403);
    }
    const session = await currentSession(request, env);
    if (!session) return unauthorized(request, env);
    await env.DB.prepare("DELETE FROM google_network_members WHERE google_sub = ?")
      .bind(session.google_sub).run();
    return jsonResponse(request, env, { deleted: true });
  }

  if (request.method === "POST" && pathname === "/api/logout") {
    if (!isAllowedOrigin(request, env)) {
      return jsonResponse(request, env, { error: "origin_not_allowed" }, 403);
    }
    const session = await currentSession(request, env);
    if (!session) return unauthorized(request, env);
    await env.DB.prepare("DELETE FROM google_auth_sessions WHERE token_hash = ?")
      .bind(session.tokenHash).run();
    await removeExpiredData(env.DB, Math.floor(Date.now() / 1000));
    return jsonResponse(request, env, { loggedOut: true });
  }

  return jsonResponse(request, env, { error: "not_found" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/auth/google") {
      return beginGoogleLogin(env);
    }
    if (request.method === "GET" && url.pathname === "/auth/google/callback") {
      return finishGoogleLogin(request, env);
    }
    if (url.pathname.startsWith("/api/")) {
      return handleApi(request, env, url.pathname);
    }
    return jsonResponse(request, env, { error: "not_found" }, 404);
  },
  async scheduled(_controller, env) {
    await removeExpiredData(env.DB, Math.floor(Date.now() / 1000));
  },
};
