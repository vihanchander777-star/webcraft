
const ITERATIONS = 310000;
const SESSION_DAYS = 7;
const GOOGLE_REDIRECT_URI =
  "https://webcraft.vihanchander777.workers.dev/auth/google/callback";

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function text(message, status = 400) {
  return new Response(message, {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8" }
  });
}

function randomHex(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(data, b => b.toString(16).padStart(2, "0")).join("");
}

function base64UrlToBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function decodeJwtPart(value) {
  return JSON.parse(
    new TextDecoder().decode(base64UrlToBytes(value))
  );
}

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0")).join("");
}

async function hashPassword(password, salt = randomHex(16)) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: new TextEncoder().encode(salt),
    iterations: ITERATIONS,
    hash: "SHA-256"
  }, key, 256);

  const result = Array.from(new Uint8Array(bits))
    .map(b => b.toString(16).padStart(2, "0")).join("");

  return `pbkdf2$${ITERATIONS}$${salt}$${result}`;
}

async function verifyPassword(password, stored) {
  if (!stored) return false;

  const [algorithm, iterations, salt, expected] = stored.split("$");

  if (algorithm !== "pbkdf2" || Number(iterations) !== ITERATIONS) {
    return false;
  }

  const actual = await hashPassword(password, salt);
  return actual.split("$")[3] === expected;
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(
    new RegExp("(?:^|;\\s*)" + name + "=([^;]*)")
  );
  return match ? match[1] : null;
}

function cookie(name, value, maxAge, path = "/") {
  return `${name}=${value}; HttpOnly; Secure; SameSite=Lax; Path=${path}; Max-Age=${maxAge}`;
}

async function currentUser(request, env) {
  const token = getCookie(request, "webcraft_session");
  if (!token) return null;

  const tokenHash = await sha256(token);

  return await env.DB.prepare(`
    SELECT users.id, users.email, users.role
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > CURRENT_TIMESTAMP
  `).bind(tokenHash).first();
}

async function createSession(user, env) {
  const token = randomHex();
  const tokenHash = await sha256(token);
  const expires = new Date(
    Date.now() + SESSION_DAYS * 86400000
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(randomHex(16), user.id, tokenHash, expires).run();

  return token;
}

async function verifyGoogleIdToken(idToken, expectedNonce, env) {
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("Invalid Google token.");

  const header = decodeJwtPart(parts[0]);
  const claims = decodeJwtPart(parts[1]);

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Invalid token algorithm.");
  }

  const keysResponse = await fetch(
    "https://www.googleapis.com/oauth2/v3/certs"
  );

  if (!keysResponse.ok) throw new Error("Could not verify Google token.");

  const keys = await keysResponse.json();
  const jwk = keys.keys.find(key => key.kid === header.kid);

  if (!jwk) throw new Error("Google signing key not found.");

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const validSignature = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    base64UrlToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );

  if (!validSignature) throw new Error("Invalid token signature.");

  const now = Math.floor(Date.now() / 1000);

  if (
    claims.iss !== "https://accounts.google.com" &&
    claims.iss !== "accounts.google.com"
  ) {
    throw new Error("Invalid token issuer.");
  }

  if (claims.aud !== env.GOOGLE_CLIENT_ID) {
    throw new Error("Invalid token audience.");
  }

  if (!claims.exp || claims.exp <= now) {
    throw new Error("Google token expired.");
  }

  if (claims.nonce !== expectedNonce) {
    throw new Error("Invalid login session.");
  }

  if (!claims.sub || !claims.email || claims.email_verified !== true) {
    throw new Error("Google account email is not verified.");
  }

  return {
    sub: claims.sub,
    email: String(claims.email).toLowerCase(),
    name: claims.name || ""
  };
}

async function googleLogin(userInfo, env) {
  let user = await env.DB.prepare(`
    SELECT id, email, role
    FROM users
    WHERE google_sub = ?
  `).bind(userInfo.sub).first();

  if (!user) {
    const existing = await env.DB.prepare(`
      SELECT id, email, role, google_sub
      FROM users
      WHERE email = ?
    `).bind(userInfo.email).first();

    if (existing) {
      if (existing.google_sub && existing.google_sub !== userInfo.sub) {
        throw new Error("This email is linked to another Google account.");
      }

      await env.DB.prepare(`
        UPDATE users SET google_sub = ?
        WHERE id = ?
      `).bind(userInfo.sub, existing.id).run();

      user = {
        id: existing.id,
        email: existing.email,
        role: existing.role
      };
    } else {
      const id = randomHex(16);

      // Random password hash: Google-created accounts do not use
      // this password for authentication.
      const passwordHash = await hashPassword(randomHex(32));

      await env.DB.prepare(`
        INSERT INTO users (id, email, password_hash, role, google_sub)
        VALUES (?, ?, ?, 'customer', ?)
      `).bind(
        id,
        userInfo.email,
        passwordHash,
        userInfo.sub
      ).run();

      user = {
        id,
        email: userInfo.email,
        role: "customer"
      };
    }
  }

  return user;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Start Google login
    if (request.method === "GET" && url.pathname === "/auth/google") {
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
        return text("Google login is not configured.", 500);
      }

      const state = randomHex(32);
      const nonce = randomHex(32);

      const googleUrl = new URL(
        "https://accounts.google.com/o/oauth2/v2/auth"
      );

      googleUrl.search = new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        redirect_uri: GOOGLE_REDIRECT_URI,
        response_type: "code",
        scope: "openid email profile",
        state,
        nonce,
        prompt: "select_account"
      }).toString();

      return Response.redirect(googleUrl.toString(), 302, {
        headers: {
          "Set-Cookie": [
            cookie("google_oauth_state", state, 600, "/auth/google/callback"),
            cookie("google_oauth_nonce", nonce, 600, "/auth/google/callback")
          ].join(", ")
        }
      });
    }

    // Google callback
    if (request.method === "GET" && url.pathname === "/auth/google/callback") {
      const state = getCookie(request, "google_oauth_state");
      const nonce = getCookie(request, "google_oauth_nonce");

      const clearOAuthCookies = [
        cookie("google_oauth_state", "", 0, "/auth/google/callback"),
        cookie("google_oauth_nonce", "", 0, "/auth/google/callback")
      ].join(", ");

      if (
        !state ||
        !nonce ||
        state !== url.searchParams.get("state")
      ) {
        return new Response("Google login session expired or invalid.", {
          status: 400,
          headers: { "Set-Cookie": clearOAuthCookies }
        });
      }

      if (url.searchParams.has("error")) {
        return new Response("Google login was cancelled.", {
          status: 400,
          headers: { "Set-Cookie": clearOAuthCookies }
        });
      }

      try {
        const code = url.searchParams.get("code");
        if (!code) throw new Error("Google did not return an authorization code.");

        const tokenResponse = await fetch(
          "https://oauth2.googleapis.com/token",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded"
            },
            body: new URLSearchParams({
              code,
              client_id: env.GOOGLE_CLIENT_ID,
              client_secret: env.GOOGLE_CLIENT_SECRET,
              redirect_uri: GOOGLE_REDIRECT_URI,
              grant_type: "authorization_code"
            })
          }
        );

        const tokenData = await tokenResponse.json();

        if (!tokenResponse.ok || !tokenData.id_token) {
          throw new Error("Google token exchange failed.");
        }

        const userInfo = await verifyGoogleIdToken(
          tokenData.id_token,
          nonce,
          env
        );

        const user = await googleLogin(userInfo, env);
        const sessionToken = await createSession(user, env);

        return new Response(null, {
          status: 302,
          headers: {
            "Location": "/",
            "Set-Cookie": [
              cookie("webcraft_session", sessionToken, SESSION_DAYS * 86400),
              clearOAuthCookies
            ].join(", ")
          }
        });
      } catch (error) {
        return new Response("Google login failed: " + error.message, {
          status: 400,
          headers: { "Set-Cookie": clearOAuthCookies }
        });
      }
    }

    // Email signup
    if (request.method === "POST" && url.pathname === "/api/signup") {
      try {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return json({ error: "Enter a valid email." }, 400);
        }

        if (password.length < 12 || password.length > 128) {
          return json({
            error: "Password must be 12–128 characters."
          }, 400);
        }

        const id = randomHex(16);
        const passwordHash = await hashPassword(password);

        await env.DB.prepare(`
          INSERT INTO users (id, email, password_hash, role)
          VALUES (?, ?, ?, 'customer')
        `).bind(id, email, passwordHash).run();

        const user = { id, email, role: "customer" };
        const token = await createSession(user, env);

        return json({ user }, 201, {
          "Set-Cookie": cookie(
            "webcraft_session",
            token,
            SESSION_DAYS * 86400
          )
        });
      } catch {
        return json({
          error: "Signup failed. The email may already exist."
        }, 400);
      }
    }

    // Email login
    if (request.method === "POST" && url.pathname === "/api/login") {
      try {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        const user = await env.DB.prepare(`
          SELECT id, email, password_hash, role
          FROM users WHERE email = ?
        `).bind(email).first();

        if (!user || !(await verifyPassword(password, user.password_hash))) {
          return json({ error: "Invalid email or password." }, 401);
        }

        const token = await createSession(user, env);

        return json({
          user: { id: user.id, email: user.email, role: user.role }
        }, 200, {
          "Set-Cookie": cookie(
            "webcraft_session",
            token,
            SESSION_DAYS * 86400
          )
        });
      } catch {
        return json({ error: "Login failed." }, 400);
      }
    }

    // Check current user
    if (request.method === "GET" && url.pathname === "/api/me") {
      const user = await currentUser(request, env);

      return user
        ? json({ user })
        : json({ error: "Not logged in." }, 401);
    }

    // Logout
    if (request.method === "POST" && url.pathname === "/api/logout") {
      const token = getCookie(request, "webcraft_session");

      if (token) {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash = ?"
        ).bind(await sha256(token)).run();
      }

      return json({ success: true }, 200, {
        "Set-Cookie": cookie("webcraft_session", "", 0)
      });
    }

    if (url.pathname.startsWith("/api/")) {
      return json({ error: "API route not found." }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
