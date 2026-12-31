
const ITERATIONS = 310000;
const SESSION_DAYS = 7;

const GOOGLE_REDIRECT_URI =
  "https://webcraft.vihanchander777.workers.dev/auth/google/callback";

const GOOGLE_ISSUERS = [
  "https://accounts.google.com",
  "accounts.google.com"
];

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

function randomHex(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(data, b =>
    b.toString(16).padStart(2, "0")
  ).join("");
}

async function sha256(value) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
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
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");

  return `pbkdf2$${ITERATIONS}$${salt}$${result}`;
}

async function verifyPassword(password, stored) {
  if (!stored) return false;

  const [algorithm, iterations, salt, expected] =
    stored.split("$");

  if (
    algorithm !== "pbkdf2" ||
    Number(iterations) !== ITERATIONS
  ) return false;

  const actual = await hashPassword(password, salt);
  return actual.split("$")[3] === expected;
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  const match = cookies.match(
    new RegExp("(?:^|;\\s*)" + name + "=([^;]*)")
  );

  return match ? match[1] : null;
}

function makeCookie(name, value, maxAge, path = "/") {
  return `${name}=${value}; HttpOnly; Secure; SameSite=Lax; Path=${path}; Max-Age=${maxAge}`;
}

function appendCookies(headers, cookies) {
  for (const value of cookies) {
    headers.append("Set-Cookie", value);
  }
}

function clearGoogleCookies() {
  const path = "/auth/google/callback";

  return [
    makeCookie("google_state", "", 0, path),
    makeCookie("google_nonce", "", 0, path),
    makeCookie("google_verifier", "", 0, path)
  ];
}

function decodeBase64Url(value) {
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded =
    base64 + "=".repeat((4 - base64.length % 4) % 4);

  const binary = atob(padded);

  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function decodeJwtPart(value) {
  return JSON.parse(
    new TextDecoder().decode(decodeBase64Url(value))
  );
}

async function pkceChallenge(verifier) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  );

  return btoa(
    String.fromCharCode(...new Uint8Array(digest))
  )
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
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
  const token = randomHex(32);
  const tokenHash = await sha256(token);

  const expires = new Date(
    Date.now() + SESSION_DAYS * 86400000
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions
      (id, user_id, token_hash, expires_at)
    VALUES (?, ?, ?, ?)
  `).bind(
    randomHex(16),
    user.id,
    tokenHash,
    expires
  ).run();

  return token;
}

async function verifyGoogleToken(idToken, expectedNonce, env) {
  const parts = idToken.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid Google token.");
  }

  const header = decodeJwtPart(parts[0]);
  const claims = decodeJwtPart(parts[1]);

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Invalid signing algorithm.");
  }

  const response = await fetch(
    "https://www.googleapis.com/oauth2/v3/certs"
  );

  if (!response.ok) {
    throw new Error("Google verification unavailable.");
  }

  const keyData = await response.json();
  const jwk = keyData.keys.find(
    key => key.kid === header.kid
  );

  if (!jwk) {
    throw new Error("Google signing key not found.");
  }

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

  const signatureValid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    decodeBase64Url(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );

  if (!signatureValid) {
    throw new Error("Invalid Google signature.");
  }

  const now = Math.floor(Date.now() / 1000);

  const audienceValid =
    claims.aud === env.GOOGLE_CLIENT_ID ||
    (
      Array.isArray(claims.aud) &&
      claims.aud.includes(env.GOOGLE_CLIENT_ID)
    );

  if (!audienceValid) {
    throw new Error("Invalid Google audience.");
  }

  if (
    claims.azp &&
    claims.azp !== env.GOOGLE_CLIENT_ID
  ) {
    throw new Error("Invalid authorized presenter.");
  }

  if (!GOOGLE_ISSUERS.includes(claims.iss)) {
    throw new Error("Invalid Google issuer.");
  }

  if (
    !claims.exp ||
    claims.exp <= now ||
    !claims.iat ||
    claims.iat > now + 60
  ) {
    throw new Error("Google token expired or invalid.");
  }

  if (claims.nonce !== expectedNonce) {
    throw new Error("Invalid OAuth nonce.");
  }

  if (
    !claims.sub ||
    !claims.email ||
    !(
      claims.email_verified === true ||
      claims.email_verified === "true"
    )
  ) {
    throw new Error("Verified Google email required.");
  }

  return {
    sub: claims.sub,
    email: claims.email.toLowerCase()
  };
}

async function googleLogin(info, env) {
  let user = await env.DB.prepare(`
    SELECT id, email, role
    FROM users
    WHERE google_sub = ?
  `).bind(info.sub).first();

  if (user) return user;

  const existing = await env.DB.prepare(`
    SELECT id, email, role, google_sub
    FROM users
    WHERE email = ?
  `).bind(info.email).first();

  if (existing) {
    if (existing.google_sub &&
        existing.google_sub !== info.sub) {
      throw new Error("Account linking conflict.");
    }

    await env.DB.prepare(`
      UPDATE users
      SET google_sub = ?
      WHERE id = ?
    `).bind(info.sub, existing.id).run();

    return {
      id: existing.id,
      email: existing.email,
      role: existing.role
    };
  }

  const id = randomHex(16);
  const passwordHash = await hashPassword(randomHex(32));

  await env.DB.prepare(`
    INSERT INTO users
      (id, email, password_hash, role, google_sub)
    VALUES (?, ?, ?, 'customer', ?)
  `).bind(
    id,
    info.email,
    passwordHash,
    info.sub
  ).run();

  return {
    id,
    email: info.email,
    role: "customer"
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // GOOGLE SIGN-IN START
    if (
      request.method === "GET" &&
      url.pathname === "/auth/google"
    ) {
      if (
        !env.GOOGLE_CLIENT_ID ||
        !env.GOOGLE_CLIENT_SECRET
      ) {
        return json({
          error: "Google authentication is not configured."
        }, 500);
      }

      const state = randomHex(32);
      const nonce = randomHex(32);
      const verifier = randomHex(32);
      const challenge = await pkceChallenge(verifier);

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
        code_challenge: challenge,
        code_challenge_method: "S256",
        prompt: "select_account"
      }).toString();

      const headers = new Headers({
        "Location": googleUrl.toString(),
        "Cache-Control": "no-store"
      });

      appendCookies(headers, [
        makeCookie("google_state", state, 600,
          "/auth/google/callback"),
        makeCookie("google_nonce", nonce, 600,
          "/auth/google/callback"),
        makeCookie("google_verifier", verifier, 600,
          "/auth/google/callback")
      ]);

      return new Response(null, {
        status: 302,
        headers
      });
    }

    // GOOGLE SIGN-IN CALLBACK
    if (
      request.method === "GET" &&
      url.pathname === "/auth/google/callback"
    ) {
      const state = getCookie(request, "google_state");
      const nonce = getCookie(request, "google_nonce");
      const verifier = getCookie(request, "google_verifier");

      const clearCookies = clearGoogleCookies();

      if (
        !state ||
        !nonce ||
        !verifier ||
        state !== url.searchParams.get("state")
      ) {
        const headers = new Headers();
        appendCookies(headers, clearCookies);

        return new Response(
          "Invalid or expired Google login session.",
          { status: 400, headers }
        );
      }

      if (url.searchParams.has("error")) {
        const headers = new Headers();
        appendCookies(headers, clearCookies);

        return new Response(
          "Google sign-in was cancelled.",
          { status: 400, headers }
        );
      }

      try {
        const code = url.searchParams.get("code");

        if (!code) {
          throw new Error("Authorization code missing.");
        }

        const tokenResponse = await fetch(
          "https://oauth2.googleapis.com/token",
          {
            method: "POST",
            headers: {
              "Content-Type":
                "application/x-www-form-urlencoded"
            },
            body: new URLSearchParams({
              code,
              client_id: env.GOOGLE_CLIENT_ID,
              client_secret: env.GOOGLE_CLIENT_SECRET,
              redirect_uri: GOOGLE_REDIRECT_URI,
              grant_type: "authorization_code",
              code_verifier: verifier
            })
          }
        );

        const tokenData = await tokenResponse.json();

        if (
          !tokenResponse.ok ||
          !tokenData.id_token
        ) {
          throw new Error("Google token exchange failed.");
        }

        const info = await verifyGoogleToken(
          tokenData.id_token,
          nonce,
          env
        );

        const user = await googleLogin(info, env);
        const sessionToken = await createSession(user, env);

        const headers = new Headers({
          "Location": "/",
          "Cache-Control": "no-store"
        });

        appendCookies(headers, [
          makeCookie(
            "webcraft_session",
            sessionToken,
            SESSION_DAYS * 86400
          ),
          ...clearCookies
        ]);

        return new Response(null, {
          status: 302,
          headers
        });

      } catch (error) {
        const headers = new Headers();
        appendCookies(headers, clearCookies);

        return new Response(
          "Google login failed: " + error.message,
          { status: 400, headers }
        );
      }
    }

    // CUSTOMER SIGNUP
    if (
      request.method === "POST" &&
      url.pathname === "/api/signup"
    ) {
      try {
        const body = await request.json();

        const email = String(body.email || "")
          .trim().toLowerCase();

        const password = String(body.password || "");

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return json({ error: "Invalid email." }, 400);
        }

        if (password.length < 12 || password.length > 128) {
          return json({
            error: "Password must be 12–128 characters."
          }, 400);
        }

        const id = randomHex(16);
        const passwordHash = await hashPassword(password);

        await env.DB.prepare(`
          INSERT INTO users
            (id, email, password_hash, role)
          VALUES (?, ?, ?, 'customer')
        `).bind(id, email, passwordHash).run();

        const user = {
          id,
          email,
          role: "customer"
        };

        const token = await createSession(user, env);

        return json({ user }, 201, {
          "Set-Cookie": makeCookie(
            "webcraft_session",
            token,
            SESSION_DAYS * 86400
          )
        });

      } catch {
        return json({
          error: "Signup failed. Email may already exist."
        }, 400);
      }
    }

    // CUSTOMER LOGIN
    if (
      request.method === "POST" &&
      url.pathname === "/api/login"
    ) {
      try {
        const body = await request.json();

        const email = String(body.email || "")
          .trim().toLowerCase();

        const password = String(body.password || "");

        const user = await env.DB.prepare(`
          SELECT id, email, password_hash, role
          FROM users
          WHERE email = ?
        `).bind(email).first();

        if (
          !user ||
          !(await verifyPassword(password, user.password_hash))
        ) {
          return json({
            error: "Invalid email or password."
          }, 401);
        }

        const token = await createSession(user, env);

        return json({
          user: {
            id: user.id,
            email: user.email,
            role: user.role
          }
        }, 200, {
          "Set-Cookie": makeCookie(
            "webcraft_session",
            token,
            SESSION_DAYS * 86400
          )
        });

      } catch {
        return json({ error: "Login failed." }, 400);
      }
    }

    // CURRENT USER
    if (
      request.method === "GET" &&
      url.pathname === "/api/me"
    ) {
      const user = await currentUser(request, env);

      return user
        ? json({ user })
        : json({ error: "Not logged in." }, 401);
    }

    // LOGOUT
    if (
      request.method === "POST" &&
      url.pathname === "/api/logout"
    ) {
      const token = getCookie(
        request,
        "webcraft_session"
      );

      if (token) {
        await env.DB.prepare(`
          DELETE FROM sessions
          WHERE token_hash = ?
        `).bind(await sha256(token)).run();
      }

      return json({ success: true }, 200, {
        "Set-Cookie": makeCookie(
          "webcraft_session",
          "",
          0
        )
      });
    }

    if (url.pathname.startsWith("/api/")) {
      return json({
        error: "API route not found."
      }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
