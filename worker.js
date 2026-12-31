
const ITERATIONS = 310000;
const SESSION_DAYS = 7;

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
  return Array.from(data, b => b.toString(16).padStart(2, "0")).join("");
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

async function currentUser(request, env) {
  const token = getCookie(request, "webcraft_session");
  if (!token) return null;

  const tokenHash = await sha256(token);

  const session = await env.DB.prepare(`
    SELECT users.id, users.email, users.role
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
      AND sessions.expires_at > CURRENT_TIMESTAMP
  `).bind(tokenHash).first();

  return session || null;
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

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
          "Set-Cookie":
            `webcraft_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
        });
      } catch (error) {
        return json({ error: "Signup failed. The email may already exist." }, 400);
      }
    }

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
          "Set-Cookie":
            `webcraft_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
        });
      } catch {
        return json({ error: "Login failed." }, 400);
      }
    }

    if (request.method === "GET" && url.pathname === "/api/me") {
      const user = await currentUser(request, env);
      return user
        ? json({ user })
        : json({ error: "Not logged in." }, 401);
    }

    if (request.method === "POST" && url.pathname === "/api/logout") {
      const token = getCookie(request, "webcraft_session");

      if (token) {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash = ?"
        ).bind(await sha256(token)).run();
      }

      return json({ success: true }, 200, {
        "Set-Cookie":
          "webcraft_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
      });
    }

    if (url.pathname.startsWith("/api/")) {
      return json({ error: "API route not found." }, 404);
    }

    return env.ASSETS.fetch(request);
  }
};
