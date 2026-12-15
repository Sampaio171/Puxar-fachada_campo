"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");

const password = process.env.ACCESS_PASSWORD;
if (!password) {
  throw new Error("Set the ACCESS_PASSWORD environment variable before starting the server.");
}

const port = Number(process.env.PORT || 3000);
const sessionLifetimeMs = 8 * 60 * 60 * 1000;
const attemptWindowMs = 15 * 60 * 1000;
const maxAttempts = 8;
const sessions = new Map();
const loginAttempts = new Map();
const publicFiles = {
  "/login": ["login.html", "text/html; charset=utf-8"],
  "/banner-corporativo.png": ["banner-corporativo.png", "image/png"],
  "/": ["index.html", "text/html; charset=utf-8"],
  "/fachadas.js": ["fachadas.js", "text/javascript; charset=utf-8"]
};
const fileContents = new Map(
  Object.entries(publicFiles).map(([route, [filename, contentType]]) => [
    route,
    { content: fs.readFileSync(path.join(__dirname, filename)), contentType }
  ])
);

function send(res, status, body, contentType = "text/plain; charset=utf-8", headers = {}) {
  res.writeHead(status, {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; img-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    ...headers
  });
  res.end(body);
}

function sessionFor(req) {
  const cookie = req.headers.cookie || "";
  const match = cookie.match(/(?:^|;\s*)session=([a-f0-9]{64})(?:;|$)/);
  if (!match) return null;
  const expiresAt = sessions.get(match[1]);
  if (!expiresAt) return null;
  if (expiresAt <= Date.now()) {
    sessions.delete(match[1]);
    return null;
  }
  return match[1];
}

function securePasswordMatch(candidate) {
  const candidateHash = crypto.createHash("sha256").update(candidate, "utf8").digest();
  const configuredHash = crypto.createHash("sha256").update(password, "utf8").digest();
  return crypto.timingSafeEqual(candidateHash, configuredHash);
}

function allowedLoginAttempt(ip) {
  const now = Date.now();
  for (const [token, expiresAt] of sessions) {
    if (expiresAt <= now) sessions.delete(token);
  }
  for (const [attemptIp, state] of loginAttempts) {
    if (state.resetAt <= now) loginAttempts.delete(attemptIp);
  }
  let state = loginAttempts.get(ip);
  if (!state || state.resetAt <= now) {
    state = { count: 0, resetAt: now + attemptWindowMs };
    loginAttempts.set(ip, state);
  }
  if (state.count >= maxAttempts) return false;
  state.count += 1;
  return true;
}

function handleLogin(req, res) {
  const forwardedFor = req.headers["x-forwarded-for"];
  const ip = (typeof forwardedFor === "string" ? forwardedFor.split(",")[0].trim() : req.socket.remoteAddress) || "unknown";
  if (!allowedLoginAttempt(ip)) {
    send(res, 429, "Too many attempts.");
    return;
  }

  const chunks = [];
  let size = 0;
  let tooLarge = false;
  req.on("data", chunk => {
    if (tooLarge) return;
    size += chunk.length;
    if (size > 1024) {
      tooLarge = true;
      chunks.length = 0;
      send(res, 413, "Request too large.");
      return;
    }
    chunks.push(chunk);
  });
  req.on("end", () => {
    if (tooLarge || res.destroyed || res.writableEnded) return;
    const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
    const candidate = form.get("password") || "";
    if (!securePasswordMatch(candidate)) {
      send(res, 401, "Incorrect password.");
      return;
    }

    loginAttempts.delete(ip);
    const token = crypto.randomBytes(32).toString("hex");
    sessions.set(token, Date.now() + sessionLifetimeMs);
    send(res, 204, "", "text/plain; charset=utf-8", {
      "Set-Cookie": `session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${sessionLifetimeMs / 1000}`
    });
  });
  req.on("error", error => {
    console.error("Login request failed:", error.message);
    if (!res.headersSent) send(res, 400, "Invalid request.");
  });
}

function handlePhoto(req, res, requestUrl) {
  let photoUrl;
  try {
    photoUrl = new URL(requestUrl.searchParams.get("url") || "");
  } catch {
    send(res, 400, "Invalid photo URL.");
    return;
  }

  if (
    photoUrl.protocol !== "https:" ||
    photoUrl.hostname !== "s3.deepessoas.com" ||
    photoUrl.port ||
    photoUrl.username ||
    photoUrl.password ||
    photoUrl.search ||
    photoUrl.hash ||
    !photoUrl.pathname.startsWith("/registros/")
  ) {
    send(res, 400, "Invalid photo URL.");
    return;
  }

  const upstreamRequest = https.get(photoUrl, upstream => {
    const contentType = upstream.headers["content-type"] || "";
    if (upstream.statusCode !== 200 || !contentType.startsWith("image/")) {
      upstream.resume();
      send(res, 502, "Photo could not be loaded.");
      return;
    }
    res.writeHead(200, {
      "Content-Type": contentType,
      "Cache-Control": "private, no-store",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; sandbox"
    });
    upstream.pipe(res);
  });

  upstreamRequest.setTimeout(15000, () => {
    upstreamRequest.destroy(new Error("Photo request timed out."));
  });
  upstreamRequest.on("error", error => {
    console.error("Photo proxy request failed:", error.message);
    if (!res.headersSent) send(res, 502, "Photo could not be loaded.");
    else res.destroy(error);
  });
}

const server = http.createServer((req, res) => {
  const requestUrl = new URL(req.url, "http://localhost");
  const pathname = requestUrl.pathname;

  if (req.method === "GET" && pathname === "/healthz") {
    send(res, 200, "ok");
    return;
  }

  if (req.method === "GET" && pathname === "/login") {
    if (sessionFor(req)) {
      res.writeHead(302, { Location: "/", "Cache-Control": "no-store" });
      res.end();
      return;
    }
    const loginPage = fileContents.get("/login");
    send(res, 200, loginPage.content, loginPage.contentType);
    return;
  }

  if (req.method === "GET" && pathname === "/banner-corporativo.png") {
    const banner = fileContents.get(pathname);
    send(res, 200, banner.content, banner.contentType);
    return;
  }

  if (req.method === "POST" && pathname === "/auth/login") {
    handleLogin(req, res);
    return;
  }

  if (req.method === "POST" && pathname === "/auth/logout") {
    const token = sessionFor(req);
    if (token) sessions.delete(token);
    send(res, 204, "", "text/plain; charset=utf-8", {
      "Set-Cookie": "session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
    });
    return;
  }

  if (req.method !== "GET") {
    send(res, 405, "Method not allowed.", "text/plain; charset=utf-8", { Allow: "GET, POST" });
    return;
  }

  if (!sessionFor(req)) {
    if (pathname === "/") {
      res.writeHead(302, { Location: "/login", "Cache-Control": "no-store" });
      res.end();
    } else {
      send(res, 401, "Authentication required.");
    }
    return;
  }

  if (pathname === "/photo") {
    handlePhoto(req, res, requestUrl);
    return;
  }

  const file = fileContents.get(pathname);
  if (!file || pathname === "/login") {
    send(res, 404, "Not found.");
    return;
  }
  send(res, 200, file.content, file.contentType);
});

server.listen(port, "0.0.0.0", () => {
  console.log(`Facade photo app listening on port ${port}.`);
});
