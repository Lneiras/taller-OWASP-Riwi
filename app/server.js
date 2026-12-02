const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// DÍA 1 (A02): las contraseñas ya NO se guardan en texto plano.
// Cada usuario tiene "scrypt$<salt>$<hash>": salt aleatorio de 16 bytes + hash scrypt de 64 bytes.
// scrypt viene incluido en el módulo 'crypto' de Node (no hace falta instalar nada).
const sessions = new Map(); // sid -> { userId, expiresAt }
const SESSION_TTL_MS = 30 * 60 * 1000; // A07: la sesión expira a los 30 minutos
const users = [
  { id: 1, username: 'alice', role: 'user', displayName: 'Alice Demo',
    passwordHash: 'scrypt$f5523e51bc58b4983e2d232fb42ccb3f$44610f82d8a67bd7bf226a2f1adbe4c25f9895ada18784506694548a794429c8c1e2c2ac37688ffb9e21a3c418a6abea64a1a5860f00e80089e00e9abef6a4ee' },
  { id: 2, username: 'bob', role: 'user', displayName: 'Bob Demo',
    passwordHash: 'scrypt$f0f7de609648662f3257a66b596b42de$65f90b2714aba9c59c40b4a46d81e1210e68fefc1a6445520e3ee2f941ddce70544434962a13d1be39b10006d2f3dfef6f3659323c7e2920afa5796b6d343a7a' },
  { id: 3, username: 'admin', role: 'admin', displayName: 'Admin Demo',
    passwordHash: 'scrypt$db2392ccb709ba3a72200f349d93b238$063c1b6b1bc56611449f083f757f114969c68ed8d647e75583586a7a9692e9ffe7588aaabe3c1f5a80131fe47657ed36cc80af8b281a38292897d7841e95350b' }
];
const invoices = [
  { id: 1001, ownerId: 1, amount: 425000, description: 'Laptop purchase', status: 'pending' },
  { id: 1002, ownerId: 2, amount: 97000, description: 'Office supplies', status: 'paid' },
  { id: 1003, ownerId: 3, amount: 2500000, description: 'Lab equipment', status: 'pending' }
];
const comments = [];
const logs = [];
const uploads = [];

function page(title, body) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title><link rel="stylesheet" href="/style.css"></head><body><header><h1>OWASP Week Lab</h1><nav><a href="/">Home</a> | <a href="/login">Login</a> | <a href="/dashboard">Dashboard</a> | <a href="/labs">Labs</a> | <a href="/logout">Logout</a></nav></header><main>${body}</main><footer>Intentionally vulnerable training app. Use locally only.</footer></body></html>`;
}
// DÍA 1: se eliminó currentUser(), que aceptaba la sesión también por la cabecera
// 'x-lab-session' (un segundo canal de sesión innecesario). Solo se usa la cookie.

// Lee el valor de la cookie "sid" (el regex exige inicio o "; " antes de sid=).
function getSid(req) {
  const raw = req.headers.cookie || '';
  const match = raw.match(/(?:^|;\s*)sid=([a-f0-9]+)/);
  return match ? match[1] : null;
}
// Devuelve el usuario de la sesión, o null si no existe o ya expiró.
function cookieSession(req) {
  const sid = getSid(req);
  if (!sid) return null;
  const session = sessions.get(sid);
  if (!session) return null;
  if (Date.now() > session.expiresAt) { // A07: sesión vencida -> se borra en el servidor
    sessions.delete(sid);
    return null;
  }
  return users.find(u => u.id === session.userId) || null;
}

// A02: verifica la contraseña recalculando scrypt con el mismo salt.
// timingSafeEqual compara en tiempo constante (no revela cuántos bytes coinciden).
function verifyPassword(password, stored) {
  const [, saltHex, hashHex] = stored.split('$');
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(String(password), Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(actual, expected);
}
// Hash "falso" para usuarios que no existen: así el tiempo de respuesta es similar
// exista o no el usuario, y no se puede adivinar qué usernames son válidos.
const DUMMY_HASH = users[0].passwordHash;

// A07: limitador de intentos en memoria (sin librerías).
// Tras 5 fallos seguidos, la cuenta queda bloqueada 15 minutos.
const MAX_FAILED = 5;
const LOCK_MS = 15 * 60 * 1000;
const failedLogins = new Map(); // username -> { count, lockedUntil }
function isLocked(username) {
  const entry = failedLogins.get(username);
  return Boolean(entry && entry.lockedUntil > Date.now());
}
function registerFailure(username) {
  const entry = failedLogins.get(username) || { count: 0, lockedUntil: 0 };
  entry.count += 1;
  if (entry.count >= MAX_FAILED) { entry.lockedUntil = Date.now() + LOCK_MS; entry.count = 0; }
  failedLogins.set(username, entry);
}

// A07/A05: flags de la cookie. Secure solo en producción porque en local se usa http.
function cookieFlags(maxAgeSeconds) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  return `Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${secure}`;
}
function logEvent(req, event, detail) {
  // A09: logs contain untrusted strings and are exposed to the viewer route.
  logs.push({ at: new Date().toISOString(), event, detail: String(detail), ip: req.socket.remoteAddress });
  if (logs.length > 200) logs.shift();
}
function requireLogin(req, res, next) {
  const user = cookieSession(req);
  if (!user) return res.status(401).send(page('Unauthorized', '<p>Log in first. <a href="/login">Login</a></p>'));
  req.user = user;
  next();
}
// DÍA 1 (A07): ya no se muestran las credenciales demo en Home ni en Login (siguen en el README del lab).
app.get('/', (req, res) => res.send(page('Home', `<h2>Training portal</h2><p>Demo users are documented in the lab README.</p><ul><li><a href="/labs">Lab index</a></li><li><a href="/login">Sign in</a></li></ul><p>Nothing here is connected to real data.</p>`)));
app.get('/login', (req, res) => res.send(page('Login', `<h2>Login</h2><form method="post"><label>Username <input name="username"></label><label>Password <input name="password" type="password"></label><button>Login</button></form>`)));
app.post('/login', (req, res) => {
  const username = String(req.body.username || '');
  const password = String(req.body.password || '');
  logEvent(req, 'login_attempt', username || '(blank)');

  // A07: si la cuenta está bloqueada, se responde 429 sin siquiera verificar la clave.
  if (isLocked(username)) {
    return res.status(429).send(page('Login locked', '<p>Too many failed attempts. Try again later.</p><a href="/login">Back</a>'));
  }

  // A02: se compara contra el hash, nunca contra texto plano.
  const user = users.find(u => u.username === username);
  const ok = verifyPassword(password, user ? user.passwordHash : DUMMY_HASH) && Boolean(user);
  if (!ok) {
    registerFailure(username);
    // A07: mensaje genérico; no se refleja el username (evita enumeración y XSS).
    return res.status(401).send(page('Login failed', '<p>Invalid username or password.</p><a href="/login">Try again</a>'));
  }
  failedLogins.delete(username); // login correcto: se reinicia el contador

  // A07: si venía con una sesión previa, se destruye (rotación de sesión).
  const oldSid = getSid(req);
  if (oldSid) sessions.delete(oldSid);

  // A07: sid de 32 bytes aleatorios (256 bits) en vez de 8 bytes (64 bits).
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
  // A07/A05: HttpOnly (JS no puede leerla), SameSite=Strict (mitiga CSRF), Max-Age (expira).
  res.setHeader('Set-Cookie', `sid=${sid}; ${cookieFlags(SESSION_TTL_MS / 1000)}`);
  res.redirect('/dashboard');
});
app.get('/logout', (req, res) => {
  const sid = getSid(req);
  if (sid) sessions.delete(sid); // se invalida la sesión en el servidor, no solo en el navegador
  res.setHeader('Set-Cookie', `sid=; ${cookieFlags(0)}`); // Max-Age=0 borra la cookie
  res.redirect('/');
});
// DÍA 1: el enlace apuntaba a /invoice (ruta inexistente); se corrige a /lab/access.
app.get('/dashboard', requireLogin, (req, res) => res.send(page('Dashboard', `<h2>Welcome ${req.user.displayName}</h2><p>Role: ${req.user.role}</p><p><a href="/lab/access?id=1001">View invoice 1001</a> (access control exercise)</p><a href="/labs">Explore labs</a>`)));
app.get('/labs', (req, res) => res.send(page('Labs', `<h2>Lab menu</h2><ol><li><a href="/lab/access?id=1001">A01 Broken Access Control</a></li><li><a href="/lab/injection">A03 Injection (simulated query)</a></li><li><a href="/lab/xss">A03 Injection: XSS</a></li><li><a href="/lab/crypto">A02 Cryptographic Failures</a></li><li><a href="/lab/design">A04 Insecure Design</a></li><li><a href="/lab/config">A05 Security Misconfiguration</a></li><li><a href="/lab/components">A06 Vulnerable/Outdated Components</a></li><li><a href="/lab/auth">A07 Identification and Authentication Failures</a></li><li><a href="/lab/integrity">A08 Software/Data Integrity Failures</a></li><li><a href="/lab/logs">A09 Security Logging and Monitoring Failures</a></li><li><a href="/lab/ssrf">A10 Server-Side Request Forgery (restricted mock)</a></li></ol>`)));
// DÍA 1 (A01): autorización por objeto en el servidor.
app.get('/lab/access', requireLogin, (req, res) => {
  // 1) Validar el formato: solo dígitos. Evita comparaciones flojas tipo "1002 " == 1002.
  const rawId = String(req.query.id || '');
  if (!/^\d{1,10}$/.test(rawId)) return res.status(400).send(page('Bad request', '<p>Invalid invoice id.</p>'));
  const invoice = invoices.find(i => i.id === Number(rawId));

  // 2) Verificar propiedad: el dueño o un admin. Si no, 404 (igual que "no existe")
  //    para no confirmar a un atacante qué IDs son válidos.
  const canSee = invoice && (invoice.ownerId === req.user.id || req.user.role === 'admin');
  if (!canSee) {
    logEvent(req, 'access_denied', `user=${req.user.id} invoice=${rawId}`);
    return res.status(404).send(page('Not found', '<p>Invoice not found.</p>'));
  }
  res.send(page('Access Control', `<h2>Invoice #${invoice.id}</h2><p>Owner ID: ${invoice.ownerId}</p><p>Amount: $${invoice.amount}</p><p>Description: ${invoice.description}</p><p>Status: ${invoice.status}</p><p>Hint: authorization should verify ownership on the server, not just the ID.</p>`));
});
// A03: query behavior is intentionally simulated, not executed against a real SQL engine.
app.get('/lab/injection', (req, res) => {
  const q = String(req.query.q || '');
  let found = users.filter(u => u.username.toLowerCase() === q.toLowerCase()).map(u => ({ username: u.username, role: u.role }));
  if (q.includes("' OR '1'='1") || q.includes('OR 1=1')) found = users.map(u => ({ username: u.username, role: u.role }));
  res.send(page('Injection', `<h2>Search users (query simulator)</h2><form><input name="q" value="${q}"><button>Search</button></form><pre>${JSON.stringify(found, null, 2)}</pre><p>Input is handled by an unsafe query simulator, not SQL.</p>`));
});
app.get('/lab/xss', (req, res) => {
  const text = String(req.query.text || '');
  // A03: output is inserted into HTML without escaping.
  res.send(page('XSS', `<h2>Guestbook preview</h2><form><input name="text"><button>Render</button></form><p>Message: ${text}</p><p>Submit a harmless HTML marker to observe the rendering issue.</p>`));
});
app.get('/lab/crypto', (req, res) => res.send(page('Crypto', `<h2>Cryptographic failures</h2><p>DÍA 1 (A02): passwords are now stored as salted scrypt hashes and verified with a constant-time comparison. No password or hash is displayed by this page.</p>`)));
app.get('/lab/design', (req, res) => res.send(page('Design', `<h2>Insecure design: coupon workflow</h2><p>Coupon code <strong>WEEK100</strong> grants a 100% discount in this toy simulation. The request has no customer, cart, or redemption limit.</p><form method="post"><input name="coupon" value="WEEK100"><button>Apply</button></form><p id="result">No discount applied yet.</p><p>Hint: think about threat modeling, business rules, replay, and abuse cases.</p>`)));
app.post('/lab/design', (req, res) => {
  const coupon = String(req.body.coupon || '');
  const discount = coupon === 'WEEK100' ? 100 : 0;
  res.send(page('Coupon', `<h2>Coupon result</h2><p>Coupon: ${coupon}</p><p>Discount: ${discount}%</p><p>Exercise: enforce eligibility, expiration, single-use redemption, and server-side calculations.</p>`));
});
app.get('/lab/config', (req, res) => res.send(page('Misconfiguration', `<h2>Security misconfiguration</h2><p>Debug details: NODE_ENV=${process.env.NODE_ENV}</p><pre>${JSON.stringify({headers: req.headers, env: {NODE_ENV: process.env.NODE_ENV, SESSION_SECRET: process.env.SESSION_SECRET}}, null, 2)}</pre><p>Exercise: remove unnecessary disclosure and add secure headers/error handling.</p>`)));
app.get('/lab/components', (req, res) => res.send(page('Components', `<h2>Dependency review</h2><p>Run <code>npm audit</code> and inspect package.json / lockfile. Identify lifecycle, patching, pinning, and inventory gaps.</p><p>This training image is intentionally kept on a current base image to avoid shipping a known exploitable system library. The dependency review exercise is conceptual and report-based.</p><pre>${fs.readFileSync(path.join(__dirname, 'package.json'), 'utf8')}</pre>`)));
app.get('/lab/auth', (req, res) => res.send(page('Authentication', `<h2>Authentication failures</h2><p>Weak demo passwords, no lockout/rate limit, no session rotation policy, and cookie flags missing.</p><form method="post" action="/login"><input name="username" placeholder="username"><input name="password" type="password" placeholder="password"><button>Login</button></form>`)));
app.get('/lab/integrity', (req, res) => res.send(page('Integrity', `<h2>Integrity failures</h2><p>Upload processing trusts client-provided file names and metadata. This toy route only records the name and does not write files.</p><form method="post"><input name="filename"><input name="checksum" placeholder="optional checksum"><button>Submit metadata</button></form><p>Task: define signed artifacts, validation, trusted sources, and safe CI/CD controls.</p>`)));
app.post('/lab/integrity', (req, res) => { uploads.push({ filename: String(req.body.filename || ''), checksum: String(req.body.checksum || ''), by: 'anonymous' }); res.send(page('Integrity', `<h2>Recorded metadata</h2><pre>${JSON.stringify(uploads.at(-1), null, 2)}</pre><p>No file is uploaded or executed.</p>`)); });
app.get('/lab/logs', (req, res) => res.send(page('Logs', `<h2>Log viewer (unsafe rendering)</h2><p>Events are logged with user-controlled values and rendered without escaping.</p><pre>${logs.map(l => `${l.at} ${l.event} ${l.detail}`).join('\n')}</pre><p>Task: define structured logging, redaction, access controls, alerting, and safe log display.</p>`)));
app.get('/lab/ssrf', async (req, res) => {
  const url = String(req.query.url || '');
  let result = 'Enter a URL to request the mock internal service.';
  if (url) {
    // SSRF-like behavior is intentionally restricted to the single mock service host.
    if (!url.startsWith('http://mock-internal:8090/')) result = 'Blocked by lab guard: only the mock internal service URL is accepted.';
    else {
      try { const response = await fetch(url); result = await response.text(); }
      catch (e) { result = `Mock service error: ${e.message}`; }
    }
  }
  res.send(page('SSRF', `<h2>SSRF exercise (restricted mock)</h2><form><input name="url" size="70" value="${url}"><button>Request</button></form><pre>${result}</pre><p>Only the local mock service is reachable through this route. No arbitrary URL access.</p>`));
});
app.get('/health', (req, res) => res.json({ status: 'ok', app: 'owasp-week-lab' }));
app.listen(8080, '0.0.0.0', () => console.log('OWASP Week Lab listening on 8080'));