const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Deliberately weak, lab-only session implementation and demo data.
const sessions = new Map();
const users = [
  { id: 1, username: 'alice', password: 'alice123', role: 'user', displayName: 'Alice Demo' },
  { id: 2, username: 'bob', password: 'bob123', role: 'user', displayName: 'Bob Demo' },
  { id: 3, username: 'admin', password: 'admin123', role: 'admin', displayName: 'Admin Demo' }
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
function currentUser(req) {
  const sid = req.cookies?.sid || req.headers['x-lab-session'];
  return sid ? sessions.get(sid) : null;
}
// Lab helper: cookies are intentionally parsed manually and not protected.
function cookieSession(req) {
  const raw = req.headers.cookie || '';
  const match = raw.match(/sid=([^;]+)/);
  return match ? sessions.get(match[1]) : null;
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
app.get('/', (req, res) => res.send(page('Home', `<h2>Training portal</h2><p>Demo users are listed on the login page.</p><ul><li><a href="/labs">Lab index</a></li><li><a href="/login">Sign in</a></li></ul><p>Nothing here is connected to real data.</p>`)));
app.get('/login', (req, res) => res.send(page('Login', `<h2>Login</h2><p>Demo accounts: alice/alice123, bob/bob123, admin/admin123</p><form method="post"><label>Username <input name="username"></label><label>Password <input name="password" type="password"></label><button>Login</button></form>`)));
app.post('/login', (req, res) => {
  // A07: weak demo authentication: plaintext password comparison, no rate limit, verbose error.
  const user = users.find(u => u.username === req.body.username && u.password === req.body.password);
  logEvent(req, 'login_attempt', req.body.username || '(blank)');
  if (!user) return res.status(401).send(page('Login failed', `<p>Login failed for ${req.body.username}. User record or password is incorrect.</p><a href="/login">Try again</a>`));
  const sid = crypto.randomBytes(8).toString('hex');
  sessions.set(sid, user);
  res.setHeader('Set-Cookie', `sid=${sid}; Path=/`); // A02/A05: no HttpOnly/Secure/SameSite
  res.redirect('/dashboard');
});
app.get('/logout', (req, res) => {
  const user = cookieSession(req); const raw = req.headers.cookie || ''; const m = raw.match(/sid=([^;]+)/);
  if (m) sessions.delete(m[1]);
  res.setHeader('Set-Cookie', 'sid=; Path=/'); res.redirect('/');
});
app.get('/dashboard', requireLogin, (req, res) => res.send(page('Dashboard', `<h2>Welcome ${req.user.displayName}</h2><p>Role: ${req.user.role}</p><p><a href="/invoice?id=1001">View invoice 1001</a> (access control exercise)</p><a href="/labs">Explore labs</a>`)));
app.get('/labs', (req, res) => res.send(page('Labs', `<h2>Lab menu</h2><ol><li><a href="/lab/access?id=1001">A01 Broken Access Control</a></li><li><a href="/lab/injection">A03 Injection (simulated query)</a></li><li><a href="/lab/xss">A03 Injection: XSS</a></li><li><a href="/lab/crypto">A02 Cryptographic Failures</a></li><li><a href="/lab/design">A04 Insecure Design</a></li><li><a href="/lab/config">A05 Security Misconfiguration</a></li><li><a href="/lab/components">A06 Vulnerable/Outdated Components</a></li><li><a href="/lab/auth">A07 Identification and Authentication Failures</a></li><li><a href="/lab/integrity">A08 Software/Data Integrity Failures</a></li><li><a href="/lab/logs">A09 Security Logging and Monitoring Failures</a></li><li><a href="/lab/ssrf">A10 Server-Side Request Forgery (restricted mock)</a></li></ol>`)));
// A01: invoice ID is accepted without checking ownership or role.
app.get('/lab/access', requireLogin, (req, res) => {
  const invoice = invoices.find(i => i.id == req.query.id);
  if (!invoice) return res.status(404).send('Not found');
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
app.get('/lab/crypto', (req, res) => res.send(page('Crypto', `<h2>Cryptographic failures</h2><p>Demo account secrets are stored in plaintext in server.js.</p><pre>alice: alice123\nbob: bob123\nadmin: admin123</pre><p>Task: propose a secure password storage and secrets-management design. Do not reuse these values.</p>`)));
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