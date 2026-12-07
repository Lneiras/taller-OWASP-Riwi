const express = require('express');
const crypto = require('crypto');
// DÍA 3 (A06 - D3-03): se quitó require('fs'); solo lo usaba /lab/components para leer package.json.
const path = require('path');

const app = express();

// DÍA 3 (A05 - D3-02): Express ya no anuncia "X-Powered-By: Express" en cada respuesta.
// No es una defensa por sí sola, pero no hay razón para regalarle al atacante el framework.
app.disable('x-powered-by');

// DÍA 3 (A05 - D3-02): cabeceras de seguridad en TODAS las respuestas (sin librerías).
// Va antes de express.static para que los archivos estáticos también las reciban.
app.use((req, res, next) => {
  // CSP: solo se cargan recursos del propio sitio y no se ejecutan scripts en línea.
  // Es la segunda barrera contra XSS si algún día se olvida un escapeHtml.
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff'); // el navegador no "adivina" el tipo de archivo
  res.setHeader('X-Frame-Options', 'DENY');           // no se puede cargar en un iframe (clickjacking)
  res.setHeader('Referrer-Policy', 'no-referrer');    // no se envía la URL de origen a otros sitios
  next();
});

// DÍA 3 (A06 - D3-03): límite de tamaño del cuerpo y parser "simple" de formularios.
// - limit: un cuerpo de más de 10 KB se rechaza con 413 (reduce el impacto de los DoS de body-parser).
// - extended: false usa el módulo querystring de Node en vez de qs (menos superficie de ataque);
//   ninguna ruta necesita objetos anidados en el formulario.
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.use(express.json({ limit: '10kb' }));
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
// DÍA 2 (A03/XSS): codificación de salida para HTML.
// Convierte los caracteres especiales en entidades, así el navegador los MUESTRA como texto
// y no los interpreta como etiquetas o atributos.
// Sirve para texto HTML y para atributos entre comillas (por eso también escapa " y ').
function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;') // primero &, para no escapar dos veces lo que ya se escapó
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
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
const failedLogins = new Map(); // username -> { count, lockedUntil, lastFailureAt }
function isLocked(username) {
  const entry = failedLogins.get(username);
  return Boolean(entry && entry.lockedUntil > Date.now());
}

// DÍA 5 (A04/A07 - D5-06): el mapa de fallos ya no crece sin límite.
// Antes guardaba CUALQUIER texto como clave (hasta ~10 KB) y nunca borraba nada:
// un anónimo podía llenar la memoria con logins fallidos de usernames inventados.
const MAX_TRACKED_USERNAMES = 5000;        // tope de entradas en el mapa
const LOGIN_KEY_PATTERN = /^[a-zA-Z0-9_]{1,30}$/; // mismo formato que un username válido (máx. 30)

// DÍA 4 (A09 - D4-02): devuelve true justo cuando la cuenta queda bloqueada,
// para poder registrar ese momento en el log.
// DÍA 5 (D5-06): recibe también si la cuenta existe, para proteger siempre a las cuentas reales.
function registerFailure(username, accountExists) {
  // 1) Un texto con formato inválido no puede ser una cuenta: no se guarda (la clave nunca pasa de 30 caracteres).
  if (!LOGIN_KEY_PATTERN.test(username)) return false;

  // 2) Si el mapa está lleno, solo se siguen contando las cuentas que EXISTEN.
  //    No se borran entradas viejas para hacer espacio: así un atacante no puede
  //    "desbloquear" la cuenta de bob inundando el mapa con usernames inventados.
  if (!failedLogins.has(username) && failedLogins.size >= MAX_TRACKED_USERNAMES && !accountExists) return false;

  const entry = failedLogins.get(username) || { count: 0, lockedUntil: 0, lastFailureAt: 0 };
  entry.count += 1;
  entry.lastFailureAt = Date.now();
  let lockedNow = false;
  if (entry.count >= MAX_FAILED) { entry.lockedUntil = Date.now() + LOCK_MS; entry.count = 0; lockedNow = true; }
  failedLogins.set(username, entry);
  return lockedNow;
}

// DÍA 5 (D5-06): limpieza periódica. Cada 5 minutos se borran las entradas que ya no sirven:
// sin bloqueo vigente y sin fallos en los últimos 15 minutos.
setInterval(() => {
  const now = Date.now();
  for (const [name, entry] of failedLogins) {
    if (entry.lockedUntil <= now && now - entry.lastFailureAt > LOCK_MS) failedLogins.delete(name);
  }
}, 5 * 60 * 1000).unref(); // unref(): este temporizador no impide que el proceso termine

// A07/A05: flags de la cookie. Secure solo en producción porque en local se usa http.
function cookieFlags(maxAgeSeconds) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  return `Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${secure}`;
}
// DÍA 4 (A09 - D4-02): registro de eventos de seguridad.
const MAX_LOGS = 200;          // eventos que se guardan en memoria para el visor
const MAX_DETAIL_LENGTH = 200; // un detalle más largo se recorta

// Limpia un valor ANTES de guardarlo en el log:
// - Los saltos de línea se guardan como el texto visible "\n" y "\r": así nadie puede partir
//   una línea en dos y fabricar un evento falso (log injection, CWE-117).
// - Cualquier otro carácter de control (tabulador, etc.) se cambia por "?".
// - Los valores largos se recortan para que nadie llene el log con textos enormes.
function sanitizeForLog(value) {
  const clean = String(value)
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/[\x00-\x1f\x7f]/g, '?');
  return clean.length > MAX_DETAIL_LENGTH ? clean.slice(0, MAX_DETAIL_LENGTH) + '...[truncated]' : clean;
}

function logEvent(req, event, detail) {
  const entry = { at: new Date().toISOString(), event, detail: sanitizeForLog(detail), ip: req.socket.remoteAddress };
  logs.push(entry);
  if (logs.length > MAX_LOGS) logs.shift(); // el visor solo guarda los últimos 200
  // Copia de cada evento en la salida estándar, como JSON en una sola línea.
  // Docker guarda esa salida FUERA del proceso: no se pierde con el límite de 200
  // ni con un reinicio, y se consulta con "docker compose logs lab-app".
  console.log(JSON.stringify({ type: 'security_event', ...entry }));
}

// DÍA 4 (A09 - D4-02): alerta simple de fuerza bruta y password spraying.
// Cuenta los logins fallidos de TODA la app (no por cuenta) en una ventana de 1 minuto.
// El bloqueo del Día 1 es por cuenta, así que no ve a quien prueba un usuario distinto cada vez.
const ALERT_WINDOW_MS = 60 * 1000;
const ALERT_THRESHOLD = 20;
let recentFailures = []; // momentos (en ms) de los fallos del último minuto
let lastAlertAt = 0;
function checkFailedLoginAlert(req) {
  const now = Date.now();
  recentFailures.push(now);
  recentFailures = recentFailures.filter(t => now - t < ALERT_WINDOW_MS); // se descartan los viejos
  // Como máximo una alerta por minuto, para que la propia alerta no inunde el log.
  if (recentFailures.length >= ALERT_THRESHOLD && now - lastAlertAt > ALERT_WINDOW_MS) {
    lastAlertAt = now;
    logEvent(req, 'security_alert', `failed_logins=${recentFailures.length} window=60s`);
  }
}
function requireLogin(req, res, next) {
  const user = cookieSession(req);
  if (!user) {
    // DÍA 5 (A09 - D5-01): se registra el intento de entrar sin sesión a una página protegida.
    logEvent(req, 'auth_required', `path=${req.path}`);
    return res.status(401).send(page('Unauthorized', '<p>Log in first. <a href="/login">Login</a></p>'));
  }
  req.user = user;
  next();
}
// DÍA 3 (A05 - D3-01 y A06 - D3-03): las páginas de diagnóstico son solo para administradores.
// Se usa DESPUÉS de requireLogin, porque necesita req.user.
function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    // DÍA 4 (A09 - D4-02): el intento de entrar a una página de admin queda registrado.
    logEvent(req, 'access_denied_admin', `user=${req.user.username} path=${req.path}`);
    return res.status(403).send(page('Forbidden', '<p>This page is only available to administrators.</p>'));
  }
  next();
}
// DÍA 1 (A07): ya no se muestran las credenciales demo en Home ni en Login (siguen en el README del lab).
app.get('/', (req, res) => res.send(page('Home', `<h2>Training portal</h2><p>Demo users are documented in the lab README.</p><ul><li><a href="/labs">Lab index</a></li><li><a href="/login">Sign in</a></li></ul><p>Nothing here is connected to real data.</p>`)));
app.get('/login', (req, res) => res.send(page('Login', `<h2>Login</h2><form method="post"><label>Username <input name="username"></label><label>Password <input name="password" type="password"></label><button>Login</button></form>`)));
app.post('/login', (req, res) => {
  const username = String(req.body.username || '');
  const password = String(req.body.password || '');

  // DÍA 4 (A09 - D4-02): ya no se registra un "intento" ANTES de saber qué pasó, sino el RESULTADO
  // (login_success, login_failure, login_blocked, account_locked).
  // Redacción: solo se guarda el username si la cuenta EXISTE. Si no existe se guarda "unknown",
  // porque ese texto puede ser una contraseña escrita por error en el campo equivocado.
  const user = users.find(u => u.username === username);
  const logUser = user ? user.username : 'unknown';

  // A07: si la cuenta está bloqueada, se responde 429 sin siquiera verificar la clave.
  if (isLocked(username)) {
    logEvent(req, 'login_blocked', `user=${logUser} reason=account_locked`);
    return res.status(429).send(page('Login locked', '<p>Too many failed attempts. Try again later.</p><a href="/login">Back</a>'));
  }

  // A02: se compara contra el hash, nunca contra texto plano.
  const ok = verifyPassword(password, user ? user.passwordHash : DUMMY_HASH) && Boolean(user);
  if (!ok) {
    const lockedNow = registerFailure(username, Boolean(user)); // DÍA 5 (D5-06)
    logEvent(req, 'login_failure', `user=${logUser}`);
    if (lockedNow) logEvent(req, 'account_locked', `user=${logUser} minutes=15`);
    checkFailedLoginAlert(req);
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
  logEvent(req, 'login_success', `user=${user.username}`); // DÍA 4 (A09 - D4-02)
  res.redirect('/dashboard');
});
app.get('/logout', (req, res) => {
  // DÍA 4 (A09 - D4-02): se registra quién cerró sesión (se busca ANTES de borrar la sesión).
  const current = cookieSession(req);
  if (current) logEvent(req, 'logout', `user=${current.username}`);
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
  if (!/^\d{1,10}$/.test(rawId)) {
    // DÍA 5 (A09 - D5-01): rechazo de validación. No se guarda la entrada cruda (puede ser un payload).
    logEvent(req, 'validation_rejected', `user=${req.user.username} path=${req.path}`);
    return res.status(400).send(page('Bad request', '<p>Invalid invoice id.</p>'));
  }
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
// DÍA 2 (A03 - D2-01): el buscador ya no "simula" la inyección.
// Antes: si q contenía "' OR '1'='1" se devolvían todos los usuarios, y la detección era una
// lista negra fácil de esquivar. Ahora: 1) exige sesión, 2) valida q con una lista de PERMITIDOS,
// 3) busca por igualdad exacta, y la entrada nunca cambia la lógica de la búsqueda.
// En una base de datos real, el equivalente es una consulta parametrizada:
//   db.query('SELECT username, role FROM users WHERE username = $1', [q])
// El driver envía q como un DATO separado de la consulta, así nunca se ejecuta como SQL.
const USERNAME_PATTERN = /^[a-zA-Z0-9_]{1,30}$/; // solo letras, números y _, máximo 30
app.get('/lab/injection', requireLogin, (req, res) => {
  const q = String(req.query.q || '');
  let found = [];
  if (q !== '') {
    // Comillas, espacios o símbolos no son válidos en un username: se rechaza sin reflejar la entrada.
    if (!USERNAME_PATTERN.test(q)) {
      logEvent(req, 'validation_rejected', `user=${req.user.username} path=${req.path}`); // DÍA 5 (D5-01)
      return res.status(400).send(page('Bad request', '<p>Invalid search. Use only letters, numbers and _ (max 30).</p><a href="/lab/injection">Back</a>'));
    }
    found = users
      .filter(u => u.username.toLowerCase() === q.toLowerCase())
      .map(u => ({ username: u.username, role: u.role }));
  }
  // DÍA 2 (XSS - D2-02): q se escapa en el atributo value y el resultado en el <pre>.
  // Aunque q ya está validada, escapar la salida es la defensa que nunca se omite (defensa en profundidad).
  res.send(page('Injection', `<h2>Search users</h2><form><input name="q" value="${escapeHtml(q)}"><button>Search</button></form><pre>${escapeHtml(JSON.stringify(found, null, 2))}</pre>`));
});
app.get('/lab/xss', (req, res) => {
  const text = String(req.query.text || '');
  // DÍA 2 (A03/XSS - D2-02): se escapa la salida. Ahora "<b>" llega como "&lt;b&gt;"
  // y el navegador lo muestra como texto, en vez de crear una etiqueta o ejecutar un script.
  res.send(page('XSS', `<h2>Guestbook preview</h2><form><input name="text"><button>Render</button></form><p>Message: ${escapeHtml(text)}</p><p>Submit a harmless HTML marker to observe the rendering issue.</p>`));
});
app.get('/lab/crypto', (req, res) => res.send(page('Crypto', `<h2>Cryptographic failures</h2><p>DÍA 1 (A02): passwords are now stored as salted scrypt hashes and verified with a constant-time comparison. No password or hash is displayed by this page.</p>`)));

// DÍA 2 (A04 - D2-03): el cupón deja de ser un texto quemado en la lógica y pasa a ser
// un DATO con reglas de negocio que el servidor hace cumplir.
const coupons = new Map([
  ['WEEK100', {
    percent: 100,                                               // % de descuento
    expiresAt: new Date('2026-12-07T23:59:59-05:00').getTime(), // vigencia: hasta el cierre de la semana del taller
    eligibleRoles: ['user']                                     // solo clientes; las cuentas admin (personal) no lo canjean
  }]
]);
const redeemedCoupons = new Set(); // canjes hechos, guardados como "userId:CODIGO" -> un uso por usuario
// El total lo define el servidor: nunca se acepta un precio ni un descuento enviado por el cliente.
// En un sistema real saldría del carrito del usuario guardado en la base de datos.
const DEMO_CART_TOTAL = 120000;
const COUPON_PATTERN = /^[A-Z0-9]{4,20}$/; // formato válido de un código de cupón

// El GET ya no publica el código del cupón y exige sesión.
app.get('/lab/design', requireLogin, (req, res) => res.send(page('Design', `<h2>Coupon workflow</h2><p>Cart total: $${DEMO_CART_TOTAL}</p><form method="post"><label>Coupon code <input name="coupon"></label><button>Apply</button></form>`)));

app.post('/lab/design', requireLogin, (req, res) => {
  // Normalizar: sin espacios y en mayúsculas, así "week100 " y "WEEK100" son el mismo cupón.
  const code = String(req.body.coupon || '').trim().toUpperCase();
  const coupon = COUPON_PATTERN.test(code) ? coupons.get(code) : undefined;

  // 1) Existe y está vigente. Mismo mensaje en los dos casos: no se confirma qué códigos son reales.
  // DÍA 5 (A09 - D5-01): cada rechazo y cada canje queda registrado (abuso de lógica de negocio).
  // El código solo se guarda si tiene formato válido; si no, "invalid_format" (no se guarda la entrada cruda).
  const logCode = COUPON_PATTERN.test(code) ? code : 'invalid_format';
  if (!coupon || Date.now() > coupon.expiresAt) {
    logEvent(req, 'coupon_rejected', `user=${req.user.username} code=${logCode} reason=invalid_or_expired`);
    return res.status(400).send(page('Coupon', '<p>Invalid or expired coupon.</p><a href="/lab/design">Back</a>'));
  }
  // 2) Elegibilidad: el rol del usuario debe estar permitido.
  if (!coupon.eligibleRoles.includes(req.user.role)) {
    logEvent(req, 'coupon_rejected', `user=${req.user.username} code=${logCode} reason=not_eligible`);
    return res.status(403).send(page('Coupon', '<p>This account is not eligible for this coupon.</p><a href="/lab/design">Back</a>'));
  }
  // 3) Un solo uso por usuario.
  const redemptionKey = `${req.user.id}:${code}`;
  if (redeemedCoupons.has(redemptionKey)) {
    logEvent(req, 'coupon_rejected', `user=${req.user.username} code=${logCode} reason=already_used`);
    return res.status(409).send(page('Coupon', '<p>This coupon has already been used.</p><a href="/lab/design">Back</a>'));
  }
  // Se registra el canje ANTES de responder, para que no pueda usarse otra vez.
  redeemedCoupons.add(redemptionKey);
  logEvent(req, 'coupon_redeemed', `user=${req.user.username} code=${logCode} percent=${coupon.percent}`);

  // 4) Cálculo en el servidor, con el total del servidor.
  const discountAmount = Math.round(DEMO_CART_TOTAL * coupon.percent / 100);
  const finalTotal = DEMO_CART_TOTAL - discountAmount;
  // DÍA 2 (XSS - D2-02): se muestra el código ya validado y escapado, nunca la entrada cruda.
  res.send(page('Coupon', `<h2>Coupon result</h2><p>Coupon: ${escapeHtml(code)}</p><p>Discount: ${coupon.percent}% (-$${discountAmount})</p><p>Total to pay: $${finalTotal}</p>`));
});
// DÍA 3 (A05 - D3-01): la página de diagnóstico ya no vuelca req.headers ni variables de entorno.
// Antes mostraba la cabecera Cookie (el sid, saltándose HttpOnly) y SESSION_SECRET, a cualquiera.
// Ahora: 1) exige sesión de admin, 2) muestra SOLO datos elegidos uno por uno (lista de permitidos),
// nunca objetos completos, porque cualquier cabecera o variable nueva se filtraría sola.
// SESSION_SECRET se eliminó del docker-compose.yml: el código no lo usaba para nada.
app.get('/lab/config', requireLogin, requireAdmin, (req, res) => res.send(page('Configuration', `<h2>Runtime configuration</h2><p>Environment: ${escapeHtml(process.env.NODE_ENV || 'not set')}</p><p>Node.js: ${escapeHtml(process.version)}</p><p>Request headers, cookies and secrets are never displayed.</p>`)));

// DÍA 3 (A06 - D3-03): ya no se publica package.json (era un inventario de versiones para el atacante).
// El inventario vive en el repositorio (package.json + package-lock.json) y se revisa con npm audit.
app.get('/lab/components', requireLogin, requireAdmin, (req, res) => res.send(page('Components', `<h2>Dependency review</h2><p>The dependency inventory is versioned in the repository (package.json and package-lock.json) and reviewed with <code>npm audit</code>. Versions are not published on this page.</p>`)));
app.get('/lab/auth', (req, res) => res.send(page('Authentication', `<h2>Authentication failures</h2><p>Weak demo passwords, no lockout/rate limit, no session rotation policy, and cookie flags missing.</p><form method="post" action="/login"><input name="username" placeholder="username"><input name="password" type="password" placeholder="password"><button>Login</button></form>`)));
// DÍA 3 (A08 - D3-04): el servidor deja de creer a ciegas en los metadatos del cliente.
// Reglas (todas en el servidor):
//  - Nombre de archivo por LISTA DE PERMITIDOS: empieza por letra o número, luego letras, números, . _ -
//    (máx. 100). Sin / ni \, así que "../../etc/passwd" no es un nombre válido.
//  - Solo extensiones esperadas.
//  - Checksum obligatorio con formato SHA-256 (64 caracteres hexadecimales).
//  - Autor = usuario de la sesión, con fecha; ya no "anonymous".
//  - Máximo de registros en memoria, para que no crezca sin límite.
const FILENAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/;
const ALLOWED_EXTENSIONS = ['.pdf', '.png', '.jpg', '.txt'];
const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const MAX_UPLOADS = 100;

app.get('/lab/integrity', requireLogin, (req, res) => res.send(page('Integrity', `<h2>Submit file metadata</h2><form method="post"><label>File name <input name="filename" placeholder="report.pdf"></label><label>SHA-256 <input name="checksum" placeholder="64 hex characters"></label><button>Submit metadata</button></form><p>Allowed extensions: ${ALLOWED_EXTENSIONS.join(', ')}</p>`)));

app.post('/lab/integrity', requireLogin, (req, res) => {
  const filename = String(req.body.filename || '').trim();
  const checksum = String(req.body.checksum || '').trim().toLowerCase();

  // 1) Validación. Mensaje genérico y SIN reflejar la entrada (evita XSS y no da pistas).
  const validName = FILENAME_PATTERN.test(filename) && ALLOWED_EXTENSIONS.includes(path.extname(filename).toLowerCase());
  if (!validName || !SHA256_PATTERN.test(checksum)) {
    logEvent(req, 'validation_rejected', `user=${req.user.username} path=${req.path}`); // DÍA 5 (D5-01)
    return res.status(400).send(page('Integrity', '<p>Invalid metadata. Use a simple file name with an allowed extension and a SHA-256 checksum.</p><a href="/lab/integrity">Back</a>'));
  }

  // 2) Se registra con autor y fecha. El checksum queda marcado como "declarado por el cliente":
  //    sin el archivo real, el servidor NO puede saber si es correcto. Para verificarlo de verdad
  //    habría que calcular el SHA-256 del archivo recibido y compararlo con un valor de una fuente
  //    confiable (o verificar una firma digital).
  uploads.push({ filename, checksum, checksumStatus: 'declared-by-client (not verified)', by: req.user.username, at: new Date().toISOString() });
  if (uploads.length > MAX_UPLOADS) uploads.shift(); // se descarta el registro más viejo

  // 3) Salida escapada (defensa en profundidad: aunque la entrada ya está validada).
  res.send(page('Integrity', `<h2>Recorded metadata</h2><pre>${escapeHtml(JSON.stringify(uploads.at(-1), null, 2))}</pre><p>No file is uploaded or executed.</p>`));
});
// DÍA 4 (A09 - D4-01): el visor de logs es solo para administradores (igual que las páginas
// de diagnóstico del Día 3) y CADA campo se escapa antes de insertarlo en el HTML.
// Así un username o una URL con etiquetas se ve como texto y no se interpreta (XSS almacenado).
app.get('/lab/logs', requireLogin, requireAdmin, (req, res) => {
  // DÍA 5 (A09 - D5-01): la consulta del visor también se audita (quién revisó los logs y cuándo).
  logEvent(req, 'log_viewed', `user=${req.user.username}`);
  const lines = logs.map(l => `${escapeHtml(l.at)} ${escapeHtml(l.event)} ${escapeHtml(l.detail)}`).join('\n');
  res.send(page('Logs', `<h2>Security log</h2><p>Last ${logs.length} events (newest last). The full history is written to the container output.</p><pre>${lines}</pre>`));
});

// DÍA 4 (A10 - D4-03): el SERVIDOR decide a qué recursos internos se puede llamar.
// - La dirección base sale de la configuración (docker-compose.yml), no del usuario.
// - Lista de PERMITIDOS con URL completas: no basta con que el host coincida, también la ruta.
//   Para este ejercicio solo se permite el health check; /metadata-demo y /admin-demo quedan fuera.
const INTERNAL_BASE = process.env.INTERNAL_SERVICE_URL || 'http://mock-internal:8090';
const ALLOWED_INTERNAL_URLS = new Set([new URL('/health', INTERNAL_BASE).href]);
const SSRF_TIMEOUT_MS = 3000;     // tiempo máximo de espera de la petición interna
// DÍA 5 (A10 - D5-02): el límite ahora es de BYTES leídos, no de caracteres mostrados.
const MAX_RESPONSE_BYTES = 2000;  // máximo de bytes que se leen de la respuesta interna

// DÍA 5 (A10 - D5-02): lee el cuerpo POR PARTES y deja de leer al llegar al límite.
// Antes, response.text() cargaba la respuesta COMPLETA en memoria y recién después se recortaba:
// una respuesta enorme (y rápida, dentro de los 3 s) consumía toda esa memoria igual.
async function readBodyWithLimit(response, maxBytes) {
  if (!response.body) return ''; // respuestas sin cuerpo (por ejemplo, 204)
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read(); // value = un trozo (Uint8Array) de la respuesta
    if (done) break;
    if (total + value.length > maxBytes) {
      chunks.push(value.subarray(0, maxBytes - total)); // solo lo que cabe hasta el límite
      await reader.cancel(); // corta la descarga: el resto NUNCA llega a la memoria
      return Buffer.concat(chunks).toString('utf8') + '...[truncated]';
    }
    chunks.push(value);
    total += value.length;
  }
  return Buffer.concat(chunks).toString('utf8');
}

app.get('/lab/ssrf', requireLogin, async (req, res) => {
  const url = String(req.query.url || '');
  let result = 'Enter a URL to request an internal resource.';
  if (url) {
    // new URL() NORMALIZA la dirección antes de compararla: "/health/../metadata-demo"
    // pasa a ser "/metadata-demo" y "HTTP://MOCK-INTERNAL:8090" pasa a minúsculas.
    // Si el texto no es una URL válida, lanza un error y se trata como bloqueada.
    let target = null;
    try { target = new URL(url).href; } catch { target = null; }

    if (!target || !ALLOWED_INTERNAL_URLS.has(target)) {
      logEvent(req, 'ssrf_blocked', `user=${req.user.username} url=${url}`);
      result = 'Blocked: only allow-listed internal resources can be requested.';
    } else {
      try {
        const response = await fetch(target, {
          redirect: 'error',                            // no sigue redirecciones: no puede terminar en otro destino
          signal: AbortSignal.timeout(SSRF_TIMEOUT_MS)  // corta la petición si tarda más de 3 segundos
        });
        result = await readBodyWithLimit(response, MAX_RESPONSE_BYTES); // DÍA 5 (D5-02)
        logEvent(req, 'ssrf_request', `user=${req.user.username} url=${target} status=${response.status}`);
      } catch (e) {
        // El detalle técnico va al log; el usuario solo ve un mensaje genérico.
        logEvent(req, 'ssrf_error', `user=${req.user.username} url=${target} error=${e.name}`);
        result = 'The internal service is not available right now.';
      }
    }
  }
  // La URL (en el atributo value) y la respuesta (en el pre) se escapan: el texto del servicio
  // interno es text/plain, pero aquí se inserta dentro de una página HTML.
  res.send(page('SSRF', `<h2>Internal resource request</h2><form><input name="url" size="70" value="${escapeHtml(url)}"><button>Request</button></form><pre>${escapeHtml(result)}</pre><p>Only allow-listed internal resources can be requested.</p>`));
});
app.get('/health', (req, res) => res.json({ status: 'ok', app: 'owasp-week-lab' }));

// DÍA 3 (A05 - D3-02): manejador de errores propio. Va AL FINAL, después de todas las rutas.
// Express lo reconoce como manejador de errores porque recibe 4 parámetros (err, req, res, next).
// - El detalle completo (traza) se registra en el SERVIDOR, donde lo ven los administradores.
// - El cliente recibe solo un mensaje genérico, sin rutas internas ni nombres de módulos.
app.use((err, req, res, next) => {
  console.error(`[error] ${req.method} ${req.path}:`, err.stack || err);
  // Errores del cliente (JSON mal formado = 400, cuerpo demasiado grande = 413) conservan su código.
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  const message = status < 500 ? 'Bad request.' : 'Something went wrong. Please try again later.';
  res.status(status).send(page('Error', `<p>${message}</p>`));
});

app.listen(8080, '0.0.0.0', () => console.log('OWASP Week Lab listening on 8080'));
