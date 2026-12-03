import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { transaction } from './database.mjs';
import { HttpError } from './validation.mjs';

const derive = promisify(scrypt);
const sessionName = 'spbieiu_session';
const sessionAge = 8 * 60 * 60 * 1000;
const fingerprint = (value) => createHash('sha256').update(value).digest('hex');
const tokenFormat = /^[\w-]{43}$/;

function cookieToken(request) {
  const values = request.headers.cookie?.split(';') ?? [];
  const value = values.find((cookie) => cookie.trimStart().startsWith(`${sessionName}=`));
  const token = value?.trim().slice(sessionName.length + 1);
  return token && tokenFormat.test(token) ? token : undefined;
}

export function protectRequests(allowedOrigins) {
  return (request, response, next) => {
    response.set('Cache-Control', 'private, no-store');
    response.vary('Origin');
    const origin = request.get('origin');
    const writes = !['GET', 'HEAD', 'OPTIONS'].includes(request.method);
    if ((origin && !allowedOrigins.has(origin)) || request.get('sec-fetch-site') === 'cross-site' ||
        (writes && request.get('x-spbieiu-request') !== '1')) {
      return next(new HttpError(403, 'Источник запроса не разрешён.'));
    }
    if (origin && allowedOrigins.has(origin)) {
      response.set('Access-Control-Allow-Origin', origin);
      response.set('Access-Control-Allow-Credentials', 'true');
      if (request.method === 'OPTIONS') {
        response.set('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE');
        response.set('Access-Control-Allow-Headers', 'Content-Type, X-Spbieiu-Request, Idempotency-Key');
        return response.sendStatus(204);
      }
    }
    next();
  };
}

export function security(api, db, { secureCookies, demo }) {
  const cookieOptions = (request) => ({
    httpOnly: true, secure: secureCookies || request.secure, sameSite: 'lax', path: '/'
  });
  const cleanUser = ({ id, email, role, profile }) => ({ id, email, role, profile: JSON.parse(profile) });
  const allowAccount = (user) => user && (demo || !user.email.toLowerCase().endsWith('@demo.local'));
  const increment = db.prepare(`INSERT INTO login_attempts(bucket,count,expires) VALUES (?,1,?)
    ON CONFLICT(bucket) DO UPDATE SET count=count+1 RETURNING count`);

  api.post('/session', async (request, response) => {
    const now = Date.now();
    const { email, password } = request.body ?? {};
    const valid = typeof email === 'string' && typeof password === 'string' && password.length <= 200 && email.length <= 180;
    const login = valid ? email.trim().toLowerCase() : '';
    const throttled = transaction(db, () => {
      db.prepare('DELETE FROM login_attempts WHERE expires<=?').run(now);
      const expiry = now + 60_000;
      const ip = `ip:${fingerprint(request.ip ?? '')}`;
      if (increment.get(ip, expiry).count > 30) return true;
      return valid && increment.get(`login:${fingerprint(login)}`, expiry).count > 12;
    });
    if (throttled) {
      response.set('Retry-After', '60');
      throw new HttpError(429, 'Слишком много попыток. Попробуй через минуту.');
    }
    if (!valid) throw new HttpError(422, 'Введи e-mail и пароль.');
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(login);
    const [salt, hash] = user?.password.split(':') ?? ['f'.repeat(32), '0'.repeat(128)];
    const candidate = await derive(password, salt, 64);
    if (!timingSafeEqual(Buffer.from(hash, 'hex'), candidate) || !allowAccount(user)) {
      throw new HttpError(401, 'Неверный e-mail или пароль.');
    }
    const old = cookieToken(request);
    const token = randomBytes(32).toString('base64url');
    transaction(db, () => {
      if (old) db.prepare('DELETE FROM sessions WHERE token = ?').run(fingerprint(old));
      db.prepare('DELETE FROM sessions WHERE expiration <= ?').run(now);
      db.prepare('INSERT INTO sessions(token,user_id,expiration) VALUES (?,?,?)')
        .run(fingerprint(token), user.id, now + sessionAge);
    });
    response.cookie(sessionName, token, { ...cookieOptions(request), maxAge: sessionAge });
    response.json(cleanUser(user));
  });

  api.use((request, _response, next) => {
    const token = cookieToken(request);
    const user = token && db.prepare(`SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
      WHERE s.token=? AND s.expiration>?`).get(fingerprint(token), Date.now());
    if (!allowAccount(user)) return next(new HttpError(401, 'Войди в систему.'));
    request.account = cleanUser(user);
    next();
  });

  api.get('/session', (request, response) => response.json(request.account));

  api.delete('/session', (request, response) => {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(fingerprint(cookieToken(request)));
    response.clearCookie(sessionName, cookieOptions(request)).sendStatus(204);
  });
}

export function requireRole(request, role) {
  if (request.account.role !== role) throw new HttpError(403, 'У этой роли нет прав на действие.');
}
