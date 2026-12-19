import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { createRequire } from 'node:module';
import { after, before, describe, it } from 'node:test';
import express5 from 'express';
import express4 from 'express4';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { idpAuth } from '../src/index.js';

const CLIENT_ID = '11111111-1111-4111-8111-111111111111';
const PAGE = { accept: 'text/html' };
const now = () => Math.floor(Date.now() / 1000);
const listen = async (handler) => {
  const server = http.createServer(handler).listen(0);
  await new Promise((r) => server.once('listening', r));
  return { server, url: `http://localhost:${server.address().port}` };
};

/** Like fetch, but fetch always sends "Sec-Fetch-Mode: cors" and so cannot imitate a page load. */
const request = (url, headers = {}) =>
  new Promise((resolve, reject) => {
    http
      .get(url, { headers }, async (res) => {
        const body = Buffer.concat(await res.toArray());
        const h = new Headers();
        for (let i = 0; i < res.rawHeaders.length; i += 2) h.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
        resolve(new Response(body.length ? body : null, { status: res.statusCode, headers: h }));
      })
      .on('error', reject);
  });

/** Minimal IdP whose user is always signed in. */
async function startIdp() {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'k', alg: 'RS256', use: 'sig' };
  const codes = new Map();
  const idp = { down: false, claims: {} };
  idp.sign = (claims = {}, { typ = 'JWT', key = privateKey } = {}) =>
    new SignJWT({ iss: idp.url, aud: CLIENT_ID, sub: 'u1', email: 'Alice@example.com', email_verified: true, iat: now(), exp: now() + 3600, ...claims })
      .setProtectedHeader({ alg: 'RS256', kid: 'k', typ })
      .sign(key);
  const { server, url } = await listen(async (req, res) => {
    const u = new URL(req.url, idp.url);
    const json = (body, status = 200) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (idp.down) return json({}, 503);
    if (u.pathname === '/.well-known/openid-configuration') {
      return json({
        issuer: idp.url,
        authorization_endpoint: `${idp.url}/authorize`,
        token_endpoint: `${idp.url}/token`,
        jwks_uri: `${idp.url}/jwks.json`,
        end_session_endpoint: `${idp.url}/logout`,
        authorization_response_iss_parameter_supported: true,
      });
    }
    if (u.pathname === '/jwks.json') return json({ keys: [jwk] });
    if (u.pathname === '/authorize') {
      const code = crypto.randomUUID();
      codes.set(code, Object.fromEntries(u.searchParams));
      const to = new URL(u.searchParams.get('redirect_uri'));
      to.search = new URLSearchParams({ code, state: u.searchParams.get('state'), iss: idp.url });
      return res.writeHead(303, { location: to.href }).end();
    }
    if (u.pathname === '/token') {
      let body = '';
      for await (const chunk of req) body += chunk;
      const form = new URLSearchParams(body);
      const auth = codes.get(form.get('code'));
      const challenge = crypto.createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url');
      if (challenge !== auth?.code_challenge) return json({ error: 'invalid_grant' }, 400);
      return json({ access_token: 'at', token_type: 'Bearer', expires_in: 3600, id_token: await idp.sign({ nonce: auth.nonce, ...idp.claims }) });
    }
    json({}, 404);
  });
  return Object.assign(idp, { server, url, otherKey: (await generateKeyPair('RS256')).privateKey });
}

for (const [name, express] of [['Express 5', express5], ['Express 4', express4]]) {
  describe(name, () => {
    let idp, server, base, auth;

    before(async () => {
      idp = await startIdp();
      let app;
      ({ server, url: base } = await listen((req, res) => app(req, res)));
      auth = idpAuth({ issuer: idp.url, clientId: CLIENT_ID, redirectUri: `${base}/auth/callback`, public: ['/api/public/*'] });
      app = express();
      app.use(auth);
      app.get('/api/me', (req, res) => res.json(req.user));
      app.use((req, res) => res.send(`page for ${req.user?.email}`));
      app.use((err, _req, res, _next) => res.status(500).send('error'));
    });
    after(() => {
      server.close();
      idp.server.close();
    });

    const get = (path, { cookies = '', ...headers } = {}) =>
      request(new URL(path, base), { ...headers, cookie: cookies });
    const cookiesOf = (res) => res.headers.getSetCookie().map((c) => c.split(';')[0]);
    const sessionOf = (token) => `idp_session_${CLIENT_ID.slice(-12)}=${token}`;
    /** Follows app -> IdP -> callback and returns the callback response. */
    async function signIn(path) {
      const toIdp = await get(path, PAGE);
      assert.equal(toIdp.status, 303);
      const toApp = await fetch(toIdp.headers.get('location'), { redirect: 'manual' });
      return get(toApp.headers.get('location'), { cookies: cookiesOf(toIdp).join('; ') });
    }

    it('signs in and returns to the page that was asked for', async () => {
      const done = await signIn('/album?id=3');
      assert.equal(done.status, 303);
      assert.equal(done.headers.get('location'), `${base}/album?id=3`);
      const cookie = done.headers.getSetCookie().find((c) => c.startsWith('idp_session'));
      assert.match(cookie, /HttpOnly; SameSite=Lax/);
      const cookies = cookie.split(';')[0];
      assert.deepEqual(await (await get('/api/me', { cookies })).json(), { sub: 'u1', email: 'alice@example.com' });
      assert.equal(await (await get('/', { ...PAGE, cookies })).text(), 'page for alice@example.com');
      assert.equal((await auth.getUser({ headers: { cookie: cookies } })).email, 'alice@example.com');
    });

    it('answers 401 instead of redirecting when it is not a page load', async () => {
      const res = await get('/api/me');
      assert.equal(res.status, 401);
      assert.deepEqual(await res.json(), { error: 'login_required', login: '/login' });
      assert.equal((await get('/api/me', { ...PAGE, 'sec-fetch-mode': 'cors' })).status, 401);
      assert.equal(await auth.getUser({ headers: {} }), null);
    });

    it('rejects tokens that are not a valid session', async () => {
      const bad = {
        'other application': await idp.sign({ aud: 'other' }),
        'other issuer': await idp.sign({ iss: 'http://evil' }),
        'other key': await idp.sign({}, { key: idp.otherKey }),
        'access token': await idp.sign({}, { typ: 'at+jwt' }),
        'unverified e-mail': await idp.sign({ email_verified: false }),
        'too old': await idp.sign({ iat: now() - 25 * 3600, exp: now() - 24 * 3600 }),
        garbage: 'abc',
        unsigned: `${Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url')}.${Buffer.from('{}').toString('base64url')}.`,
      };
      for (const [what, token] of Object.entries(bad)) {
        assert.equal((await get('/api/me', { cookies: sessionOf(token) })).status, 401, what);
      }
    });

    it('after an hour, pages ask the IdP again while API calls keep working', async () => {
      const cookies = sessionOf(await idp.sign({ iat: now() - 2 * 3600, exp: now() - 3600 }));
      assert.equal((await get('/api/me', { cookies })).status, 200);
      const page = await get('/', { ...PAGE, cookies });
      assert.equal(page.status, 303);
      assert.ok(page.headers.get('location').startsWith(`${idp.url}/authorize`));
      assert.ok(page.headers.getSetCookie().some((c) => /^idp_session\w+=; .*Max-Age=0/.test(c)));
    });

    it('lets public paths through, and only those', async () => {
      for (const path of ['/manifest.webmanifest', '/sw.js', '/icons/a.png', '/api/public/x']) {
        assert.equal((await get(path)).status, 200, path);
      }
      for (const path of ['/icons/..%2fapi/me', '/icons/%2e%2e%2fapi/me', '/icons/..%5capi', '/api/publicx', '/x/sw.js', '/icons/%']) {
        assert.equal((await get(path)).status, 401, path);
      }
    });

    it('never returns to another site', async () => {
      for (const evil of ['https://evil.com', '//evil.com', '/\\evil.com', '/.//evil.com', 'javascript:alert(1)', '/logout', '/login']) {
        const done = await signIn(`/login?returnTo=${encodeURIComponent(evil)}`);
        assert.equal(new URL(done.headers.get('location')).origin, base, evil);
        assert.doesNotMatch(new URL(done.headers.get('location')).pathname, /^\/log/, evil);
      }
      assert.equal(new URL((await signIn('/login?returnTo=/a')).headers.get('location')).pathname, '/a');
    });

    it('refuses a callback that this browser did not start, or with a wrong nonce', async () => {
      const start = await get('/login');
      const callback = (await fetch(start.headers.get('location'), { redirect: 'manual' })).headers.get('location');
      const other = await get(callback);
      assert.equal(other.status, 400);
      assert.match(await other.text(), /another browser/);
      idp.claims = { nonce: 'wrong' };
      const log = console.error;
      console.error = () => {};
      const res = await signIn('/');
      console.error = log;
      idp.claims = {};
      assert.equal(res.status, 403);
      assert.ok(!res.headers.getSetCookie().some((c) => c.startsWith('idp_session')));
    });

    it('signs out of the application and the IdP', async () => {
      const res = await get('/logout');
      const url = new URL(res.headers.get('location'));
      assert.equal(url.origin + url.pathname, `${idp.url}/logout`);
      assert.equal(url.searchParams.get('post_logout_redirect_uri'), `${base}/`);
      assert.match(res.headers.getSetCookie()[0], /^idp_session\w+=; .*Max-Age=0/);
    });

    it('starts while the IdP is down and recovers', async () => {
      idp.down = true;
      const app = express();
      app.use(idpAuth({ issuer: idp.url, clientId: CLIENT_ID, redirectUri: `${base}/auth/callback` }));
      app.use((_req, res) => res.send('ok'));
      app.use((err, _req, res, _next) => res.status(500).send('error'));
      const second = await listen(app);
      const visit = (path) => request(second.url + path, PAGE);
      assert.equal((await visit('/')).status, 500);
      assert.equal((await visit('/sw.js')).status, 200);
      idp.down = false;
      assert.equal((await visit('/')).status, 303);
      second.server.close();
    });
  });
}

describe('configuration', () => {
  it('reads prefixed variables and names the missing one', () => {
    process.env.MY_TEST_APP_IDP_ISSUER = 'https://idp.example.com';
    process.env.MY_TEST_APP_IDP_CLIENT_ID = CLIENT_ID;
    assert.throws(() => idpAuth({ prefix: 'MY_TEST_APP' }), /MY_TEST_APP_IDP_REDIRECT_URI/);
    process.env.MY_TEST_APP_IDP_REDIRECT_URI = 'https://app.example.com/auth/callback';
    assert.equal(typeof idpAuth({ prefix: 'MY_TEST_APP' }), 'function');
  });

  it('uses __Host- secure cookies over https', async () => {
    const idp = await startIdp();
    const auth = idpAuth({ issuer: idp.url, clientId: CLIENT_ID, redirectUri: 'https://app.example.com/auth/callback' });
    const { server, url } = await listen((req, res) => auth(req, res, () => res.end()));
    const res = await fetch(`${url}/login`, { redirect: 'manual' });
    assert.match(res.headers.get('set-cookie'), /^__Host-idp_login_\w+=.*; Path=\/; .*; Secure$/);
    server.close();
    idp.server.close();
  });

  it('can be loaded with require()', () => {
    assert.equal(createRequire(import.meta.url)('idp-client').idpAuth, idpAuth);
  });
});
