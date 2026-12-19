import { createRemoteJWKSet, errors as joseErrors, jwtVerify } from 'jose';
import * as oidc from 'openid-client';

const HOUR = 3600;
const LOGIN_TTL = 30 * 60; // time to read the e-mail and type the code

/** Files that browsers fetch without cookies, or that an installed PWA needs before sign-in. */
const PWA_FILES = [
  '/manifest.json',
  '/manifest.webmanifest',
  '/site.webmanifest',
  '/sw.js',
  '/service-worker.js',
  '/registerSW.js',
  '/workbox-*.js',
  '/favicon*',
  '/apple-touch-icon*',
  '/icon-*.png',
  '/pwa-*.png',
  '/icons/*',
];

/**
 * Signs users in with the IdP and protects everything mounted after it.
 * See README.md for the options.
 *
 * The session cookie is the ID token itself. It is signed by the IdP and only valid for this
 * application, so the application needs neither a secret nor a session store.
 */
export function idpAuth(options = {}) {
  const prefix = options.prefix ? `${options.prefix.replace(/_+$/, '')}_` : '';
  const setting = (option, variable) => {
    const value = options[option] ?? process.env[prefix + variable];
    if (!value) throw new Error(`idp-client: set ${prefix}${variable} (or the "${option}" option)`);
    return value;
  };
  const issuer = new URL(setting('issuer', 'IDP_ISSUER'));
  const clientId = setting('clientId', 'IDP_CLIENT_ID');
  const redirectUri = new URL(setting('redirectUri', 'IDP_REDIRECT_URI'));
  const { loginPath = '/login', logoutPath = '/logout', recheckSeconds = HOUR, sessionSeconds = 24 * HOUR } = options;
  const callbackPath = redirectUri.pathname;
  const home = new URL('/', redirectUri).href;
  const isPublic = publicMatcher([...PWA_FILES, ...(options.public ?? [])]);

  // Cookies ignore the port, so the client ID keeps applications on localhost apart.
  const secure = redirectUri.protocol === 'https:';
  const cookiePrefix = secure ? '__Host-' : '';
  const sessionCookie = `${cookiePrefix}idp_session_${clientId.slice(-12)}`;
  const loginCookie = `${cookiePrefix}idp_login_${clientId.slice(-12)}`;
  const setCookie = (res, name, value, maxAge) =>
    res.appendHeader('Set-Cookie', `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`);

  // Discovered on first use, so the application can start while the IdP is down.
  let discovery;
  function idp() {
    discovery ??= oidc
      .discovery(issuer, clientId, undefined, oidc.None(), {
        execute: issuer.protocol === 'http:' ? [oidc.allowInsecureRequests] : [],
      })
      .then((config) => ({
        config,
        // Unknown keys are always looked up, so a long cache only helps when the IdP is down.
        jwks: createRemoteJWKSet(new URL(config.serverMetadata().jwks_uri), { cacheMaxAge: 24 * HOUR * 1000 }),
      }))
      .catch((err) => {
        discovery = undefined; // try again at the next request
        throw err;
      });
    return discovery;
  }

  /** Returns { user, issuedAt } for a valid token, or null. Throws if the IdP cannot be reached. */
  async function verify(token) {
    const { config, jwks } = await idp();
    let payload;
    try {
      ({ payload } = await jwtVerify(token, jwks, {
        issuer: config.serverMetadata().issuer,
        audience: clientId,
        algorithms: ['RS256'],
        typ: 'JWT', // not an access token
        requiredClaims: ['sub', 'email', 'iat', 'exp'],
        // The token lives for one hour; as a session it is accepted for sessionSeconds (below).
        clockTolerance: sessionSeconds,
      }));
    } catch (err) {
      if (isInvalidToken(err)) return null;
      throw err;
    }
    const age = Date.now() / 1000 - payload.iat;
    if (age > sessionSeconds || age < -60 || payload.email_verified !== true) return null;
    return { user: { sub: payload.sub, email: payload.email.toLowerCase() }, issuedAt: payload.iat };
  }

  async function getSession(req) {
    const token = readCookie(req, sessionCookie);
    return token ? verify(token) : null;
  }

  async function login(res, returnTo) {
    const { config } = await idp();
    const pending = {
      state: oidc.randomState(),
      nonce: oidc.randomNonce(),
      verifier: oidc.randomPKCECodeVerifier(),
      returnTo: safeReturnTo(returnTo),
    };
    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri: redirectUri.href,
      scope: 'openid email',
      state: pending.state,
      nonce: pending.nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(pending.verifier),
      code_challenge_method: 'S256',
    });
    setCookie(res, loginCookie, Buffer.from(JSON.stringify(pending)).toString('base64url'), LOGIN_TTL);
    redirect(res, url.href);
  }

  async function callback(req, res, url) {
    const pending = parsePending(readCookie(req, loginCookie));
    if (!pending || url.searchParams.get('state') !== pending.state) {
      // Typically the e-mail link, opened in another browser than the one that started the sign-in.
      return errorPage(res, 400, 'Sign-in not completed', 'This sign-in was started in another browser or app, or it has expired.');
    }
    setCookie(res, loginCookie, '', 0);

    const { config } = await idp();
    const currentUrl = new URL(redirectUri); // the public address, whatever the proxy forwards
    currentUrl.search = url.search;
    let token;
    try {
      const tokens = await oidc.authorizationCodeGrant(config, currentUrl, {
        pkceCodeVerifier: pending.verifier,
        expectedState: pending.state,
        expectedNonce: pending.nonce,
        idTokenExpected: true,
      });
      token = tokens.id_token;
    } catch (err) {
      console.error('[idp-client] sign-in failed:', err);
      return errorPage(res, 403, 'Sign-in failed', 'The identity provider did not accept this sign-in.');
    }
    if (!(await verify(token))) {
      return errorPage(res, 403, 'Sign-in failed', 'The identity provider returned an invalid token.');
    }
    setCookie(res, sessionCookie, token, sessionSeconds);
    redirect(res, safeReturnTo(pending.returnTo));
  }

  async function logout(res) {
    setCookie(res, sessionCookie, '', 0);
    const { config } = await idp();
    redirect(res, oidc.buildEndSessionUrl(config, { client_id: clientId, post_logout_redirect_uri: home }).href);
  }

  /** Absolute URL within this application; anything else becomes the home page. */
  function safeReturnTo(value) {
    try {
      const url = new URL(value, home);
      if (url.origin === redirectUri.origin && ![loginPath, logoutPath, callbackPath].includes(url.pathname)) return url.href;
    } catch {
      /* not a URL */
    }
    return home;
  }

  async function handle(req, res) {
    const target = req.originalUrl ?? req.url;
    const url = parseTarget(target);
    const path = url?.pathname;

    if (req.method === 'GET' && path === loginPath) return login(res, url.searchParams.get('returnTo') ?? '/');
    if (req.method === 'GET' && path === callbackPath) return callback(req, res, url);
    if (req.method === 'GET' && path === logoutPath) return logout(res);

    if (isPublic(path)) {
      // Public even if the IdP is unreachable, but still tell the application who is signed in.
      req.user = (await getSession(req).catch(() => null))?.user;
      return true;
    }

    const session = await getSession(req);
    if (isPageLoad(req)) {
      // Ask the IdP again from time to time: silent for the user, unless access was removed.
      if (session && Date.now() / 1000 - session.issuedAt <= recheckSeconds) {
        req.user = session.user;
        return true;
      }
      if (session) setCookie(res, sessionCookie, '', 0);
      return login(res, target);
    }
    if (session) {
      req.user = session.user;
      return true;
    }
    res.statusCode = 401;
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'login_required', login: loginPath }));
  }

  function middleware(req, res, next) {
    handle(req, res).then((proceed) => {
      if (proceed === true) next();
    }, next);
  }
  /** For requests that bypass the middleware, such as WebSocket upgrades. */
  middleware.getUser = async (req) => (await getSession(req))?.user ?? null;
  return middleware;
}

/** True when the token itself is bad, as opposed to the IdP's keys being unavailable. */
function isInvalidToken(err) {
  return (
    err instanceof joseErrors.JWTClaimValidationFailed ||
    err instanceof joseErrors.JWTExpired ||
    err instanceof joseErrors.JWTInvalid ||
    err instanceof joseErrors.JWSInvalid ||
    err instanceof joseErrors.JWSSignatureVerificationFailed ||
    err instanceof joseErrors.JOSEAlgNotAllowed ||
    err instanceof joseErrors.JOSENotSupported ||
    err instanceof joseErrors.JWKSNoMatchingKey
  );
}

/** Paths are exact; "*" matches anything. */
function publicMatcher(patterns) {
  const regexes = patterns.map((p) => {
    if (!p.startsWith('/')) throw new Error(`idp-client: public path "${p}" must start with "/"`);
    return new RegExp(`^${p.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`);
  });
  return (path) => {
    if (!path) return false;
    let decoded;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      return false;
    }
    // "/icons/..%2fprivate" must not count as being in "/icons/".
    if (decoded.includes('..') || decoded.includes('\\')) return false;
    return regexes.some((r) => r.test(decoded));
  };
}

function parseTarget(target) {
  // Only the path and query matter. Prepending the origin keeps "//host/path" a path.
  try {
    return new URL(`http://localhost${target}`);
  } catch {
    return undefined;
  }
}

/** A page opened by the user, as opposed to a fetch, an image or a script. */
function isPageLoad(req) {
  if (req.method !== 'GET') return false;
  const mode = req.headers['sec-fetch-mode'];
  return mode ? mode === 'navigate' : (req.headers.accept ?? '').includes('text/html');
}

function readCookie(req, name) {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return undefined;
}

function parsePending(value) {
  try {
    const p = JSON.parse(Buffer.from(value, 'base64url').toString());
    return [p.state, p.nonce, p.verifier].every((v) => typeof v === 'string' && v) ? p : undefined;
  } catch {
    return undefined;
  }
}

function redirect(res, location) {
  res.statusCode = 303;
  res.setHeader('Location', location);
  res.setHeader('Cache-Control', 'no-store');
  res.end();
}

/** `title` and `message` are fixed texts, never user input. */
function errorPage(res, status, title, message) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title><body style="font:16px/1.5 system-ui,sans-serif;max-width:440px;margin:40px auto;padding:0 16px">
<h1 style="font-size:22px">${title}</h1><p>${message}</p><p><a href="/">Open the application</a></p></body></html>`);
}
