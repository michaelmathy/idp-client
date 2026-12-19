# idp-client

Sign-in for Express applications (4 or 5) with a small OpenID Connect identity provider (IdP). The IdP shows the login
and code pages and decides who may use the application. The application only receives a verified e-mail address.

## Install

```bash
npm install github:michaelmathy/idp-client
```

Requires Node.js 22.12 or later. Works with `import` and `require`.

## Use

1. In the IdP's `/admin`, create the application with the redirect URI `https://myapp.example.com/auth/callback`
   and select the users who may use it.
2. Copy the "Client configuration" shown there into the application's environment. It has a prefix made from the
   application's name:

   ```
   MY_APP_IDP_ISSUER=https://idp.example.com
   MY_APP_IDP_CLIENT_ID=<application GUID>
   MY_APP_IDP_REDIRECT_URI=https://myapp.example.com/auth/callback
   ```
3. Add the middleware **after** the frontend's static files and **before** your routes:

   ```js
   const { idpAuth } = require('idp-client'); // or: import { idpAuth } from 'idp-client';

   app.use(express.static('public')); // no sign-in needed: must not contain private data
   app.use(idpAuth({ prefix: 'MY_APP' }));

   app.get('/api/me', (req, res) => res.json(req.user)); // { sub, email }
   ```

Everything mounted after it requires a sign-in. It must be mounted at the root, not under a path. It adds:

| Path | Purpose |
|---|---|
| `/login?returnTo=/page` | Starts the sign-in, then returns to the page |
| `/auth/callback` (from the redirect URI) | Where the IdP sends the user back |
| `/logout` | Signs out of the application and the IdP |

Without a session, opening a page redirects to the IdP. Any other request, such as a `fetch`, gets a `401`.

## In the frontend

A `fetch` cannot show the login page, so open it when the API answers `401`:

```js
const res = await fetch('/api/items');
if (res.status === 401) {
  location.href = '/login?returnTo=' + encodeURIComponent(location.pathname + location.search);
}
```

Sign out with a normal link: `<a href="/logout">Sign out</a>`.

### PWA

Serve the frontend's files **before** `idpAuth`, as shown above. A service worker downloads them again when it updates.
If that needed a sign-in, the update would fail for signed-out users and an installed app could stay on its old version.

The service worker must leave the sign-in paths to the network. With `vite-plugin-pwa`:

```js
workbox: { navigateFallbackDenylist: [/^\/login/, /^\/logout/, /^\/auth\//, /^\/api\//] }
```

If you do mount `idpAuth` before the static files, to protect the pages too, these stay public because browsers may
fetch them without cookies: `/manifest.json`,
`/manifest.webmanifest`, `/site.webmanifest`, `/sw.js`, `/service-worker.js`, `/registerSW.js`, `/workbox-*.js`,
`/favicon*`, `/apple-touch-icon*`, `/icon-*.png`, `/pwa-*.png` and `/icons/*`. Add others with `public`.

## Options

| Option | Default | |
|---|---|---|
| `prefix` | none | Prefix of the environment variables |
| `issuer`, `clientId`, `redirectUri` | environment | Set them in code instead |
| `public` | `[]` | More paths without sign-in, e.g. `['/api/public/*']`. `*` matches anything |
| `loginPath`, `logoutPath` | `/login`, `/logout` | |
| `recheckSeconds` | 1 hour | After this, opening a page asks the IdP again (silently if the user is still signed in there) |
| `sessionSeconds` | 24 hours | After this, every other request gets a `401` |

**Removing a user** in the IdP takes effect when they next open a page after `recheckSeconds`. An application that stays
open, or a PWA that starts from its cache, only makes API calls and can continue until `sessionSeconds`.

For WebSockets, which bypass the middleware:

```js
const auth = idpAuth({ prefix: 'MY_APP' });
app.use(auth);
server.on('upgrade', async (req, socket) => {
  const user = await auth.getUser(req).catch(() => null);
  if (!user) return socket.destroy();
  // ...
});
```

## How it works

Authorization Code flow with PKCE, state and nonce. The session is the IdP's signed ID token in an `HttpOnly`,
`SameSite=Lax` cookie, verified at each request with the IdP's public keys. There is no secret to configure and no
session store, and restarting the application signs nobody out.

## Develop

```bash
npm install
npm test
```
