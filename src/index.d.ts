import type { IncomingMessage, ServerResponse } from 'node:http';

export interface IdpUser {
  /** Stable user ID at the IdP. */
  sub: string;
  /** Verified e-mail address, in lower case. */
  email: string;
}

export interface IdpAuthOptions {
  /** Prefix of the environment variables: "WEATHER" reads WEATHER_IDP_ISSUER, and so on. */
  prefix?: string;
  /** Default: the IDP_ISSUER environment variable. */
  issuer?: string;
  /** Default: the IDP_CLIENT_ID environment variable. */
  clientId?: string;
  /** Default: the IDP_REDIRECT_URI environment variable. */
  redirectUri?: string;
  /** Extra paths that need no sign-in. "*" matches anything, e.g. "/api/public/*". */
  public?: string[];
  /** Default: "/login". */
  loginPath?: string;
  /** Default: "/logout". */
  logoutPath?: string;
  /** A page load asks the IdP again after this time. Default: one hour. */
  recheckSeconds?: number;
  /** Requests other than page loads are accepted until this time. Default: 24 hours. */
  sessionSeconds?: number;
}

export interface IdpAuth {
  (req: IncomingMessage, res: ServerResponse, next: (err?: unknown) => void): void;
  /** For requests that bypass the middleware, such as WebSocket upgrades. */
  getUser(req: IncomingMessage): Promise<IdpUser | null>;
}

export function idpAuth(options?: IdpAuthOptions): IdpAuth;

declare global {
  namespace Express {
    interface Request {
      user?: IdpUser;
    }
  }
}
