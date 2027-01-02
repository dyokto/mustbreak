// @cloudflare/workers-oauth-provider as an authorization server for the e2e
// run (e2e/workers-oauth-provider.sh), in workerd through `wrangler dev`.
//
// The library leaves login and consent to the application: /authorize here
// approves every request it accepts, so a code comes back without a human.
// Everything a case looks at is the library's own, with its defaults; dynamic
// registration, client documents and the ID-JAG grant are off by default and
// turned on.
import {
  AuthorizationError,
  CimdFetchError,
  OAuthProvider,
  getOAuthApi,
  type OAuthHelpers,
  type OAuthProviderOptions,
} from '@cloudflare/workers-oauth-provider';

interface Env {
  OAUTH_KV: KVNamespace;
  OAUTH_PROVIDER: OAuthHelpers;
  ISSUER: string;
  IDP: string;
}

const redirectUris = ['https://client.mustbreak.invalid/callback'];

const options = (env: Env): OAuthProviderOptions<Env> => ({
  apiRoute: '/mcp',
  apiHandler: { fetch: async () => Response.json({ ok: true }) },
  defaultHandler: {
    async fetch(request, env) {
      const path = new URL(request.url).pathname;
      if (path === '/setup') {
        // Test clients, through the library's own API. It picks the IDs.
        const api = getOAuthApi(options(env), env);
        const pub = await api.createClient({ redirectUris, tokenEndpointAuthMethod: 'none' });
        const conf = await api.createClient({ redirectUris, tokenEndpointAuthMethod: 'client_secret_basic' });
        return Response.json({ public: pub.clientId, confidential: conf.clientId, secret: conf.clientSecret });
      }
      if (path !== '/authorize') return new Response('not found', { status: 404 });
      try {
        const req = await env.OAUTH_PROVIDER.parseAuthRequest(request);
        const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
          request: req,
          userId: 'mb-user',
          metadata: {},
          scope: req.scope,
          props: {},
        });
        return Response.redirect(redirectTo, 302);
      } catch (e) {
        // A client document the library refused is the application's to report.
        if (e instanceof CimdFetchError) return Response.json({ error: 'invalid_client' }, { status: 400 });
        if (!(e instanceof AuthorizationError)) throw e;
        return Response.json({ error: e.code, error_description: e.message }, { status: 400 });
      }
    },
  },
  authorizeEndpoint: '/authorize',
  tokenEndpoint: '/oauth/token',
  clientRegistrationEndpoint: '/oauth/register',
  clientIdMetadataDocumentEnabled: true,
  resourceMetadata: { resource: `${env.ISSUER}/mcp`, authorization_servers: [env.ISSUER] },
  enterpriseManagedAuthorization: {
    trustedIssuers: async ({ iss }) =>
      iss === env.IDP ? { issuer: iss, jwksUri: `${iss}/jwks`, algorithms: ['RS256'] } : null,
    mapClaims: async ({ claims, requestedScope }) => ({ userId: claims.sub, scope: requestedScope, metadata: {}, props: {} }),
  },
});

let provider: OAuthProvider<Env> | undefined;

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext) {
    provider ??= new OAuthProvider<Env>(options(env));
    return provider.fetch(request, env, ctx);
  },
};
