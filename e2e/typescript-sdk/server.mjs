// The MCP TypeScript SDK as a resource server for the e2e run
// (e2e/typescript-sdk.sh): one tool behind its requireBearerAuth, set up as
// its authorization guide says. The verifier checks the JWT and reports its
// aud; expectedResource has the SDK compare that with the server's URL.
//
//   node server.mjs <port> <issuer>
import { createMcpExpressApp, getOAuthProtectedResourceMetadataUrl, requireBearerAuth } from '@modelcontextprotocol/express';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, McpServer, OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import * as z from 'zod/v4';

const [port, issuer] = process.argv.slice(2);
const resource = new URL(`http://127.0.0.1:${port}/mcp`);
const jwks = createRemoteJWKSet(new URL(`${issuer}/jwks`));

const verifier = {
  async verifyAccessToken(token) {
    let payload;
    try {
      ({ payload } = await jwtVerify(token, jwks, { issuer, algorithms: ['RS256'] }));
    } catch {
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'token refused');
    }
    const aud = [payload.aud ?? []].flat();
    const own = aud.find((v) => v === resource.href) ?? aud.find((v) => URL.canParse(v));
    return {
      token,
      clientId: String(payload.client_id ?? payload.sub),
      scopes: [],
      expiresAt: payload.exp,
      resource: own ? new URL(own) : undefined,
    };
  },
};

const buildServer = () => {
  const server = new McpServer({ name: 'mustbreak-e2e', version: '0' });
  server.registerTool('echo', { inputSchema: z.object({ text: z.string() }) }, async ({ text }) => ({
    content: [{ type: 'text', text }],
  }));
  return server;
};

const app = createMcpExpressApp();
const auth = requireBearerAuth({
  verifier,
  resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resource),
  expectedResource: resource,
});
const node = toNodeHandler(createMcpHandler(buildServer));
app.all('/mcp', auth, (req, res) => void node(req, res, req.body));
// The SDK does not open the socket, so where it listens (MB-48) is not its choice.
app.listen(Number(port), '127.0.0.1');
