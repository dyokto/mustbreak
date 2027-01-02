// The MCP TypeScript SDK's OAuth client for the e2e run
// (e2e/typescript-sdk.sh). Connects once and exits. The provider follows the
// one in the SDK's OAuth guide; the browser is replaced, so the authorization
// URL is followed here.
//
//   node client.mjs <mcp-url> [--store <dir>] [--client <id> <secret> <issuer>]
//
// With --store, what the SDK saves is kept in a file, so the next run starts
// from it. With --client it uses that pre-registered client, stamped with the
// issuer it belongs to, instead of dynamic registration.
import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Client, StreamableHTTPClientTransport, UnauthorizedError } from '@modelcontextprotocol/client';

const [url, ...rest] = process.argv.slice(2);
const option = (name, n) => {
  const i = rest.indexOf(name);
  return i < 0 ? [] : rest.slice(i + 1, i + 1 + n);
};
const [store] = option('--store', 1);
const [clientId, clientSecret, issuer] = option('--client', 3);

const file = store && join(store, 'oauth.json');
const saved = file && existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
saved.clients ??= {};
const save = (key, value) => {
  saved[key] = value;
  if (file) writeFileSync(file, JSON.stringify(saved));
};

let verifier, state, discovery, location;
const redirectUrl = 'http://localhost:3142/callback';
const provider = {
  redirectUrl,
  clientMetadata: { client_name: 'mustbreak e2e', redirect_uris: [redirectUrl], application_type: 'native' },
  clientInformation: (ctx) =>
    clientId ? { client_id: clientId, client_secret: clientSecret, issuer } : ctx && saved.clients[ctx.issuer],
  saveClientInformation: (info, ctx) => ctx && save('clients', { ...saved.clients, [ctx.issuer]: info }),
  tokens: () => saved.tokens,
  saveTokens: (tokens) => save('tokens', tokens),
  state: () => (state = randomUUID()),
  saveDiscoveryState: (s) => (discovery = s),
  discoveryState: () => discovery,
  saveCodeVerifier: (v) => (verifier = v),
  codeVerifier: () => verifier,
  async redirectToAuthorization(u) {
    const r = await fetch(u, { redirect: 'manual' });
    location = r.headers.get('location');
    if (!location) throw new Error(`authorization endpoint answered ${r.status} without a redirect`);
  },
};

const connect = async () => {
  const transport = new StreamableHTTPClientTransport(new URL(url), { authProvider: provider });
  const client = new Client({ name: 'mustbreak-e2e', version: '0' });
  try {
    await client.connect(transport);
    await client.listTools();
    await client.close();
  } catch (error) {
    if (!(error instanceof UnauthorizedError) || !location) throw error;
    const params = new URL(location).searchParams;
    location = undefined;
    if (params.get('state') !== state) throw new Error('state mismatch');
    await transport.finishAuth(params);
    return true;
  }
  return false;
};

if (await connect()) await connect();
console.log('connected');
