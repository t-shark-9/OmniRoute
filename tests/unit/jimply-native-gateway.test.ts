import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, after } from "node:test";

import WebSocket, { WebSocketServer } from "ws";

import {
  containsNativeConnector,
  nativeHttpTarget,
} from "../../scripts/dev/native-provider-wire.mjs";
import { createNativeRealtimeProxy } from "../../scripts/dev/native-realtime-proxy.mjs";

const dataDir = mkdtempSync(join(tmpdir(), "omniroute-native-gateway-"));
const previousDataDir = process.env.DATA_DIR;
process.env.DATA_DIR = dataDir;
const previousKeySecret = process.env.API_KEY_SECRET;
process.env.API_KEY_SECRET = randomBytes(32).toString("hex");
const db = await import("../../src/lib/db/core.ts");
const { createProviderConnection, updateProviderConnection } =
  await import("../../src/lib/db/providers.ts");
const { createApiKey, updateApiKeyPermissions } = await import("../../src/lib/db/apiKeys.ts");
const { setBudget } = await import("../../src/domain/costRules.ts");
const { forwardNativeRequest } = await import("../../src/lib/providers/nativeGatewayHttp.ts");
const { nativeRealtimeProxyUrl } = await import("../../src/lib/providers/nativeGatewayAccess.ts");
const { GET: authorizeOAuth } =
  await import("../../src/app/api/oauth/[provider]/[action]/route.ts");

after(() => {
  if (previousKeySecret === undefined) delete process.env.API_KEY_SECRET;
  else process.env.API_KEY_SECRET = previousKeySecret;
  db.resetDbInstance();
  rmSync(dataDir, { recursive: true, force: true });
  if (previousDataDir === undefined) delete process.env.DATA_DIR;
  else process.env.DATA_DIR = previousDataDir;
});

async function addConnection(provider: string, key: string, options = {}) {
  const connection = await createProviderConnection({
    provider,
    authType: "apikey",
    name: provider + key,
    apiKey: key,
    isActive: true,
    providerSpecificData: { nativeRouting: true, ...options },
  });
  assert.equal(typeof connection.id, "string");
  return String(connection.id);
}

async function scopedKey(ids: string[]) {
  const key = await createApiKey("native test", "test-machine");
  await updateApiKeyPermissions(key.id, { allowedConnections: ids });
  return key;
}

function request(path: string, key: string, payload?: string, headers = {}) {
  return new Request("https://gateway.invalid/v1/native" + path, {
    method: payload === undefined ? "GET" : "POST",
    body: payload,
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${key}`,
      ...headers,
    },
  });
}

test("forwards the Claude, OpenAI, Gemini and xAI native tool and streaming protocols byte for byte", async () => {
  const examples = [
    {
      provider: "anthropic",
      path: "/v1/messages",
      host: "api.anthropic.com",
      auth: "x-api-key",
      clientAuth: "x-api-key",
      body: { model: "claude-sonnet-5", tools: [{ type: "web_search_20260209" }] },
    },
    {
      provider: "openai",
      path: "/v1/responses",
      host: "api.openai.com",
      auth: "authorization",
      body: { model: "gpt-5.6", tools: [{ type: "web_search" }], input: [] },
    },
    {
      provider: "gemini",
      path: "/v1beta/models/gemini-3.8-flash:streamGenerateContent",
      host: "generativelanguage.googleapis.com",
      auth: "x-goog-api-key",
      clientAuth: "x-goog-api-key",
      body: { tools: [{ googleSearch: {} }], contents: [] },
    },
    {
      provider: "xai",
      path: "/v1/responses",
      host: "api.x.ai",
      auth: "authorization",
      body: { model: "grok-4.7", tools: [{ type: "web_search" }, { type: "x_search" }] },
    },
  ];
  for (const { provider, path, host, auth, clientAuth, body } of examples) {
    const upstreamKey = `upstream-test-${provider}`;
    const id = await addConnection(provider, upstreamKey);
    const router = await scopedKey([id]);
    const raw = JSON.stringify(body, null, 2);
    const sse = 'event: custom\ndata: { "new_field": [1, 2, 3] }\n\n';
    const inbound = request(`/${provider}${path}?alt=sse&key=caller-value`, router.key, raw, {
      ...(clientAuth && { [clientAuth]: router.key, authorization: "" }),
      cookie: "dashboard=private",
      "x-forwarded-for": "192.0.2.1",
    });
    const output = await forwardNativeRequest(inbound, provider, path, async (url, init) => {
      assert.equal(String(url), `https://${host}${path}?alt=sse`);
      const headers = new Headers(init.headers);
      assert.equal(
        headers.get(auth),
        auth === "authorization" ? `Bearer ${upstreamKey}` : upstreamKey
      );
      assert.equal(headers.get("cookie"), null);
      assert.equal(headers.get("x-forwarded-for"), null);
      assert.equal(Buffer.from(init.body as Uint8Array).toString(), raw);
      assert.equal(init.redirect, "manual");
      return new Response(sse, {
        headers: {
          "content-type": "text/event-stream",
          "set-cookie": "provider=private",
          "x-request-id": "recorded-provider-id",
        },
      });
    });
    assert.equal(output.status, 200, await output.clone().text());
    assert.equal(await output.text(), sse);
    assert.equal(output.headers.get("set-cookie"), null);
    assert.equal(output.headers.get("x-request-id"), "recorded-provider-id");
  }
});

test("connector rules block private tools and reusable connector state without scanning function schemas", () => {
  assert.equal(
    containsNativeConnector({ tools: [{ type: "mcp", server_url: "https://example.invalid" }] }),
    true
  );
  assert.equal(containsNativeConnector({ mcp_servers: [] }), true);
  assert.equal(containsNativeConnector({ setup: { tools: [{ mcpServers: [{}] }] } }), true);
  assert.equal(
    containsNativeConnector({ response: { previous_response_id: "resp_previous" } }),
    true
  );
  assert.equal(containsNativeConnector({ session: { tools: [{ type: "file_search" }] } }), true);
  assert.equal(
    containsNativeConnector({ setup: { sessionResumption: { handle: "resume" } } }),
    true
  );
  assert.equal(
    containsNativeConnector({ setup: { sessionResumption: {}, tools: [{ googleSearch: {} }] } }),
    false
  );
  assert.equal(
    containsNativeConnector({
      tools: [{ type: "function", parameters: { properties: { conversation: {} } } }],
    }),
    false
  );
});

test("model-only, connection isolation, endpoint allowlists and budgets are enforced before sending", async () => {
  const selected = await addConnection("openai", "upstream-connector-test");
  const other = await addConnection("openai", "another-account");
  const router = await scopedKey([selected]);
  const unscoped = await scopedKey([]);
  const path = "/v1/responses";
  const raw = JSON.stringify({
    model: "example-model",
    tools: [{ type: "mcp", connector_id: "connector_gmail" }],
  });
  const neverSend = async () => assert.fail("request must not reach upstream");
  const invoke = (key = router.key, headers = {}) =>
    forwardNativeRequest(request("/openai" + path, key, raw, headers), "openai", path, neverSend);

  assert.equal((await invoke("made-up-key")).status, 401);
  assert.equal((await invoke(unscoped.key)).status, 403);
  assert.equal((await invoke(router.key, { "x-omniroute-connection": other })).status, 403);
  assert.equal((await invoke()).status, 403);
  const duplicate =
    '{"model":"example-model","tools":[{"type":"mcp"}],"tools":[{"type":"web_search"}]}';
  assert.equal(
    (
      await forwardNativeRequest(
        request("/openai" + path, router.key, duplicate),
        "openai",
        path,
        neverSend
      )
    ).status,
    400
  );
  await updateProviderConnection(selected, {
    providerSpecificData: { nativeRouting: true, includeConnectors: true },
  });
  const allowed = await forwardNativeRequest(
    request("/openai" + path, router.key, raw),
    "openai",
    path,
    async () => Response.json({ accepted: true })
  );
  assert.equal(allowed.status, 200);

  await updateApiKeyPermissions(router.id, { allowedEndpoints: ["images"] });
  assert.equal((await invoke()).status, 403);
  await updateApiKeyPermissions(router.id, { allowedEndpoints: [] });
  setBudget(router.id, { monthlyLimitUsd: 10 });
  assert.equal((await invoke()).status, 403);
});

test("forwards multipart images, Gemini video submission and polling, and xAI video status", async () => {
  const openai = await addConnection("openai", "media-openai");
  const gemini = await addConnection("gemini", "media-gemini");
  const xai = await addConnection("xai", "media-xai");
  const key = await scopedKey([openai, gemini, xai]);
  const multipart =
    '--sample-boundary\r\nContent-Disposition: form-data; name="model"\r\n\r\ngpt-image-2\r\n--sample-boundary\r\nContent-Disposition: form-data; name="image"; filename="test.png"\r\nContent-Type: image/png\r\n\r\nmock-png\r\n--sample-boundary--\r\n';
  const edit = request("/openai/v1/images/edits", key.key, multipart, {
    "content-type": "multipart/form-data; boundary=sample-boundary",
  });
  const image = await forwardNativeRequest(
    edit,
    "openai",
    "/v1/images/edits",
    async (_url, init) => {
      assert.equal(Buffer.from(init.body as Uint8Array).toString(), multipart);
      return Response.json({ data: [{ b64_json: "dGVzdA==" }] });
    }
  );
  assert.equal(image.status, 200);

  for (const [provider, path, body] of [
    ["gemini", "/v1beta/models/veo-3:predictLongRunning", '{ "instances": [] }'],
    ["gemini", "/v1beta/models/veo-3/operations/op123", undefined],
    ["gemini", "/v1beta/interactions", '{"model":"gemini-omni-1.2-flash","input":"a sunset"}'],
    ["gemini", "/v1beta/interactions/v1_example", undefined],
    ["gemini", "/v1beta/models/gemini-3.1-flash-image:generateContent", '{"contents":[]}'],
    ["xai", "/v1/videos/generations", '{"model":"grok-imagine-video","prompt":"a sunset"}'],
    ["xai", "/v1/videos/job123", undefined],
  ] as const) {
    const response = await forwardNativeRequest(
      request(`/${provider}${path}`, key.key, body),
      provider,
      path,
      async (url, init) => {
        assert.equal(new URL(String(url)).pathname, path);
        assert.equal(init.method, body ? "POST" : "GET");
        return Response.json({ done: true, response: { native: true } });
      }
    );
    assert.equal(response.status, 200, await response.clone().text());
    assert.deepEqual(await response.json(), { done: true, response: { native: true } });
  }
  const file = "/v1beta/files/example:download";
  const media = await forwardNativeRequest(
    request(`/gemini${file}?alt=media`, key.key),
    "gemini",
    file,
    async (url, init) => {
      const headers = new Headers(init.headers);
      if (new URL(String(url)).host === "generativelanguage.googleapis.com") {
        assert.equal(headers.get("x-goog-api-key"), "media-gemini");
        return Response.redirect("https://storage.googleapis.com/generated/example");
      }
      assert.equal(String(url), "https://storage.googleapis.com/generated/example");
      assert.equal(headers.get("x-goog-api-key"), null);
      return new Response(new Uint8Array([0, 1, 2]), { headers: { "content-type": "video/mp4" } });
    }
  );
  assert.equal(media.status, 200);
  assert.equal(media.headers.get("content-type"), "video/mp4");
  assert.deepEqual(new Uint8Array(await media.arrayBuffer()), new Uint8Array([0, 1, 2]));
  let untrustedRequests = 0;
  const refused = await forwardNativeRequest(
    request(`/gemini${file}?alt=media`, key.key),
    "gemini",
    file,
    async () => {
      untrustedRequests++;
      return Response.redirect("https://example.invalid/generated/video.mp4");
    }
  );
  assert.equal(refused.status, 502);
  assert.equal(untrustedRequests, 1);
  assert.equal(containsNativeConnector({ previous_interaction_id: "v1_example" }), true);
  assert.equal(nativeHttpTarget("openai", "POST", "/v1/videos"), null);
  assert.equal(nativeHttpTarget("gemini", "GET", "/v1beta/models/.."), null);
});

test("Claude's model-only authorize option removes only the account connector scope", async () => {
  const params = Promise.resolve({ provider: "claude", action: "authorize" });
  const base = "http://localhost/api/oauth/claude/authorize";
  const original = await authorizeOAuth(new Request(base), { params });
  const modelsOnly = await authorizeOAuth(new Request(base + "?connectors=0"), { params });
  const { authUrl: originalUrl } = await original.json();
  const { authUrl: modelsOnlyUrl } = await modelsOnly.json();
  const scopes = new URL(originalUrl).searchParams.get("scope").split(" ");
  assert.ok(scopes.includes("user:mcp_servers"));
  assert.deepEqual(
    new URL(modelsOnlyUrl).searchParams.get("scope").split(" "),
    scopes.filter((scope) => scope !== "user:mcp_servers")
  );
});

test("native websocket relays binary and text frames, rejects connector events and keeps router credentials local", async () => {
  const upstream = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  await once(upstream, "listening");
  let upstreamEvents = 0;
  upstream.on("connection", (peer) => {
    peer.on("message", (frame, binary) => {
      upstreamEvents++;
      peer.send(frame, { binary });
    });
  });
  const addr = upstream.address();
  assert.ok(typeof addr !== "string");
  const proxy = createNativeRealtimeProxy({
    baseUrl: "http://127.0.0.1",
    secret: "local-test-secret",
    authorize: async (key, body) => {
      assert.equal(key, "router-client-key");
      assert.equal(body.provider, "gemini");
      return {
        apiKeyId: "id-1",
        headers: { "x-goog-api-key": "upstream-test-key" },
        includeConnectors: false,
      };
    },
    dial: (url, options) => {
      assert.equal(url.host, "generativelanguage.googleapis.com");
      assert.equal(url.search, "");
      assert.equal(options.headers["x-goog-api-key"], "upstream-test-key");
      assert.equal(options.perMessageDeflate, false);
      return new WebSocket(`ws://127.0.0.1:${addr.port}`);
    },
  });
  const gateway = createServer();
  gateway.on("upgrade", (req, socket, head) => void proxy.handleUpgrade(req, socket, head));
  gateway.listen(0, "127.0.0.1");
  await once(gateway, "listening");
  const gatewayAddress = gateway.address();
  assert.ok(typeof gatewayAddress !== "string");
  const client = new WebSocket(
    `ws://127.0.0.1:${gatewayAddress.port}/v1/live?key=router-client-key`
  );
  try {
    await once(client, "open");
    const textFrame = '{"setup":{"model":"models/example","tools":[{"googleSearch":{}}]}}';
    client.send(textFrame);
    const [text, textIsBinary] = await once(client, "message");
    assert.equal(text.toString(), textFrame);
    assert.equal(textIsBinary, false);
    const binaryFrame = Buffer.from('{"realtimeInput":{"audio":{"data":"AA=="}}}');
    client.send(binaryFrame);
    const [binary, isBinary] = await once(client, "message");
    assert.deepEqual(binary, binaryFrame);
    assert.equal(isBinary, true);
    client.send('{"setup":{"tools":[{"mcpServers":[{}]}]}}');
    const [code] = await once(client, "close");
    assert.equal(code, 1008);
    assert.equal(upstreamEvents, 2);
  } finally {
    client.terminate();
    for (const peer of upstream.clients) peer.terminate();
    await new Promise<void>((resolve) => upstream.close(() => resolve()));
    await new Promise<void>((resolve) => gateway.close(() => resolve()));
  }
});

test("realtime egress supports direct and HTTP CONNECT without treating edge relays as proxies", () => {
  assert.equal(nativeRealtimeProxyUrl(null), null);
  assert.match(nativeRealtimeProxyUrl("http://proxy.example.invalid:3128"), /^http:\/\/proxy/);
  assert.equal(nativeRealtimeProxyUrl("socks5://proxy.example.invalid:1080"), undefined);
  assert.equal(
    nativeRealtimeProxyUrl({ type: "vercel", host: "relay.example.invalid" }),
    undefined
  );
});
