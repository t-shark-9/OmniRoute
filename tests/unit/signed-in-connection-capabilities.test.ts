import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

const dataDir = mkdtempSync(join(tmpdir(), "omniroute-signed-in-capabilities-"));
const previousDataDir = process.env.DATA_DIR;
const previousKeySecret = process.env.API_KEY_SECRET;
process.env.DATA_DIR = dataDir;
process.env.API_KEY_SECRET = randomBytes(32).toString("hex");

const db = await import("../../src/lib/db/core.ts");
const { createProviderConnection } = await import("../../src/lib/db/providers.ts");
const { createApiKey, updateApiKeyPermissions } = await import("../../src/lib/db/apiKeys.ts");
const { resolveKeyConnectionScope } = await import("../../src/sse/services/keyConnectionScope.ts");
const { GET } = await import("../../src/app/api/v1/connections/capabilities/route.ts");
const { POST: generateImage } = await import("../../src/app/api/v1/images/generations/route.ts");

after(() => {
  db.resetDbInstance();
  rmSync(dataDir, { recursive: true, force: true });
  if (previousDataDir === undefined) delete process.env.DATA_DIR;
  else process.env.DATA_DIR = previousDataDir;
  if (previousKeySecret === undefined) delete process.env.API_KEY_SECRET;
  else process.env.API_KEY_SECRET = previousKeySecret;
});

function withPin(id: string) {
  return { headers: new Headers({ "x-omniroute-connection": id }) };
}

test("a request pin narrows an explicit grant and cannot create it", async () => {
  const grant = { allowedConnections: ["codex-id", "other-id"] };
  assert.deepEqual(
    (await resolveKeyConnectionScope(grant, withPin("codex-id"))).allowedConnections,
    ["codex-id"]
  );
  assert.deepEqual((await resolveKeyConnectionScope(grant)).allowedConnections, [
    "codex-id",
    "other-id",
  ]);
  assert.equal(
    (await resolveKeyConnectionScope(grant, withPin("unowned-id"))).rejection?.status,
    403
  );
  assert.equal((await resolveKeyConnectionScope(null, withPin("codex-id"))).rejection?.status, 403);
  assert.equal(
    (await resolveKeyConnectionScope(grant, withPin("codex-id, other-id"))).rejection?.status,
    400
  );
});

test("discovers Codex images on the existing OAuth connection, honors the grant and endpoint policy", async () => {
  const codex = await createProviderConnection({
    provider: "codex",
    name: "test-codex",
    authType: "oauth",
    isActive: true,
    accessToken: "mock-codex-token",
    providerSpecificData: { planType: "plus" },
  });
  const unrelated = await createProviderConnection({
    provider: "claude",
    name: "other-account",
    authType: "oauth",
    isActive: true,
    accessToken: "mock-unrelated-token",
  });
  const key = await createApiKey("fixture", "fixture-machine");
  await updateApiKeyPermissions(key.id, { allowedConnections: [String(codex.id)] });
  const request = new Request("https://gateway.invalid/v1/connections/capabilities", {
    headers: { authorization: `Bearer ${key.key}` },
  });
  const response = await GET(request);
  assert.equal(response.status, 200);
  const raw = await response.text();
  assert.ok(!raw.includes("mock-codex-token"));
  assert.ok(!raw.includes(String(unrelated.id)));
  const { data } = JSON.parse(raw);
  assert.equal(data.length, 1);
  assert.equal(data[0].id, codex.id);
  assert.ok(
    data[0].capabilities.some(
      (route: { path: string; tool?: string }) =>
        route.path === "/v1/responses" && route.tool === "image_generation"
    )
  );
  assert.ok(
    data[0].capabilities.every(
      (route: { kind: string }) => route.kind !== "video" && route.kind !== "live"
    )
  );
  assert.equal((await GET(new Request(request.url))).status, 401);

  const unrelatedImage = await generateImage(
    new Request("https://gateway.invalid/v1/images/generations", {
      method: "POST",
      headers: {
        authorization: `Bearer ${key.key}`,
        "content-type": "application/json",
        "x-omniroute-connection": String(unrelated.id),
      },
      body: JSON.stringify({ model: "codex/gpt-image-2", prompt: "Draw a circle" }),
    })
  );
  assert.equal(unrelatedImage.status, 403);
  assert.match(await unrelatedImage.text(), /Provider connection is unavailable to this key/);

  await updateApiKeyPermissions(key.id, { allowedEndpoints: ["images"] });
  const scoped = await (await GET(request)).json();
  assert.ok(
    scoped.data[0].capabilities.every(
      (route: { path: string }) => route.path === "/v1/images/generations"
    )
  );
});

test("lists the existing Grok Build video and speech routes for a Grok Build OAuth connection", async () => {
  const account = await createProviderConnection({
    provider: "grok-cli",
    name: "test-grok-build",
    authType: "oauth",
    isActive: true,
    accessToken: "mock-grok-token",
  });
  const key = await createApiKey("grok fixture", "fixture-machine");
  await updateApiKeyPermissions(key.id, { allowedConnections: [String(account.id)] });
  const response = await GET(
    new Request("https://gateway.invalid/v1/connections/capabilities", {
      headers: { authorization: `Bearer ${key.key}` },
    })
  );
  assert.equal(response.status, 200);
  const { data } = await response.json();
  assert.equal(data.length, 1);
  assert.ok(
    data[0].capabilities.some(
      (route: { path: string; models?: string[] }) =>
        route.path === "/v1/videos/generations" &&
        route.models?.includes("grok-cli/grok-imagine-video")
    )
  );
  assert.ok(
    data[0].capabilities.some((route: { path: string }) => route.path === "/v1/audio/speech")
  );
});
