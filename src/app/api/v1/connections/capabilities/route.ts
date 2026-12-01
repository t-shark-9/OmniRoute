import { getProviderConnections } from "@/lib/db/providers";
import {
  getExclusiveLeaseConnectionIds,
  isModelAllowedForKey,
  validateApiKey,
} from "@/lib/db/apiKeys";
import { enforceApiKeyPolicy } from "@/shared/utils/apiKeyPolicy";
import { hasApiKeyModelRestrictions } from "@/shared/utils/resolvedModelAccess";
import { resolveKeyConnectionScope } from "@/sse/services/keyConnectionScope";
import { isCodexPoolPlanIneligibleForModel } from "@/sse/services/auth";
import { getImageProvider } from "@omniroute/open-sse/config/imageRegistry.ts";
import { getVideoProvider } from "@omniroute/open-sse/config/videoRegistry.ts";
import {
  getSpeechProvider,
  getTranscriptionProvider,
} from "@omniroute/open-sse/config/audioRegistry.ts";
import { errorResponse } from "@omniroute/open-sse/utils/error.ts";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type Capability = {
  kind: string;
  path: string;
  category: string;
  protocol: string;
  tool?: string;
  models?: string[];
};

function signedInCapabilities(provider: string): Capability[] {
  const routes: Capability[] = [];
  if (provider === "codex") {
    routes.push(
      { kind: "chat", path: "/v1/responses", category: "chat", protocol: "openai-responses" },
      {
        kind: "search",
        path: "/v1/responses",
        category: "chat",
        protocol: "openai-responses",
        tool: "web_search",
      },
      {
        kind: "images",
        path: "/v1/responses",
        category: "chat",
        protocol: "openai-responses",
        tool: "image_generation",
      }
    );
  }
  if (provider === "claude") {
    routes.push(
      { kind: "chat", path: "/v1/messages", category: "chat", protocol: "anthropic-messages" },
      {
        kind: "search",
        path: "/v1/messages",
        category: "chat",
        protocol: "anthropic-messages",
        tool: "web_search_20260209",
      }
    );
  }

  const image = getImageProvider(provider);
  const video = getVideoProvider(provider);
  const speech = getSpeechProvider(provider);
  const transcription = getTranscriptionProvider(provider);
  const media: Array<
    [string, string, string, { authType: string; models: { id: string }[] } | null]
  > = [
    ["images", "/v1/images/generations", "images", image],
    ["video", "/v1/videos/generations", "video", video?.unsupported ? null : video],
    ["speech", "/v1/audio/speech", "audio", speech],
    ["transcription", "/v1/audio/transcriptions", "audio", transcription],
  ];
  for (const [kind, path, category, entry] of media) {
    if (entry?.authType === "oauth" && entry.models.length) {
      routes.push({
        kind,
        path,
        category,
        protocol: "omniroute-media",
        models: entry.models.map(({ id }) => `${provider}/${id}`),
      });
    }
  }
  return routes;
}

export async function GET(request: Request) {
  const key = request.headers.get("authorization")?.match(/^Bearer[ \t]+(\S+)$/i)?.[1];
  if (!key || !(await validateApiKey(key)))
    return errorResponse(401, "A valid OmniRoute API key is required");
  const policy = await enforceApiKeyPolicy(request, null);
  if (policy.rejection) return policy.rejection;
  const metadata = policy.apiKeyInfo;
  if (!metadata?.allowedConnections?.length) {
    return errorResponse(
      403,
      "Connection capabilities require a connection-scoped OmniRoute API key"
    );
  }

  const scope = await resolveKeyConnectionScope(metadata, request);
  if (scope.rejection) return scope.rejection;
  const reserved = await getExclusiveLeaseConnectionIds();
  const connections = await getProviderConnections(
    { authType: "oauth", isActive: true },
    undefined,
    undefined,
    ["id", "provider", "test_status"]
  );
  const data = [];
  for (const connection of connections) {
    const id = String(connection.id);
    if (!scope.allowedConnections?.includes(id) || reserved.has(id)) continue;
    if (
      ["expired", "banned", "credits_exhausted", "unavailable"].includes(
        String(connection.testStatus)
      )
    )
      continue;
    const provider = String(connection.provider);
    const capabilities = [];
    const codexImagesIneligible =
      provider === "codex" && (await isCodexPoolPlanIneligibleForModel("gpt-image-2", [id]));
    for (const { category, ...route } of signedInCapabilities(provider)) {
      if (codexImagesIneligible && route.kind === "images") continue;
      if (metadata.allowedEndpoints?.length && !metadata.allowedEndpoints.includes(category))
        continue;
      if (route.models && hasApiKeyModelRestrictions(metadata)) {
        const models = [];
        for (const model of route.models) {
          if (await isModelAllowedForKey(key, model)) models.push(model);
        }
        if (!models.length) continue;
        capabilities.push({ ...route, models });
      } else {
        capabilities.push(route);
      }
    }
    if (!capabilities.length) continue;
    data.push({ id, provider, capabilities });
  }
  return Response.json({ object: "list", data }, { headers: { "cache-control": "no-store" } });
}
