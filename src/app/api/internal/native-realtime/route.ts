import { z } from "zod";

import {
  authenticateNativeGateway,
  nativeError,
  nativeGatewayAccess,
  nativeUpstreamHeaders,
} from "@/lib/providers/nativeGatewayAccess";
import { readSubjectFromHeaders } from "@/server/authz/assertAuth";
import { buildHandshakeOriginRequest, isWebSocketOriginAllowed } from "@/server/origin/wsOrigin";
import { timingSafeCompare } from "@/shared/utils/timingSafeCompare";
import { proxyConfigToUrl } from "@omniroute/open-sse/utils/proxyDispatcher.ts";

export const runtime = "nodejs";

const handshakeSchema = z.object({
  provider: z.enum(["openai", "gemini", "xai"]),
  // Several providers select the model in session events. Live takes the
  // model-unrestricted key path even if a model appears in the query.
  connection: z
    .string()
    .regex(/^[\w-]{1,200}$/)
    .optional(),
  origin: z.string().max(2048).nullable(),
  handshake: z.record(z.string(), z.string().max(4096)),
});

export async function POST(request: Request) {
  const subject = readSubjectFromHeaders(request.headers);
  const secret = process.env.OMNIROUTE_NATIVE_WS_SECRET;
  if (
    subject.kind !== "management_key" ||
    subject.id !== "native-ws-bridge" ||
    !secret ||
    !timingSafeCompare(request.headers.get("x-omniroute-native-ws-secret"), secret)
  ) {
    return nativeError("", 404, "Not found");
  }

  try {
    const parsed = handshakeSchema.safeParse(await request.json());
    if (!parsed.success) return nativeError("", 400, "Invalid native WebSocket handshake");
    const { provider, connection, origin, handshake } = parsed.data;
    if (!isWebSocketOriginAllowed(buildHandshakeOriginRequest(handshake, origin))) {
      return nativeError(provider, 403, "WebSocket origin denied");
    }
    const access = await nativeGatewayAccess(
      await authenticateNativeGateway(request.headers),
      provider,
      "audio",
      undefined,
      connection
    );
    if (access.ok === false) return access.rejection;
    const proxy = access.proxy.proxy;
    const proxyUrl = proxy && proxyConfigToUrl(proxy);
    if (proxy && (!proxyUrl || !["http", "https"].includes(String(proxy.type ?? "http")))) {
      return nativeError(
        provider,
        503,
        "This WebSocket provider connection requires a direct or HTTP CONNECT route"
      );
    }
    const upstreamHeaders = nativeUpstreamHeaders(provider, access.upstreamKey, new Headers());
    return Response.json(
      {
        headers: Object.fromEntries(upstreamHeaders),
        apiKeyId: access.apiKeyId,
        includeConnectors: access.includeConnectors,
        proxyUrl,
      },
      { headers: { "cache-control": "no-store" } }
    );
  } catch {
    return nativeError("", 503, "Native WebSocket authorization is unavailable");
  }
}
