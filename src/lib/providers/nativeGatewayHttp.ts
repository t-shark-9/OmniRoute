import { z } from "zod";

import { createInjectionGuard } from "@/middleware/promptInjectionGuard";
import { MAX_BODY_BYTES_LLM_API } from "@/shared/middleware/bodySizeGuard";
import { proxyFetch, runWithProxyContextOrDirect } from "@omniroute/open-sse/utils/proxyFetch.ts";
import {
  PROXY_FETCH_NO_REPLAY,
  type FetchWithDispatcherOptions,
} from "@omniroute/open-sse/utils/proxyFetchTransportSupport.ts";

import {
  containsNativeConnector,
  GEMINI_INTERACTIONS_PATH,
  isGeminiFilePath,
  nativeHttpTarget,
  nativeProvider,
  parseNativeJson,
} from "../../../scripts/dev/native-provider-wire.mjs";
import {
  authenticateNativeGateway,
  nativeError,
  nativeGatewayAccess,
  nativeUpstreamHeaders,
} from "./nativeGatewayAccess";

const guard = createInjectionGuard();
const modelField = z
  .string()
  .regex(/^(?:models\/)?[a-zA-Z0-9][a-zA-Z0-9._:-]{0,199}$/)
  .optional();
const jsonBody = z.object({ model: modelField }).passthrough();
const queryFields = new Set([
  "alt",
  "pageSize",
  "pageToken",
  "limit",
  "before",
  "after",
  "order",
  "stream",
]);
const responseFields = [
  "content-type",
  "content-disposition",
  "content-range",
  "accept-ranges",
  "retry-after",
  "x-request-id",
  "request-id",
];

type RequestPayload = {
  bytes?: Uint8Array<ArrayBuffer>;
  model?: string;
  body?: Record<string, unknown>;
};

class NativePayloadError extends Error {
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message);
  }
}

async function parseNativePayload(
  request: Request,
  multipartAllowed: boolean
): Promise<RequestPayload> {
  if (request.method !== "POST") return {};
  const declaredLength = Number(request.headers.get("content-length"));
  if (declaredLength > MAX_BODY_BYTES_LLM_API)
    throw new NativePayloadError(413, "Request is too large");
  const encoding = request.headers.get("content-encoding");
  if (encoding && encoding !== "identity")
    throw new NativePayloadError(415, "Content encoding is unsupported");
  const type = request.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
  if (type !== "application/json" && !(multipartAllowed && type === "multipart/form-data")) {
    throw new NativePayloadError(415, "Expected JSON or a supported multipart image request");
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = request.body?.getReader();
  if (!reader) throw new NativePayloadError(400, "A request body is required");
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY_BYTES_LLM_API) {
        void reader.cancel().catch(() => {});
        throw new NativePayloadError(413, "Request is too large");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    if (type === "multipart/form-data") {
      const form = await new Response(bytes, { headers: request.headers }).formData();
      const models = form.getAll("model");
      if (models.length > 1) throw new Error("Ambiguous model");
      return { bytes, model: modelField.parse(models[0]) };
    }
    const body = jsonBody.parse(parseNativeJson(bytes));
    return { bytes, model: body.model?.replace(/^models\//, ""), body };
  } catch {
    throw new NativePayloadError(400, "Invalid provider request body or model");
  }
}

function providerResponse(response: Response): Response {
  const headers = new Headers({ "cache-control": "no-store" });
  for (const [name, value] of response.headers) {
    if (responseFields.includes(name) || /^(?:anthropic-|x-)ratelimit-/.test(name)) {
      headers.set(name, value);
    }
  }
  if (headers.get("content-type")?.startsWith("text/event-stream")) {
    headers.set("x-accel-buffering", "no");
  }
  return new Response(response.body, { status: response.status, headers });
}

async function sendNativeRequest(
  send: typeof proxyFetch,
  target: URL,
  init: FetchWithDispatcherOptions,
  allowFileRedirect: boolean
): Promise<Response> {
  let url = target;
  let headers = new Headers(init.headers);
  for (let redirects = 0; ; redirects++) {
    const response = await send(url, { ...init, headers });
    if (
      !allowFileRedirect ||
      redirects >= 3 ||
      ![301, 302, 303, 307, 308].includes(response.status)
    ) {
      return response;
    }
    const location = response.headers.get("location");
    if (!location) return response;
    const next = new URL(location, url);
    const sameProvider = next.origin === target.origin && isGeminiFilePath(next.pathname);
    const googleStorage =
      next.hostname === "storage.googleapis.com" ||
      next.hostname.endsWith(".storage.googleapis.com");
    if (
      next.protocol !== "https:" ||
      next.username ||
      next.password ||
      next.port ||
      (!sameProvider && !googleStorage)
    )
      return response;
    void response.body?.cancel().catch(() => {});
    url = next;
    headers = new Headers(init.headers);
    if (!sameProvider) headers.delete("x-goog-api-key");
  }
}

export async function forwardNativeRequest(
  request: Request,
  provider: string,
  path: string,
  send: typeof proxyFetch = proxyFetch
): Promise<Response> {
  const target = nativeHttpTarget(provider, request.method, path);
  const api = nativeProvider(provider);
  if (!target || !api) return nativeError(provider, 404, "Unsupported native provider endpoint");
  try {
    const apiKey = await authenticateNativeGateway(request.headers);
    if (!apiKey) return nativeError(provider, 401, "A valid OmniRoute API key is required");
    const payload = await parseNativePayload(request, path === "/v1/images/edits");
    if (
      provider === "gemini" &&
      path === GEMINI_INTERACTIONS_PATH &&
      (!payload.model?.startsWith("gemini-omni-") || payload.body?.agent != null)
    ) {
      return nativeError(provider, 400, "Gemini video interactions require a Gemini Omni model");
    }
    if (target.model && payload.model && target.model !== payload.model) {
      return nativeError(provider, 400, "The URL and body specify different models");
    }
    const access = await nativeGatewayAccess(
      apiKey,
      provider,
      target.category,
      target.model ?? payload.model,
      request.headers.get("x-omniroute-connection")
    );
    if (access.ok === false) return access.rejection;
    if (!access.includeConnectors && containsNativeConnector(payload.body)) {
      return nativeError(provider, 403, "Account connectors are disabled for this connection");
    }
    if (payload.body && guard(payload.body).blocked) {
      return nativeError(provider, 400, "Potential prompt injection detected");
    }

    const upstream = new URL(path, `https://${api.host}`);
    for (const [name, value] of new URL(request.url).searchParams) {
      if (queryFields.has(name)) upstream.searchParams.append(name, value);
    }
    const headers = nativeUpstreamHeaders(provider, access.upstreamKey, request.headers);
    const init: FetchWithDispatcherOptions = {
      method: request.method,
      headers,
      body: payload.bytes,
      redirect: "manual",
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(600_000)]),
      [PROXY_FETCH_NO_REPLAY]: true,
    };
    return await runWithProxyContextOrDirect(access.proxy.proxy, async () => {
      const response = await sendNativeRequest(
        send,
        upstream,
        init,
        provider === "gemini" && request.method === "GET" && isGeminiFilePath(path)
      );
      if (response.status === 401 || response.status === 403) {
        // Credential failures can contain fragments of the provider key.
        void response.body?.cancel().catch(() => {});
        return nativeError(
          provider,
          response.status,
          "The upstream provider refused this connection"
        );
      }
      if (response.status >= 300 && response.status < 400) {
        void response.body?.cancel().catch(() => {});
        return nativeError(provider, 502, "The upstream provider returned an unsupported redirect");
      }
      return providerResponse(response);
    });
  } catch (error) {
    if (error instanceof NativePayloadError)
      return nativeError(provider, error.status, error.message);
    return nativeError(provider, 502, "The native provider request could not be completed");
  }
}
