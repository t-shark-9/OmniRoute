import { visit } from "jsonc-parser";

const GEMINI_LIVE = "/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
const MODEL = "[A-Za-z0-9][A-Za-z0-9._-]{0,159}";
const ID = "[A-Za-z0-9_-]{1,200}";
const PROVIDERS = new Map([
  ["anthropic", { host: "api.anthropic.com", authHeader: "x-api-key" }],
  ["openai", { host: "api.openai.com", authHeader: "authorization", live: "/v1/realtime" }],
  [
    "gemini",
    { host: "generativelanguage.googleapis.com", authHeader: "x-goog-api-key", live: GEMINI_LIVE },
  ],
  ["xai", { host: "api.x.ai", authHeader: "authorization", live: "/v1/realtime" }],
]);

export function nativeProvider(provider) {
  return PROVIDERS.get(provider);
}

const modelCatalog = /^\/v1\/models(?:\/([A-Za-z0-9][A-Za-z0-9._:-]{0,199}))?$/;
const geminiCatalog = new RegExp(`^/v1(?:beta)?/models(?:/(${MODEL}))?$`);
const geminiAction = new RegExp(
  `^/v1(?:beta)?/models/(${MODEL}):(generateContent|streamGenerateContent|countTokens|predict|predictLongRunning)$`
);
const geminiOperation = new RegExp(`^/v1(?:beta)?/(?:models/${MODEL}/)?operations/${ID}$`);
const geminiDownload = new RegExp(`^/(?:download/)?v1(?:beta)?/files/${ID}(?::download)?$`);
const geminiInteraction = new RegExp(`^/v1beta/interactions/${ID}$`);
export const GEMINI_INTERACTIONS_PATH = "/v1beta/interactions";
export const isGeminiFilePath = (path) => geminiDownload.test(path);
const xaiVideoStatus = new RegExp(`^/v1/videos/${ID}$`);
const IMAGE_PATHS = new Set(["/v1/images/generations", "/v1/images/edits"]);
const XAI_VIDEO_PATHS = new Set([
  "/v1/videos/generations",
  "/v1/videos/edits",
  "/v1/videos/extensions",
]);

export function nativeHttpTarget(provider, method, path) {
  if (!PROVIDERS.has(provider)) return null;
  if (method === "GET") {
    const catalog = (provider === "gemini" ? geminiCatalog : modelCatalog).exec(path);
    if (catalog) return { category: "models", model: catalog[1] };
    if (
      provider === "gemini" &&
      (geminiOperation.test(path) || geminiInteraction.test(path) || isGeminiFilePath(path))
    ) {
      return { category: "video" };
    }
    if (provider === "xai" && xaiVideoStatus.test(path)) return { category: "video" };
    return null;
  }
  if (method !== "POST") return null;
  if (provider === "gemini") {
    if (path === GEMINI_INTERACTIONS_PATH) return { category: "video" };
    const action = geminiAction.exec(path);
    if (!action) return null;
    const [, model, operation] = action;
    const isImage =
      operation === "predict" || (operation !== "countTokens" && /-image(?:-|$)/.test(model));
    const category = operation === "predictLongRunning" ? "video" : isImage ? "images" : "chat";
    return { category, model };
  }
  if (provider === "anthropic") {
    return path === "/v1/messages" || path === "/v1/messages/count_tokens"
      ? { category: "chat" }
      : null;
  }
  if (path === "/v1/responses" || path === "/v1/chat/completions") return { category: "chat" };
  if (IMAGE_PATHS.has(path)) return { category: "images" };
  if (provider === "xai" && XAI_VIDEO_PATHS.has(path)) return { category: "video" };
  return null;
}

export function nativeLiveTarget(path) {
  if (path === GEMINI_LIVE || path === "/v1/live") return "gemini";
  for (const [provider, config] of PROVIDERS) {
    if (
      config.live &&
      (path === `/v1/native/${provider}${config.live}` ||
        path === `/api/v1/native/${provider}${config.live}`)
    )
      return provider;
  }
  return null;
}

const CONNECTOR_TYPES = /^(?:mcp(?:_|$)|file_search$|collections_search$|enterprise_web_search$)/i;
const CONNECTOR_FIELDS = new Set([
  "mcpservers",
  "mcpserver",
  "mcpserverids",
  "connectorid",
  "connectorids",
  "filesearch",
  "collectionsearch",
  "collectionssearch",
  "enterprisewebsearch",
  "retrieval",
  "cachedcontent",
  "previousresponseid",
  "previousinteractionid",
  "conversation",
]);
const TOOL_CONTAINERS = new Set([
  "tools",
  "toolchoice",
  "allowedtools",
  "setup",
  "session",
  "response",
  "input",
  "item",
]);

export function containsNativeConnector(body) {
  const pending = [body];
  while (pending.length) {
    const value = pending.pop();
    if (!value || typeof value !== "object") continue;
    if (Array.isArray(value)) {
      for (const item of value) pending.push(item);
      continue;
    }
    if (typeof value.type === "string" && CONNECTOR_TYPES.test(value.type)) return true;
    for (const [key, entry] of Object.entries(value)) {
      if (entry == null) continue;
      const normalized = key.replaceAll("_", "").toLowerCase();
      if (CONNECTOR_FIELDS.has(normalized)) return true;
      if (normalized === "sessionresumption" && typeof entry === "object" && entry.handle)
        return true;
      if (TOOL_CONTAINERS.has(normalized)) pending.push(entry);
    }
  }
  return false;
}

// The gateway and vendor must inspect the same fields. Duplicate keys could
// otherwise present different models or tools to parsers with different rules.
export function parseNativeJson(bytes) {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const stack = [];
  visit(
    text,
    {
      onObjectBegin() {
        stack.push(new Set());
      },
      onObjectEnd() {
        stack.pop();
      },
      onObjectProperty(name) {
        const fields = stack.at(-1);
        if (fields.has(name)) throw new SyntaxError("Ambiguous native JSON field");
        fields.add(name);
      },
      onError() {
        throw new SyntaxError("Invalid native JSON");
      },
    },
    { disallowComments: true }
  );
  return JSON.parse(text);
}
