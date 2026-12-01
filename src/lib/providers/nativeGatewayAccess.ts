import { getBudget } from "@/domain/costRules";
import { getExclusiveLeaseConnectionIds, validateApiKey } from "@/lib/db/apiKeys";
import { getKeyQuotaLimits } from "@/lib/db/keyQuota";
import { getProviderConnections } from "@/lib/db/providers";
import { resolveProxyForConnection } from "@/lib/db/settings";
import { getActiveBillingTeamForApiKey } from "@/lib/db/teams";
import { listTokenLimits } from "@/lib/db/tokenLimits";
import { enforceApiKeyPolicy, type ApiKeyMetadata } from "@/shared/utils/apiKeyPolicy";
import { hasApiKeyModelRestrictions } from "@/shared/utils/resolvedModelAccess";
import { resolveKeyConnectionScope } from "@/sse/services/keyConnectionScope";
import { isExclusiveLeaseManagedKey } from "@/sse/services/leaseContext";
import { proxyConfigToUrl } from "@omniroute/open-sse/utils/proxyDispatcher.ts";

import { nativeProvider } from "../../../scripts/dev/native-provider-wire.mjs";

type GatewayAccess =
  | { ok: false; rejection: Response }
  | {
      ok: true;
      apiKeyId: string;
      upstreamKey: string;
      includeConnectors: boolean;
      proxy: Awaited<ReturnType<typeof resolveProxyForConnection>>;
    };

export function nativeError(provider: string, status: number, message: string): Response {
  const type =
    status === 401
      ? "authentication_error"
      : status === 403
        ? "permission_error"
        : status >= 500
          ? "api_error"
          : "invalid_request_error";
  const error = provider === "gemini" ? { code: status, message } : { type, message };
  return Response.json(provider === "anthropic" ? { type: "error", error } : { error }, {
    status,
    headers: { "cache-control": "no-store" },
  });
}

function hasMeteredLimits(key: ApiKeyMetadata): boolean {
  const budget = getBudget(key.id);
  const quota = getKeyQuotaLimits(key.id);
  return (
    key.usageLimitEnabled === true ||
    Number(key.budget) > 0 ||
    Boolean(budget && (budget.dailyLimitUsd || budget.weeklyLimitUsd || budget.monthlyLimitUsd)) ||
    Boolean(quota.tpmLimit || quota.rpmLimit || quota.monthlyAmountUsd) ||
    Boolean(getActiveBillingTeamForApiKey(key.id)) ||
    listTokenLimits(key.id).some((limit) => limit.enabled)
  );
}

export async function authenticateNativeGateway(headers: Headers): Promise<string | null> {
  const bearer = headers.get("authorization")?.match(/^Bearer[ \t]+(\S+)$/i)?.[1];
  const key = bearer || headers.get("x-api-key") || headers.get("x-goog-api-key");
  return key && (await validateApiKey(key)) ? key : null;
}

export async function nativeGatewayAccess(
  apiKey: string | null,
  provider: string,
  category: string,
  model?: string,
  connection?: string | null
): Promise<GatewayAccess> {
  const fail = (status: number, message: string): GatewayAccess => ({
    ok: false,
    rejection: nativeError(provider, status, message),
  });
  if (!apiKey) {
    return fail(401, "A valid OmniRoute API key is required");
  }
  // Run the existing key policy with only the authenticated identity. Inbound
  // headers must not become trusted internal routing or self-loop directives.
  const policyPath =
    provider === "anthropic" && category === "chat" ? "/v1/messages" : "/v1/native";
  const policyRequest = new Request(new URL(policyPath, "http://localhost"), {
    headers: { Authorization: `Bearer ${apiKey}` },
  });
  const policy = await enforceApiKeyPolicy(policyRequest, model ? `${provider}/${model}` : null, {
    directModelDispatch: true,
  });
  if (policy.rejection) return { ok: false, rejection: policy.rejection };
  const key = policy.apiKeyInfo;
  if (!key?.allowedConnections?.length) {
    return fail(403, "Native forwarding requires a connection-scoped OmniRoute API key");
  }
  if (key.allowedEndpoints?.length && !key.allowedEndpoints.includes(category)) {
    return fail(403, "This endpoint is unavailable to the API key");
  }
  // The byte relay has no local cost or token accounting. A metered key must
  // go through the ordinary router so its configured limits remain effective.
  if (
    key.forcedModel ||
    key.disableNonPublicModels ||
    key.allowedQuotas?.length ||
    (category === "audio" && (key.maxSessions || key.accessSchedule?.enabled)) ||
    isExclusiveLeaseManagedKey(key) ||
    hasMeteredLimits(key) ||
    (!model && hasApiKeyModelRestrictions(key))
  ) {
    return fail(403, "This API key's routing or usage restrictions require the standard endpoints");
  }
  const scope = await resolveKeyConnectionScope(key);
  if (scope.rejection) return { ok: false, rejection: scope.rejection };
  const reserved = await getExclusiveLeaseConnectionIds();
  const candidates = (
    await getProviderConnections({ provider, isActive: true, authType: "apikey" })
  ).filter((row) => {
    const id = String(row.id);
    if (!scope.allowedConnections?.includes(id) || reserved.has(id)) return false;
    if (connection && id !== connection) return false;
    const config = row.providerSpecificData as Record<string, unknown> | null;
    return (
      config?.nativeRouting === true &&
      !config.baseUrl &&
      Boolean(row.apiKey) &&
      !["expired", "banned", "credits_exhausted", "unavailable"].includes(String(row.testStatus)) &&
      !(new Date(String(row.rateLimitedUntil)).getTime() > Date.now())
    );
  });
  if (candidates.length !== 1) {
    return fail(
      candidates.length ? 400 : 403,
      candidates.length
        ? "Select one eligible provider connection with x-omniroute-connection"
        : "No enabled native API connection is available to this key"
    );
  }
  const selected = candidates[0];
  const config = selected.providerSpecificData as Record<string, unknown>;
  return {
    ok: true,
    apiKeyId: key.id,
    upstreamKey: String(selected.apiKey),
    includeConnectors: config.includeConnectors === true,
    proxy: await resolveProxyForConnection(String(selected.id), key.id, provider),
  };
}

export function nativeUpstreamHeaders(provider: string, key: string, client: Headers): Headers {
  const headers = new Headers();
  for (const name of [
    "accept",
    "content-type",
    "range",
    "anthropic-version",
    "anthropic-beta",
    "openai-beta",
    "idempotency-key",
  ]) {
    const value = client.get(name);
    if (value) headers.set(name, value);
  }
  const { authHeader } = nativeProvider(provider);
  headers.set(authHeader, authHeader === "authorization" ? `Bearer ${key}` : key);
  if (provider === "anthropic" && !headers.has("anthropic-version")) {
    headers.set("anthropic-version", "2023-06-01");
  }
  return headers;
}

/** null means direct. undefined means the configured egress cannot carry WebSockets. */
export function nativeRealtimeProxyUrl(
  proxy: Awaited<ReturnType<typeof resolveProxyForConnection>>["proxy"]
): string | null | undefined {
  if (!proxy) return null;
  if (typeof proxy !== "string" && !["http", "https"].includes(String(proxy.type ?? "http"))) {
    return undefined;
  }
  try {
    const url = proxyConfigToUrl(proxy);
    return url && /^https?:\/\//i.test(url) ? url : undefined;
  } catch {
    return undefined;
  }
}
