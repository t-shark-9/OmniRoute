import { forwardNativeRequest } from "@/lib/providers/nativeGatewayHttp";
import { CORS_HEADERS } from "@/shared/utils/cors";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type Context = { params: Promise<{ provider: string; path: string[] }> };

async function handle(request: Request, { params }: Context) {
  const { provider, path } = await params;
  return forwardNativeRequest(request, provider, "/" + path.join("/"));
}

export const GET = handle;
export const POST = handle;

export function OPTIONS() {
  const headers = new Headers(CORS_HEADERS);
  headers.set("access-control-allow-methods", "GET, POST, OPTIONS");
  headers.set(
    "access-control-allow-headers",
    headers.get("access-control-allow-headers") +
      ", x-goog-api-key, anthropic-beta, openai-beta, idempotency-key, range"
  );
  return new Response(null, { status: 204, headers });
}
