import {
  authenticateNativeGateway,
  nativeError,
  nativeGatewayAccess,
  nativeRealtimeProxyUrl,
} from "@/lib/providers/nativeGatewayAccess";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET(request: Request) {
  try {
    const access = await nativeGatewayAccess(
      await authenticateNativeGateway(request.headers),
      "gemini",
      "audio",
      undefined,
      request.headers.get("x-omniroute-connection")
    );
    if (access.ok === false) return access.rejection;
    const live =
      Boolean(process.env.OMNIROUTE_NATIVE_WS_SECRET) &&
      nativeRealtimeProxyUrl(access.proxy.proxy) !== undefined;
    return Response.json({ live }, { headers: { "cache-control": "no-store" } });
  } catch {
    return nativeError("gemini", 503, "Native Live status is unavailable");
  }
}
