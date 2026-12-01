import { X509Certificate } from "node:crypto";
import http from "node:http";
import https from "node:https";

import { HttpsProxyAgent } from "https-proxy-agent";
import WebSocket, { WebSocketServer } from "ws";

import {
  containsNativeConnector,
  nativeLiveTarget,
  nativeProvider,
  parseNativeJson,
} from "./native-provider-wire.mjs";
import { getHandshakeOriginHeaders } from "./responses-ws-proxy.mjs";

const MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_SESSION_MS = 10 * 60_000;
const CONNECT_TIMEOUT_MS = 10_000;
const SESSION_LIMIT = 1;
const reasons = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  429: "Too Many Requests",
  502: "Bad Gateway",
  503: "Service Unavailable",
};

function refuse(socket, status) {
  if (!socket.destroyed) {
    socket.end(
      `HTTP/1.1 ${status} ${reasons[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`
    );
  }
}

function routerToken(headers, url, provider) {
  const bearer = headers.authorization?.match(/^Bearer[ \t]+(\S+)$/i)?.[1];
  if (bearer) return bearer;
  const header = headers["x-goog-api-key"] || headers["x-api-key"];
  if (typeof header === "string" && header) return header;
  if (provider === "gemini") return url.searchParams.get("key");
  // Native browser clients cannot set Authorization on the WebSocket request.
  for (const protocol of String(headers["sec-websocket-protocol"] || "").split(/\s*,\s*/)) {
    const key = protocol.match(
      /^(?:omniroute-api-key|openai-insecure-api-key)\.([A-Za-z0-9._-]+)$/
    )?.[1];
    if (key) return key;
  }
  return null;
}

function requestAuthorization(baseUrl, secret, token, body, tlsCert) {
  const target = new URL("/api/internal/native-realtime", baseUrl);
  const transport = target.protocol === "https:" ? https : http;
  const fingerprint = tlsCert && new X509Certificate(tlsCert).fingerprint256;
  const tls = fingerprint && {
    ca: tlsCert,
    allowPartialTrustChain: true,
    checkServerIdentity: (_hostname, certificate) =>
      certificate.fingerprint256 === fingerprint
        ? undefined
        : new Error("Untrusted loopback TLS certificate"),
  };
  return new Promise((resolve, reject) => {
    const request = transport.request(
      target,
      {
        method: "POST",
        // Pin the listener's certificate when it terminates TLS itself. Its
        // configured DNS name may differ from the loopback address.
        ...(target.protocol === "https:" && tls),
        signal: AbortSignal.timeout(CONNECT_TIMEOUT_MS),
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
          "x-omniroute-native-ws-secret": secret,
        },
      },
      (response) => {
        if (response.statusCode !== 200) {
          response.resume();
          resolve({ status: response.statusCode });
          return;
        }
        const chunks = [];
        let size = 0;
        response.on("error", reject);
        response.on("data", (chunk) => {
          size += chunk.length;
          if (size > 16_384) response.destroy(new Error("Native authorization reply is too large"));
          else chunks.push(chunk);
        });
        response.on("end", () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString()));
          } catch (error) {
            reject(error);
          }
        });
      }
    );
    request.on("error", reject);
    request.end(JSON.stringify(body));
  });
}

function relayFrames(client, upstream, includeConnectors, release, agent) {
  let finished = false;
  const timeout = setTimeout(() => close(1000, "Session duration reached"), MAX_SESSION_MS);
  timeout.unref();

  function close(code, reason) {
    if (finished) return;
    finished = true;
    clearTimeout(timeout);
    if (client.readyState === WebSocket.OPEN) client.close(code, reason);
    if (upstream.readyState !== WebSocket.CLOSED) upstream.terminate();
    agent?.destroy();
    release();
  }

  function send(target, data, binary) {
    if (finished || target.readyState !== WebSocket.OPEN) return;
    if (target.bufferedAmount > MAX_MESSAGE_BYTES) return close(1013, "Relay buffer is full");
    target.send(data, { binary }, (error) => {
      if (error) close(1011, "Native realtime relay failed");
    });
  }

  client.on("message", (data, binary) => {
    if (!includeConnectors) {
      let event;
      try {
        event = parseNativeJson(data);
      } catch {
        return close(1007, "Expected a provider JSON event");
      }
      if (!event || typeof event !== "object" || Array.isArray(event)) {
        return close(1007, "Expected a provider JSON event");
      }
      if (containsNativeConnector(event)) return close(1008, "Account connectors are disabled");
    }
    send(upstream, data, binary);
  });
  upstream.on("message", (data, binary) => send(client, data, binary));
  client.on("error", () => close(1011, "Native realtime relay failed"));
  upstream.on("error", () => close(1011, "Native realtime relay failed"));
  client.once("close", () => close(1000));
  upstream.once("close", (code) =>
    close(code === 1000 ? 1000 : 1011, "Provider ended the session")
  );
}

export function createNativeRealtimeProxy({
  baseUrl,
  secret,
  tlsCert,
  authorize = (token, body) => requestAuthorization(baseUrl, secret, token, body, tlsCert),
  dial = (target, options) => new WebSocket(target, options),
}) {
  const openSessions = new Map();
  const server = new WebSocketServer({
    noServer: true,
    perMessageDeflate: false,
    maxPayload: MAX_MESSAGE_BYTES,
    handleProtocols: (protocols) => (protocols.has("realtime") ? "realtime" : false),
  });

  async function handleUpgrade(request, socket, head) {
    const url = new URL(request.url || "/", "http://localhost");
    const provider = nativeLiveTarget(url.pathname);
    if (!provider) return false;
    socket.on("error", () => socket.destroy());
    if (
      request.method !== "GET" ||
      request.headers.upgrade?.toLowerCase() !== "websocket" ||
      request.headers["sec-websocket-version"] !== "13" ||
      !/^[A-Za-z0-9+/]{22}==$/.test(request.headers["sec-websocket-key"] || "")
    ) {
      refuse(socket, 400);
      return true;
    }
    const token = routerToken(request.headers, url, provider);
    if (!secret || !token) {
      refuse(socket, 401);
      return true;
    }
    try {
      const connection =
        request.headers["x-omniroute-connection"] ||
        url.searchParams.get("connection") ||
        undefined;
      const access = await authorize(token, {
        provider,
        connection,
        origin: request.headers.origin ?? null,
        handshake: getHandshakeOriginHeaders(request),
      });
      if (socket.destroyed) return true;
      if (!access.apiKeyId) {
        refuse(socket, reasons[access.status] ? access.status : 503);
        return true;
      }
      const count = openSessions.get(access.apiKeyId) ?? 0;
      if (count >= SESSION_LIMIT) {
        refuse(socket, 429);
        return true;
      }

      const api = nativeProvider(provider);
      const target = new URL(api.live, `wss://${api.host}`);
      for (const parameter of ["model", "intent"]) {
        const value = url.searchParams.get(parameter);
        if (provider !== "gemini" && value) target.searchParams.set(parameter, value);
      }
      const agent = access.proxyUrl ? new HttpsProxyAgent(access.proxyUrl) : undefined;
      const headers = { ...access.headers };
      if (provider === "openai" && request.headers["openai-beta"]) {
        headers["openai-beta"] = request.headers["openai-beta"];
      }
      let upstream;
      try {
        upstream = dial(target, {
          headers,
          agent,
          followRedirects: false,
          perMessageDeflate: false,
          maxPayload: MAX_MESSAGE_BYTES,
          handshakeTimeout: CONNECT_TIMEOUT_MS,
        });
      } catch (error) {
        agent?.destroy();
        throw error;
      }
      openSessions.set(access.apiKeyId, count + 1);
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        openSessions.delete(access.apiKeyId);
      };
      const cancel = () => {
        if (upstream.readyState !== WebSocket.CLOSED) upstream.terminate();
        agent?.destroy();
        release();
      };
      socket.once("close", cancel);
      const fail = () => {
        cancel();
        socket.off("close", cancel);
        refuse(socket, 502);
      };
      upstream.once("error", fail);
      upstream.once("open", () => {
        upstream.off("error", fail);
        if (socket.destroyed) return cancel();
        try {
          server.handleUpgrade(request, socket, head, (client) => {
            socket.off("close", cancel);
            relayFrames(client, upstream, access.includeConnectors, release, agent);
          });
        } catch {
          cancel();
          refuse(socket, 400);
        }
      });
    } catch {
      refuse(socket, 503);
    }
    return true;
  }
  return { handleUpgrade };
}
