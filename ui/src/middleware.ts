import { type NextRequest, NextResponse } from "next/server";

/**
 * This server starts processes and writes airlock's config, so only this machine may use it.
 * - Host must be a loopback name: blocks DNS rebinding (evil.example resolving to 127.0.0.1).
 * - Writes must come from the dashboard's own origin: blocks other sites posting to localhost.
 */
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

function hostname(host: string | null) {
  if (!host) return "";
  return host.startsWith("[") ? host.slice(0, host.indexOf("]") + 1) : host.split(":")[0]!;
}

export function middleware(req: NextRequest) {
  const host = req.headers.get("host");
  if (!LOOPBACK.has(hostname(host).toLowerCase())) {
    return new NextResponse("airlock dashboard: local access only", { status: 403 });
  }
  if (req.method !== "GET" && req.method !== "HEAD") {
    const origin = req.headers.get("origin");
    const site = req.headers.get("sec-fetch-site");
    if ((origin && new URL(origin).host !== host) || (site && site !== "same-origin" && site !== "none")) {
      return new NextResponse("airlock dashboard: cross-site request refused", { status: 403 });
    }
  }
  return NextResponse.next();
}

export const config = { matcher: "/:path*" };
