import { handleMcp } from './functions/api/mcp'
import { handleProxy, type ProxyEnv } from './functions/api/proxy'
import type { McpEnv } from './functions/mcp/types'

export interface Env extends ProxyEnv, McpEnv {
  AUTH_USER?: string
  AUTH_PASSWORD?: string
  ASSETS: {
    fetch: (request: Request) => Promise<Response>
  }
}

const STATIC_ASSET_PREFIXES = ['/img/', '/thumbs/', '/data/', '/assets/']

function isStaticAssetPath(pathname: string): boolean {
  if (pathname === '/index.html') {
    return false
  }
  if (STATIC_ASSET_PREFIXES.some((prefix) => pathname.startsWith(prefix))) {
    return true
  }
  const lastSegment = pathname.slice(pathname.lastIndexOf('/') + 1)
  return lastSegment.includes('.')
}

function notFoundResponse(method: string): Response {
  return new Response(method === 'HEAD' ? null : 'Not Found', {
    status: 404,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  })
}


// --- Basic auth guard (added in fork: private deployment) ---
// Credentials come from Worker secrets AUTH_USER / AUTH_PASSWORD.
// Anti-brute-force: per-IP failure counter in Cache API; after 10 failures
// within 10 minutes the IP gets 429 for the rest of the window, and every
// failed attempt is delayed ~1s.
const AUTH_MAX_FAILURES = 10
const AUTH_WINDOW_SECONDS = 600

function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder()
  const ba = enc.encode(a)
  const bb = enc.encode(b)
  let diff = ba.length ^ bb.length
  const len = Math.max(ba.length, bb.length)
  for (let i = 0; i < len; i++) {
    diff |= (ba[i % ba.length] || 0) ^ (bb[i % bb.length] || 0)
  }
  return diff === 0
}

async function authFailureCount(ip: string): Promise<number> {
  try {
    const cache = caches.default
    const res = await cache.match(new Request(`https://auth-guard.invalid/${ip}`))
    if (!res) return 0
    return parseInt(await res.text(), 10) || 0
  } catch {
    return 0
  }
}

async function recordAuthFailure(ip: string, count: number): Promise<void> {
  try {
    const cache = caches.default
    await cache.put(
      new Request(`https://auth-guard.invalid/${ip}`),
      new Response(String(count), {
        headers: { 'Cache-Control': `public, max-age=${AUTH_WINDOW_SECONDS}` },
      }),
    )
  } catch {
    // best effort only
  }
}

async function checkAuth(request: Request, env: Env): Promise<Response | null> {
  if (!env.AUTH_PASSWORD) return null // not configured: open (setup phase)
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown'
  const failures = await authFailureCount(ip)
  if (failures >= AUTH_MAX_FAILURES) {
    return new Response('Too many failed attempts. Try again later.', {
      status: 429,
      headers: { 'Retry-After': String(AUTH_WINDOW_SECONDS), 'Cache-Control': 'no-store' },
    })
  }
  const header = request.headers.get('Authorization') || ''
  let ok = false
  if (header.startsWith('Basic ')) {
    try {
      const decoded = atob(header.slice(6))
      const sep = decoded.indexOf(':')
      const user = decoded.slice(0, sep)
      const pass = decoded.slice(sep + 1)
      ok =
        timingSafeEqual(user, env.AUTH_USER || 'lfmeng') &&
        timingSafeEqual(pass, env.AUTH_PASSWORD)
    } catch {
      ok = false
    }
  }
  if (ok) return null
  if (header) {
    await recordAuthFailure(ip, failures + 1)
    await new Promise((r) => setTimeout(r, 1000))
  }
  return new Response('Authentication required', {
    status: 401,
    headers: {
      'WWW-Authenticate': 'Basic realm="ai-pose-gallery", charset="UTF-8"',
      'Cache-Control': 'no-store',
    },
  })
}
// --- end auth guard ---

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const authResponse = await checkAuth(request, env)
    if (authResponse) return authResponse
    const url = new URL(request.url)

    // Handle Streamable HTTP MCP server at /mcp and /api/mcp
    if (url.pathname === '/mcp' || url.pathname === '/api/mcp') {
      return handleMcp({ request, env })
    }

    // Handle /api/proxy CORS forwarding for DashScope (Qwen) & Volcengine Ark (Doubao)
    if (url.pathname === '/api/proxy') {
      if (request.method === 'POST' || request.method === 'GET') {
        return handleProxy({ request, env })
      }
      return new Response(JSON.stringify({ error: { message: 'Method Not Allowed' } }), {
        status: 405,
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
      })
    }

    // Unknown /api/* endpoints should return 404 instead of SPA index.html
    if (url.pathname.startsWith('/api/')) {
      return notFoundResponse(request.method)
    }

    // In production, existing static files (/img/*, /thumbs/*, /data/*, /assets/*, /, etc.)
    // are served directly by Cloudflare Static Assets at zero Worker invocations because
    // not_found_handling = "none" and those paths are NOT in run_worker_first.
    // Only missing static files fall through here — return 404 no-store instead of SPA HTML (#74).
    if (isStaticAssetPath(url.pathname)) {
      const assetRes = await env.ASSETS.fetch(request)
      const contentType = assetRes.headers.get('content-type')?.toLowerCase() || ''
      if (assetRes.status === 404 || (assetRes.status === 200 && contentType.includes('text/html'))) {
        return notFoundResponse(request.method)
      }
      return assetRes
    }

    // Fallback to static assets first; for missing SPA routes (e.g. /poses, /character-studio)
    // serve the SPA shell on GET/HEAD so client-side routing works with not_found_handling = "none".
    // Fetch '/' first because Cloudflare's default html_handling ("auto-trailing-slash") serves
    // /dist/index.html with 200 at '/' while redirecting '/index.html' with 307 -> '/'.
    const assetRes = await env.ASSETS.fetch(request)
    if (assetRes.status !== 404) {
      return assetRes
    }
    if (request.method === 'GET' || request.method === 'HEAD') {
      const rootRes = await env.ASSETS.fetch(
        new Request(new URL('/', request.url), {
          method: request.method,
          headers: request.headers,
        }),
      )
      if (rootRes.status !== 404) {
        return rootRes
      }
      return env.ASSETS.fetch(
        new Request(new URL('/index.html', request.url), {
          method: request.method,
          headers: request.headers,
        }),
      )
    }
    return notFoundResponse(request.method)
  },
}
