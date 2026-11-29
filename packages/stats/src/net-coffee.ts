/**
 * The GPT and Claude IP checks from ip.net.coffee, shown inside the dashboard.
 * The site refuses to be framed, and its page calls `/api/...` on whatever host
 * served the document. This fetches the live page and passes its own assets and
 * check APIs through, so the check runs in the browser against that site.
 */

const ORIGIN = "https://ip.net.coffee";
const PASS_PREFIX = "/net-coffee/pass";
const MAX_POST_BYTES = 64 * 1024;

const HOOK = `<script>(function(){var p=${JSON.stringify(PASS_PREFIX)};function map(u){return typeof u==="string"&&u.charAt(0)==="/"&&u.charAt(1)!=="/"&&u.indexOf(p)!==0?p+u:u}var f=window.fetch;if(f)window.fetch=function(i,n){if(typeof i==="string")i=map(i);return f.call(this,i,n)};var o=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){var a=Array.prototype.slice.call(arguments);a[1]=map(String(u));return o.apply(this,a)}})();</script>`;

/** Upstream path on ip.net.coffee. Null for a path that could leave that site. */
export function netCoffeeUpstreamPath(pathname: string): string | null {
	if (!pathname.startsWith("/") || pathname.startsWith("//") || pathname.includes("..") || pathname.includes("\\")) {
		return null;
	}
	return pathname;
}

/** Point the document's own root paths at the local pass-through and install the fetch hook. */
export function rewriteNetCoffeeDocument(html: string): string {
	const attrs = html.replace(/(href|src)="\/(?!\/)/g, `$1="${PASS_PREFIX}/`);
	const local = attrs.replace(/https?:\/\/ip\.net\.coffee(?=\/|")/g, PASS_PREFIX);
	if (/<head[^>]*>/i.test(local)) return local.replace(/<head[^>]*>/i, match => match + HOOK);
	return HOOK + local;
}

/** Point root paths inside a stylesheet or script at the local pass-through. */
export function rewriteNetCoffeeAsset(source: string): string {
	return source
		.replace(/https?:\/\/ip\.net\.coffee(?=\/)/g, PASS_PREFIX)
		.replace(/(['"`])\/(?!\/|net-coffee\/pass)/g, `$1${PASS_PREFIX}/`)
		.replace(/url\(\s*\/(?!\/|net-coffee\/pass)/g, `url(${PASS_PREFIX}/`);
}

export async function netCoffeeResponse(request: Request): Promise<Response> {
	const url = new URL(request.url);
	if (request.method === "OPTIONS" && url.pathname.startsWith(`${PASS_PREFIX}/`)) {
		return new Response(null, { status: 204, headers: passHeaders() });
	}
	const upstreamPath = documentPath(url.pathname) ?? passPath(url.pathname);
	if (!upstreamPath || !netCoffeeUpstreamPath(upstreamPath)) {
		return new Response("Not found", { status: 404 });
	}
	const method = request.method;
	const posting = method === "POST";
	if (method !== "GET" && method !== "HEAD" && !posting) {
		return new Response("Method not allowed", { status: 405 });
	}
	const body = posting ? await request.arrayBuffer() : undefined;
	if (body && body.byteLength > MAX_POST_BYTES) return new Response("Body too large", { status: 413 });
	let upstream: Response;
	try {
		upstream = await fetch(ORIGIN + upstreamPath + url.search, {
			method,
			redirect: "follow",
			body,
			headers: posting ? { "content-type": "application/json" } : undefined,
			signal: AbortSignal.timeout(15_000),
		});
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return new Response(message, { status: 502 });
	}
	const type = upstream.headers.get("content-type") ?? "application/octet-stream";
	const headers = passHeaders();
	headers.set("content-type", type);
	if (method === "HEAD") return new Response(null, { status: upstream.status, headers });
	const text = await upstream.text();
	const rewritten = type.includes("html")
		? rewriteNetCoffeeDocument(text)
		: type.includes("javascript") || type.includes("ecmascript") || type.includes("css")
			? rewriteNetCoffeeAsset(text)
			: text;
	return new Response(rewritten, { status: upstream.status, headers });
}

function documentPath(pathname: string): string | null {
	if (pathname === "/net-coffee" || pathname === "/net-coffee/") return "/";
	return null;
}

function passPath(pathname: string): string | null {
	if (!pathname.startsWith(`${PASS_PREFIX}/`)) return null;
	return pathname.slice(PASS_PREFIX.length);
}

function passHeaders(): Headers {
	const headers = new Headers();
	headers.set("cache-control", "no-store");
	headers.set("access-control-allow-origin", "*");
	headers.set("access-control-allow-methods", "GET, HEAD, POST");
	headers.set("access-control-allow-headers", "content-type");
	return headers;
}
