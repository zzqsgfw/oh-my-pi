import { describe, expect, test } from "bun:test";
import { netCoffeeUpstreamPath, rewriteNetCoffeeAsset, rewriteNetCoffeeDocument } from "../src/net-coffee";

describe("net coffee pass-through", () => {
	test("forwards every page on the site and refuses a path that leaves it", () => {
		expect(netCoffeeUpstreamPath("/")).toBe("/");
		expect(netCoffeeUpstreamPath("/dns/")).toBe("/dns/");
		expect(netCoffeeUpstreamPath("/webrtc/")).toBe("/webrtc/");
		expect(netCoffeeUpstreamPath("/ping/")).toBe("/ping/");
		expect(netCoffeeUpstreamPath("/gpt/gpt-page.js")).toBe("/gpt/gpt-page.js");
		expect(netCoffeeUpstreamPath("//evil.example/gpt/")).toBeNull();
		expect(netCoffeeUpstreamPath("/dns/../../etc/passwd")).toBeNull();
	});

	test("keeps the document and points its root paths at the local pass-through", () => {
		const html = rewriteNetCoffeeDocument(
			`<head><script src="/gpt/gpt-page.js?v=1"></script><a href="https://ip.net.coffee/gpt/">site</a></head>`,
		);
		expect(html).toContain('src="/net-coffee/pass/gpt/gpt-page.js?v=1"');
		expect(html).toContain('href="/net-coffee/pass/gpt/"');
		expect(html).not.toContain("https://ip.net.coffee/gpt/");
		expect(html).toContain("window.fetch");
		expect(html.indexOf("window.fetch")).toBeLessThan(html.indexOf("gpt-page.js"));
	});

	test("points script and style root paths at the local pass-through", () => {
		expect(rewriteNetCoffeeAsset("fetch('/dns/')")).toBe("fetch('/net-coffee/pass/dns/')");
		expect(rewriteNetCoffeeAsset("fetch('/api/geoip/' + ip)")).toBe("fetch('/net-coffee/pass/api/geoip/' + ip)");
		expect(rewriteNetCoffeeAsset("fetch('https://ip.net.coffee/ping/')")).toBe("fetch('/net-coffee/pass/ping/')");
		expect(rewriteNetCoffeeAsset("url(/favicons/chatgpticon.png)")).toBe(
			"url(/net-coffee/pass/favicons/chatgpticon.png)",
		);
	});
});
