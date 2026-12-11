/** Fixture loaders for the purity parser/contract tests. */

function fixtureUrl(name: string): URL {
	return new URL(`./fixtures/${name}`, import.meta.url);
}

export async function fixtureJson(name: string): Promise<unknown> {
	return Bun.file(fixtureUrl(name)).json();
}

export async function fixtureText(name: string): Promise<string> {
	return Bun.file(fixtureUrl(name)).text();
}
