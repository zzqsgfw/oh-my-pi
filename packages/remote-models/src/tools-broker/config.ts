import { lookup } from "node:dns/promises";
import { networkInterfaces } from "node:os";
import * as path from "node:path";
import { isRecord } from "./protocol";

export interface BrokerTlsConfig {
	certPath: string;
	keyPath: string;
}

export interface BrokerConfig {
	bind: { hostname: string; port: number };
	tokenEnv: string;
	execTokenEnv?: string;
	heartbeatMs: number;
	helloTimeoutMs: number;
	jobTimeoutMs: number;
	maxOutputBytes: number;
	maxConcurrentJobs: number;
	maxBodyBytes: number;
	tls?: BrokerTlsConfig;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Env vars that name the broker JSON config file, most preferred first.
 * OMP_REMOTE_TOOLS_CONFIG is the current name; UK_TOOLS_CONFIG keeps older
 * deployments working.
 */
export const CONFIG_ENV_NAMES = ["OMP_REMOTE_TOOLS_CONFIG", "UK_TOOLS_CONFIG"] as const;

/** Resolve the broker config path from the environment (first non-empty wins). */
export function resolveBrokerConfigPath(env: NodeJS.ProcessEnv = process.env): string {
	for (const name of CONFIG_ENV_NAMES) {
		const value = env[name]?.trim();
		if (value) return value;
	}
	throw new Error(
		`${CONFIG_ENV_NAMES[0]} is not set (legacy ${CONFIG_ENV_NAMES[1]} also unset); it must name the broker JSON config file`,
	);
}

/** Load and validate the broker config named by the environment. */
export async function loadBrokerConfig(env: NodeJS.ProcessEnv = process.env): Promise<BrokerConfig> {
	const configPath = resolveBrokerConfigPath(env);

	const file = Bun.file(configPath);
	if (!(await file.exists())) {
		throw new Error("the broker config env var does not point to an existing file");
	}

	let raw: unknown;
	try {
		raw = await file.json();
	} catch {
		throw new Error("broker config is not valid JSON");
	}
	if (!isRecord(raw)) throw new Error("broker config must be a JSON object");

	const bindRaw = requireString(raw, "bind");
	const tokenEnv = requireString(raw, "tokenEnv");
	if (!ENV_NAME.test(tokenEnv)) throw new Error("tokenEnv must be an environment variable name");

	const execTokenEnvRaw = optionalString(raw, "execTokenEnv");
	if (execTokenEnvRaw !== undefined && !ENV_NAME.test(execTokenEnvRaw)) {
		throw new Error("execTokenEnv must be an environment variable name");
	}

	const bind = parseBind(bindRaw);
	await assertLoopback(bind.hostname);

	const config: BrokerConfig = {
		bind,
		tokenEnv,
		execTokenEnv: execTokenEnvRaw,
		heartbeatMs: optionalInt(raw, "heartbeatMs", 20_000, 1_000, 5 * 60_000),
		helloTimeoutMs: optionalInt(raw, "helloTimeoutMs", 5_000, 100, 60_000),
		jobTimeoutMs: optionalInt(raw, "jobTimeoutMs", 30_000, 100, 10 * 60_000),
		maxOutputBytes: optionalInt(raw, "maxOutputBytes", 256 * 1024, 1, 16 * 1024 * 1024),
		maxConcurrentJobs: optionalInt(raw, "maxConcurrentJobs", 4, 1, 64),
		maxBodyBytes: optionalInt(raw, "maxBodyBytes", 64 * 1024, 256, 1024 * 1024),
	};

	const tlsRaw = raw.tls;
	if (tlsRaw !== undefined) {
		if (!isRecord(tlsRaw)) throw new Error("tls must be a JSON object");
		const certPath = requireString(tlsRaw, "certPath");
		const keyPath = requireString(tlsRaw, "keyPath");
		if (!path.isAbsolute(certPath) || !path.isAbsolute(keyPath)) {
			throw new Error("tls.certPath and tls.keyPath must be absolute paths");
		}
		config.tls = { certPath, keyPath };
	}

	return config;
}

export function readToken(env: NodeJS.ProcessEnv, name: string): string {
	const token = env[name];
	if (!token) throw new Error(`environment variable ${name} is not set`);
	if (token.length < 16) throw new Error(`environment variable ${name} must hold at least 16 characters`);
	return token;
}

/** Refuse to expose the broker on anything except a loopback interface. */
async function assertLoopback(hostname: string): Promise<void> {
	let address: string;
	try {
		address = (await lookup(hostname)).address;
	} catch {
		throw new Error("bind host does not resolve");
	}
	const loopback = new Set<string>();
	for (const entries of Object.values(networkInterfaces())) {
		for (const entry of entries ?? []) {
			if (entry.internal) loopback.add(entry.address);
		}
	}
	if (!loopback.has(address)) {
		throw new Error("bind must resolve to a loopback interface");
	}
}

function parseBind(bind: string): { hostname: string; port: number } {
	let hostname: string;
	let portText: string;
	if (bind.startsWith("[")) {
		const end = bind.indexOf("]");
		if (end < 0) throw new Error("bind must be host:port");
		hostname = bind.slice(1, end);
		if (bind[end + 1] !== ":") throw new Error("bind must be host:port");
		portText = bind.slice(end + 2);
	} else {
		const colon = bind.lastIndexOf(":");
		if (colon <= 0) throw new Error("bind must be host:port");
		hostname = bind.slice(0, colon);
		portText = bind.slice(colon + 1);
	}
	if (!hostname) throw new Error("bind host must not be empty");
	const port = Number(portText);
	if (!Number.isInteger(port) || port < 1 || port > 65_535) throw new Error("bind port is invalid");
	return { hostname, port };
}

function requireString(record: Record<string, unknown>, key: string): string {
	const value = record[key];
	if (typeof value !== "string" || value.length === 0) throw new Error(`${key} must be a non-empty string`);
	return value;
}

function optionalString(record: Record<string, unknown>, key: string): string | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "string" || value.length === 0) throw new Error(`${key} must be a non-empty string`);
	return value;
}

function optionalInt(record: Record<string, unknown>, key: string, fallback: number, min: number, max: number): number {
	const value = record[key];
	if (value === undefined) return fallback;
	if (!Number.isInteger(value) || (value as number) < min || (value as number) > max) {
		throw new Error(`${key} must be an integer between ${min} and ${max}`);
	}
	return value as number;
}
