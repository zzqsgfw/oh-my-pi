/**
 * Broker-side behavior for independent OMP processes.
 *
 * The tool broker keeps one active bridge. These tests drive ToolBroker
 * directly with fake sockets (no network) and prove:
 *  - a second process with a different bridgeId is rejected with 4429 and the
 *    existing bridge keeps serving;
 *  - a second process reusing the same bridgeId replaces the old connection
 *    (old socket closed with 4409, its in-flight jobs fail);
 *  - exec jobs and result frames only belong to the currently active socket;
 *  - separate brokers (one per remote endpoint) can each keep a bridge online
 *    and run jobs in parallel.
 *
 * The client-side counterpart is in multi-session.test.ts; README
 * "Multiple sessions and processes" records the limitation and the planned
 * shared-bridge/multi-bridge alternatives.
 */
import { afterEach, describe, expect, test } from "bun:test";
import { ToolBroker, type Ws, type WsData } from "../../../../packages/remote-models/src/adapters/tools-broker/broker";

let sequence = 0;
type Frame = Record<string, any>;

class FakeWs {
	readonly data: WsData = { id: `fake-${++sequence}` };
	readonly sent: Frame[] = [];
	readonly closes: Array<{ code?: number; reason?: string }> = [];

	constructor(readonly label: string) {}

	send(raw: string): void {
		this.sent.push(JSON.parse(raw) as Frame);
	}

	close(code?: number, reason?: string): void {
		this.closes.push({ code, reason });
	}

	frames(type: string): Frame[] {
		return this.sent.filter(frame => frame.type === type);
	}
}

function asWs(socket: FakeWs): Ws {
	return socket as unknown as Ws;
}

const brokers: ToolBroker[] = [];

function makeBroker(): ToolBroker {
	const broker = new ToolBroker(
		{
			heartbeatMs: 60_000,
			helloTimeoutMs: 5_000,
			jobTimeoutMs: 500,
			maxOutputBytes: 4_096,
			maxConcurrentJobs: 4,
		},
		() => {},
	);
	brokers.push(broker);
	return broker;
}

function hello(broker: ToolBroker, socket: FakeWs, bridgeId: string): void {
	broker.handleOpen(asWs(socket));
	broker.handleMessage(
		asWs(socket),
		JSON.stringify({
			type: "hello",
			protocol: 1,
			bridgeId,
			client: { name: "omp", version: "test" },
			limits: { maxOutputBytes: 4_096, maxTimeoutMs: 30_000 },
		}),
	);
}

function sendResult(broker: ToolBroker, socket: FakeWs, jobId: string, stdout: string): void {
	broker.handleMessage(
		asWs(socket),
		JSON.stringify({
			type: "stdout",
			jobId,
			seq: 1,
			data: Buffer.from(stdout).toString("base64"),
		}),
	);
	broker.handleMessage(
		asWs(socket),
		JSON.stringify({
			type: "result",
			jobId,
			exitCode: 0,
			signal: null,
			durationMs: 1,
			stdoutBytes: Buffer.byteLength(stdout),
			stderrBytes: 0,
			truncated: false,
			timedOut: false,
			cancelled: false,
		}),
	);
}

function resultFrame(jobId: string): string {
	return JSON.stringify({
		type: "result",
		jobId,
		exitCode: 0,
		signal: null,
		durationMs: 1,
		stdoutBytes: 0,
		stderrBytes: 0,
		truncated: false,
		timedOut: false,
		cancelled: false,
	});
}

afterEach(() => {
	for (const broker of brokers.splice(0)) broker.close();
});

describe("ToolBroker single active bridge", () => {
	test("a second OMP process with a different bridgeId is rejected with 4429", async () => {
		const broker = makeBroker();
		const first = new FakeWs("omp-process-a");
		hello(broker, first, "omp-process-a");
		expect(first.frames("hello_ack")).toHaveLength(1);
		expect(broker.health()).toMatchObject({ bridgeOnline: true, bridgeId: "omp-process-a", jobs: 0 });

		const second = new FakeWs("omp-process-b");
		hello(broker, second, "omp-process-b");
		const error = second.frames("error")[0]!;
		expect(error.code).toBe("bridge_protocol_error");
		expect(error.message).toMatch(/another bridge is already online/);
		expect(second.closes.at(-1)?.code).toBe(4429);
		expect(second.frames("hello_ack")).toHaveLength(0);
		// The first process is untouched and still receives jobs.
		expect(broker.health().bridgeId).toBe("omp-process-a");

		const handle = broker.exec({ argv: ["echo", "ok"] });
		expect(first.frames("exec").map(frame => frame.jobId)).toEqual([handle.jobId!]);
		expect(second.frames("exec")).toHaveLength(0);
		sendResult(broker, first, handle.jobId!, "ok");
		const outcome = await handle.result;
		expect(outcome.ok).toBe(true);
		expect(outcome.stdout).toBe("ok");
	});

	test("the same bridgeId replaces the old connection with 4409 and fails its in-flight jobs", async () => {
		const broker = makeBroker();
		const first = new FakeWs("omp-process-a");
		hello(broker, first, "omp-shared");
		const stale = broker.exec({ argv: ["sleep", "1"] });
		expect(first.frames("exec").map(frame => frame.jobId)).toEqual([stale.jobId!]);

		const replacement = new FakeWs("omp-process-b");
		hello(broker, replacement, "omp-shared");
		expect(replacement.frames("hello_ack")).toHaveLength(1);
		expect(first.closes.at(-1)).toMatchObject({ code: 4409 });
		const staleOutcome = await stale.result;
		expect(staleOutcome.ok).toBe(false);
		expect(staleOutcome.status).toBe(502);
		expect(staleOutcome.code).toBe("bridge_disconnected");
		expect(staleOutcome.message).toMatch(/replaced by a newer connection/);
		expect(broker.health()).toMatchObject({ bridgeOnline: true, bridgeId: "omp-shared", jobs: 0 });

		// New jobs only reach the replacement socket.
		const job = broker.exec({ argv: ["echo", "new"] });
		expect(replacement.frames("exec").map(frame => frame.jobId)).toEqual([job.jobId!]);
		expect(first.frames("exec").map(frame => frame.jobId)).toEqual([stale.jobId!]);

		// A replaced socket cannot send frames any more (hello required).
		broker.handleMessage(asWs(first), resultFrame(job.jobId!));
		expect(first.frames("error").at(-1)?.message).toMatch(/send hello before other frames/);
		expect(first.closes.at(-1)).toMatchObject({ code: 4400 });

		sendResult(broker, replacement, job.jobId!, "new");
		const outcome = await job.result;
		expect(outcome.ok).toBe(true);
		expect(outcome.stdout).toBe("new");
	});

	test("a replaced socket cannot forge the replacement's job result", async () => {
		const broker = makeBroker();
		const first = new FakeWs("omp-process-a");
		hello(broker, first, "omp-shared");
		const replacement = new FakeWs("omp-process-b");
		hello(broker, replacement, "omp-shared");

		const job = broker.exec({ argv: ["echo", "real"] });
		// The stale socket guesses the job id and tries to settle it.
		broker.handleMessage(
			asWs(first),
			JSON.stringify({ ...(JSON.parse(resultFrame(job.jobId!)) as Frame), stdoutBytes: 0 }),
		);
		expect(first.frames("error").at(-1)?.message).toMatch(/send hello before other frames/);

		// The real bridge's result is authoritative.
		sendResult(broker, replacement, job.jobId!, "real");
		const outcome = await job.result;
		expect(outcome.ok).toBe(true);
		expect(outcome.stdout).toBe("real");
	});
});

describe("ToolBroker per remote endpoint", () => {
	test("two brokers keep independent bridges online and route jobs separately", async () => {
		const brokerA = makeBroker();
		const brokerB = makeBroker();
		const socketA = new FakeWs("remote-a");
		const socketB = new FakeWs("remote-b");
		// The same configured bridgeId is fine on two different brokers.
		hello(brokerA, socketA, "omp");
		hello(brokerB, socketB, "omp");
		expect(socketA.frames("hello_ack")).toHaveLength(1);
		expect(socketB.frames("hello_ack")).toHaveLength(1);

		const jobA = brokerA.exec({ argv: ["echo", "A"] });
		const jobB = brokerB.exec({ argv: ["echo", "B"] });
		expect(socketA.frames("exec").map(frame => frame.jobId)).toEqual([jobA.jobId!]);
		expect(socketB.frames("exec").map(frame => frame.jobId)).toEqual([jobB.jobId!]);
		expect(socketA.frames("exec").map(frame => frame.jobId)).not.toContain(jobB.jobId!);
		expect(socketB.frames("exec").map(frame => frame.jobId)).not.toContain(jobA.jobId!);

		sendResult(brokerA, socketA, jobA.jobId!, "A");
		sendResult(brokerB, socketB, jobB.jobId!, "B");
		const [outcomeA, outcomeB] = await Promise.all([jobA.result, jobB.result]);
		expect(outcomeA.stdout).toBe("A");
		expect(outcomeB.stdout).toBe("B");
		expect(brokerA.health()).toMatchObject({ bridgeOnline: true, bridgeId: "omp" });
		expect(brokerB.health()).toMatchObject({ bridgeOnline: true, bridgeId: "omp" });
	});
});
