// The real backend's pure parts: the sweep's fee, the deposit signer, the browser stores and the
// step mapping. No network, no device.
import assert from "node:assert/strict";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64 } from "@scure/base";
import type { Backend } from "../src/qsb/backend.ts";
import { Address, NETWORK, OutScript, Transaction, p2wpkh } from "@scure/btc-signer";

process.env.QSB_NETWORK ??= "mainnet";
const { feeRateText, localJournal, localPendingDeposits, minerFloor, minerRate, refundRate, qsbFetch, sweepQuote, sweepSigner, sweepVsize, vaultStep } = await import(
  "../src/qsb/ledgerBackend.ts"
);
const { shellLock, stateHash } = await import("../src/qsb/deviceVault.ts");
const { Plain, PqbStatusError } = await import("../src/ledger/session.ts");

const SCRIPT_LEN = shellLock().script.length;
const opts = { allowUnknownInputs: true, allowUnknownOutputs: true };

test("the PQB v1 vault script is 4,696 bytes", () => {
  assert.equal(SCRIPT_LEN, 4696);
});

test("SDK writes omit the CloudFront body hash only on qsbvault.app", async () => {
  const hashes: (string | null)[] = [];
  const fetcher = qsbFetch(async (_input, init) => {
    const headers = new Headers(init?.headers);
    hashes.push(headers.get("x-amz-content-sha256"));
    assert.equal(headers.get("X-Qsb-Authorization"), "Bearer session");
    assert.equal(init?.body, "{}");
    return new Response("{}");
  });
  const init = { method: "POST", body: "{}", headers: { "x-amz-content-sha256": "hash", "X-Qsb-Authorization": "Bearer session" } };
  await fetcher("https://qsbvault.app/v1/vaults", init);
  await fetcher("https://custom.test/v1/vaults", init);
  assert.deepEqual(hashes, [null, "hash"]);
});

test("sweep vsize and fee match the SDK's no-change funding estimate", () => {
  // fundingVsize(n, nested = false, 4696, change = false):
  // outputs = 8 + 3 + 4696 = 4707; base = 4 + 1 + 41n + 1 + 4707 + 4; witness = 2 + 108n.
  assert.equal(sweepVsize(1, SCRIPT_LEN), Math.ceil(((4 + 1 + 41 + 1 + 4707 + 4) * 4 + 2 + 108) / 4));
  assert.equal(sweepVsize(1, SCRIPT_LEN), 4786);
  assert.equal(sweepVsize(3, SCRIPT_LEN), 4922);

  // 1.5 sat/vB: fee = ceil(4786 * 1.5) = 7179, and everything else goes to the vault.
  const one = sweepQuote([100_000n], SCRIPT_LEN, 1500n);
  assert.deepEqual(one, { total: 100_000n, fee: 7179n, vsize: 4786, amount: 92_821n });
  const three = sweepQuote([50_000n, 30_000n, 20_000n], SCRIPT_LEN, 2000n);
  assert.deepEqual(three, { total: 100_000n, fee: 9844n, vsize: 4922, amount: 90_156n });
  // Millisat rounding goes up, as the SDK's (vsize * rate + 999) / 1000.
  assert.equal(sweepQuote([100_000n], SCRIPT_LEN, 1001n).fee, 4791n);
});

test("the estimate is an upper bound on a real signed sweep", () => {
  for (const n of [1, 3, 8]) {
    const keys = Array.from({ length: n }, () => secp256k1.utils.randomSecretKey());
    const tx = new Transaction(opts);
    for (const [i, key] of keys.entries()) {
      const pay = p2wpkh(secp256k1.getPublicKey(key, true), NETWORK);
      tx.addInput({ txid: sha256(Uint8Array.of(i)), index: 0, witnessUtxo: { amount: 10_000n, script: pay.script } });
    }
    tx.addOutput({ amount: 1_000n, script: new Uint8Array(SCRIPT_LEN).fill(0x51) });
    keys.forEach((key, i) => tx.signIdx(key, i));
    tx.finalize();
    assert.ok(tx.vsize <= sweepVsize(n, SCRIPT_LEN), `${n} inputs: ${tx.vsize} > ${sweepVsize(n, SCRIPT_LEN)}`);
    assert.ok(sweepVsize(n, SCRIPT_LEN) - tx.vsize <= n, "the bound is tight within a byte per input");
  }
});

test("the miner rate is MARA's minimum, rounded up to millisats", () => {
  assert.equal(minerRate({ slipstream_rate: 1, submit_fee_rate: 1 }), 1000n);
  assert.equal(minerRate({ slipstream_rate: 4.03, submit_fee_rate: 1 }), 4030n);
  assert.equal(minerRate({ slipstream_rate: 1, submit_fee_rate: 2.5 }), 2500n);
  assert.equal(minerRate({ slipstream_rate: 0.5, submit_fee_rate: 0 }), 1000n);
  // MARA charges a multiple of the market rate, so the market rate alone is too low.
  assert.equal(minerRate({ slipstream_rate: 12, submit_fee_rate: 2, market_rate: 6 }), 12_000n);
  for (const slipstream_rate of [undefined, 0, -1, NaN])
    assert.throws(() => minerFloor({ slipstream_rate, submit_fee_rate: 2, market_rate: 6 }), /Invalid miner fee floor/);
  assert.equal(feeRateText(4030n), "4.03");
  assert.equal(feeRateText(2000n), "2");
});

// ---- The signer. ----

const key = secp256k1.utils.randomSecretKey();
const publicKey = secp256k1.getPublicKey(key, true);
const deposit = { address: p2wpkh(publicKey, NETWORK).address!, publicKey };

function previousTx(value: bigint, salt: number) {
  const prev = new Transaction(opts);
  prev.addInput({ txid: sha256(Uint8Array.of(salt)), index: 0 });
  prev.addOutputAddress(deposit.address, value, NETWORK);
  return prev;
}

function sweepPsbt(outputs: number, values = [40_000n, 60_000n]) {
  const tx = new Transaction({ ...opts, version: 2 });
  values.forEach((value, i) => {
    const prev = previousTx(value, i);
    tx.addInput({
      txid: prev.id,
      index: 0,
      sequence: 0xfffffffe,
      nonWitnessUtxo: prev.unsignedTx,
      witnessUtxo: { amount: value, script: p2wpkh(publicKey, NETWORK).script },
    });
  });
  for (let i = 0; i < outputs; i++) tx.addOutput({ amount: 1_000n, script: new Uint8Array(SCRIPT_LEN).fill(0x51) });
  return base64.encode(tx.toPSBT());
}

const derSig = (i: number) => {
  const sig = secp256k1.sign(sha256(Uint8Array.of(i)), key, { prehash: false, format: "der" });
  return Uint8Array.of(...sig, 0x01);
};

function fakeDevice() {
  const calls: { hint: string; v: number; unsigned: Uint8Array; previous: Uint8Array[] }[] = [];
  const hints: string[] = [];
  const device = {
    async use<T>(hint: string, say: (h: string) => void, work: (app: never) => Promise<T>) {
      say(hint);
      const app = {
        async signSweep(v: number, unsigned: Uint8Array, previous: Uint8Array[]) {
          calls.push({ hint, v, unsigned, previous });
          return previous.map((_, i) => derSig(i));
        },
      };
      return work(app as never);
    },
  };
  return { device, calls, say: () => (h: string) => hints.push(h), hints };
}

test("the signer refuses a deposit with more than one output", async () => {
  const { device, calls, say } = fakeDevice();
  const signer = sweepSigner(device as never, 3, deposit, say);
  await assert.rejects(signer.signPsbt(deposit.address, sweepPsbt(2), [0, 1]), Plain);
  assert.equal(calls.length, 0, "the Ledger is never asked");
});

test("the signer refuses another address or a partial set of inputs", async () => {
  const { device, say } = fakeDevice();
  const signer = sweepSigner(device as never, 3, deposit, say);
  await assert.rejects(signer.signPsbt("bc1qother", sweepPsbt(1), [0, 1]));
  await assert.rejects(signer.signPsbt(deposit.address, sweepPsbt(1), [0]));
});

test("the signer has the Ledger sign the sweep and adds one partial signature per input", async () => {
  const { device, calls, say, hints } = fakeDevice();
  const signer = sweepSigner(device as never, 3, deposit, say);
  assert.equal(signer.publicKey, Buffer.from(publicKey).toString("hex"));
  const psbt = sweepPsbt(1);
  const out = Transaction.fromPSBT(base64.decode(await signer.signPsbt(deposit.address, psbt, [0, 1])), opts);
  const original = Transaction.fromPSBT(base64.decode(psbt), opts);

  assert.equal(calls.length, 1);
  assert.equal(calls[0].v, 3);
  assert.deepEqual(calls[0].unsigned, original.unsignedTx);
  assert.equal(calls[0].previous.length, 2);
  assert.deepEqual(hints, ["Check the deposit on your Ledger, then approve."]);
  for (let i = 0; i < 2; i++) {
    const prev = Transaction.fromRaw(calls[0].previous[i], opts);
    assert.deepEqual(prev.id, original.getInput(i).txid && Buffer.from(original.getInput(i).txid!).toString("hex"));
    assert.deepEqual(out.getInput(i).partialSig, [[publicKey, derSig(i)]]);
  }
  assert.deepEqual(out.unsignedTx, original.unsignedTx, "the transaction is unchanged");
});

// ---- The browser stores. ----

function memoryStorage() {
  const map = new Map<string, string>();
  return {
    map,
    storage: () => ({
      getItem: (k: string) => map.get(k) ?? null,
      setItem: (k: string, v: string) => void map.set(k, v),
      removeItem: (k: string) => void map.delete(k),
    }),
  };
}

test("the journal claims once: same value again is fine, a different one throws", async () => {
  const { map, storage } = memoryStorage();
  const journal = localJournal(storage);
  assert.equal(await journal.get("qsb-intent:mainnet:ab"), undefined);
  await journal.claim("qsb-intent:mainnet:ab", "one");
  assert.equal(map.get("qsb-journal:qsb-intent:mainnet:ab"), "one");
  await journal.claim("qsb-intent:mainnet:ab", "one");
  await assert.rejects(journal.claim("qsb-intent:mainnet:ab", "two"), Plain);
  assert.equal(await journal.get("qsb-intent:mainnet:ab"), "one", "never overwritten");
});

test("the journal refuses to claim when the browser can't store", async () => {
  const broken = () => ({
    getItem: () => null,
    setItem: () => {
      throw new Error("QuotaExceededError");
    },
    removeItem: () => {},
  });
  await assert.rejects(localJournal(broken).claim("k", "v"), Plain);
  await assert.rejects(localJournal(() => undefined).get("k"), Plain);
});

test("pending deposits round-trip and survive a storage failure in memory", async () => {
  const { map, storage } = memoryStorage();
  const pending = localPendingDeposits(storage);
  const deposit = JSON.parse(pendingDepositSpending([{ txid: "aa".repeat(32), vout: 0 }]));
  await pending.set("vault", deposit);
  assert.deepEqual(JSON.parse(map.get("qsb-pending:vault")!), deposit);
  assert.deepEqual(await pending.get("vault"), deposit);
  await pending.delete("vault");
  assert.equal(await pending.get("vault"), undefined);
  map.set("qsb-pending:vault", JSON.stringify({ ...deposit, txid: "bb".repeat(32) }));
  assert.equal(await pending.get("vault"), undefined, "a record that isn't its own transaction is ignored");

  const memoryOnly = localPendingDeposits(() => {
    throw new Error("SecurityError");
  });
  await memoryOnly.set("vault", deposit);
  assert.deepEqual(await memoryOnly.get("vault"), deposit);
});

// ---- Steps. ----

test("vault steps follow the vault, the deposit address and the newest withdrawal", () => {
  const step = (input: Parameters<typeof vaultStep>[0]) => vaultStep(input).step;
  assert.equal(step({ vault: null, waitingSats: 0n }), "awaiting-bitcoin");
  assert.equal(step({ vault: { status: "unfunded" }, waitingSats: 0n }), "awaiting-bitcoin");
  assert.equal(step({ vault: { status: "unfunded" }, waitingSats: 5n }), "ready-to-deposit");
  assert.equal(step({ vault: null, waitingSats: 5n }), "ready-to-deposit");
  assert.equal(step({ vault: { status: "unfunded" }, pendingDeposit: true, waitingSats: 5n }), "deposit-retry");
  assert.equal(step({ vault: { status: "submitted" }, waitingSats: 0n }), "depositing");
  assert.equal(step({ vault: { status: "confirmed" }, waitingSats: 0n }), "in-vault");
  for (const status of ["queued", "searching"])
    assert.equal(step({ vault: { status: "confirmed" }, waitingSats: 0n, job: { status } }), "searching");
  assert.equal(step({ vault: { status: "confirmed" }, waitingSats: 0n, job: { status: "awaiting_authorization" } }), "ready-to-approve");
  assert.equal(step({ vault: { status: "confirmed" }, waitingSats: 0n, job: { status: "awaiting_authorization" }, feeTooLow: true }), "waiting-for-fees");
  assert.equal(step({ vault: { status: "confirmed" }, waitingSats: 0n, savedIntent: true }), "withdrawal-not-started");
  assert.equal(step({ vault: { status: "confirmed" }, waitingSats: 0n, fundingMismatch: true }), "failed");
  assert.equal(step({ vault: { status: "spent" }, waitingSats: 0n, job: { status: "confirmed" } }), "sent");
  assert.equal(step({ vault: { status: "spent" }, waitingSats: 0n }), "sent");

  const failed = vaultStep({ vault: { status: "confirmed" }, waitingSats: 0n, job: { status: "failed", error: "GPU budget exhausted" } });
  assert.equal(failed.step, "failed");
  assert.match(failed.detail ?? "", /operator/);
  assert.doesNotMatch(failed.detail ?? "", /start the withdrawal again|try again/i, "a failed withdrawal can't be retried");
  assert.ok(vaultStep({ vault: { status: "confirmed" }, waitingSats: 0n, job: { status: "failed" } }).detail);
});

test("a submitted withdrawal is sent only once QSB has it, and finished only once confirmed", () => {
  const submitted = { vault: { status: "confirmed" as const }, waitingSats: 0n, job: { status: "submitted" } };
  assert.equal(vaultStep(submitted).step, "checking-send", "nothing observed yet: not claimed as sent");
  assert.equal(vaultStep({ ...submitted, submission: { status: "uncertain" } }).step, "checking-send");
  assert.equal(vaultStep({ ...submitted, submission: { status: "submitted" } }).step, "sending");
  assert.equal(vaultStep({ ...submitted, submission: { status: "confirmed" } }).step, "sent");
  assert.equal(vaultStep({ ...submitted, submission: { status: "conflict" } }).step, "failed");
  assert.equal(vaultStep({ ...submitted, submission: { status: "submitted", alert: "foreign spend" } }).step, "failed");
  assert.equal(vaultStep({ ...submitted, job: { status: "confirmed" } }).step, "sent");
});

test("a paused search: the owner continues a plain or deployment pause, the operator handles the rest", () => {
  const paused = (error?: string) => vaultStep({ vault: { status: "confirmed" }, waitingSats: 0n, job: { status: "paused", error } });
  assert.deepEqual([paused().step, paused().canResume], ["paused", true]);
  assert.equal(paused("Mainnet disabled by deployment.").canResume, true);
  assert.equal(paused("Wallet is not allowed by deployment configuration.").canResume, true);
  for (const error of [
    "Submission outcome unknown. Reconcile compute provider before resuming.",
    "Mainnet disabled by deployment. Submission outcome unknown. Reconcile compute provider before resuming.",
    "Search range exhausted; a reviewed new range is required.",
    "GPU candidates failed independent CPU verification.",
    "Incomplete work unit. Resume repeats this bounded range; it has not been skipped.",
    "Owner GPU-time budget reached",
  ]) {
    const p = paused(error);
    assert.equal(p.step, "paused");
    assert.equal(p.canResume, false, error);
    assert.match(p.detail ?? "", /operator/);
    assert.ok(p.detail?.endsWith(`Details: ${error}`), "the reason is shown");
  }
  // QSB stopped before sending GPU work: the owner continues once it is fixed.
  const unsent = "Compute provider configuration or GPU price unconfirmed; nothing was submitted. Resume reads them again.";
  for (const error of [
    unsent,
    "Solver contract or compute provider configuration unconfirmed; nothing was submitted. Resume after correcting it.",
    "Chain provider unavailable. Resume after checking the provider.",
  ]) {
    assert.equal(paused(error).canResume, true, error);
    assert.doesNotMatch(paused(error).detail ?? "", /operator/);
  }
  assert.equal(paused(`${unsent} Submission outcome unknown. Reconcile compute provider before resuming.`).canResume, false);
  // These would pay for the same range again, so the operator looks first.
  assert.equal(paused("Compute interrupted. Resume will repeat this bounded range without skipping it.").canResume, false);
});

test("a refused deposit is shown on the deposit screen", () => {
  const s = vaultStep({ vault: { status: "unfunded" }, waitingSats: 100_000n, minimumSats: 50_000n, depositRejected: "fee too low" });
  assert.equal(s.step, "deposit-closed");
  assert.match(s.detail ?? "", /didn't accept .* \(fee too low\)/);
  assert.equal(vaultStep({ vault: { status: "unfunded" }, waitingSats: 0n, depositRecorded: true }).step, "deposit-closed", "after a reload too");
  assert.equal(vaultStep({ vault: { status: "unfunded" }, waitingSats: 0n, depositRecorded: true, pendingDeposit: true }).step, "deposit-retry");
});

test("a refund pays the market rate, not MARA's", () => {
  assert.equal(refundRate({ slipstream_rate: 12, submit_fee_rate: 2, market_rate: 6 }), 6_000n);
  assert.equal(refundRate({ slipstream_rate: 2, submit_fee_rate: 2, market_rate: 1 }), 2_000n);
});

test("a deposit pays MARA twice its minimum", async () => {
  const { depositRate } = await import("../src/qsb/ledgerBackend.ts");
  assert.equal(depositRate(minerRate({ slipstream_rate: 2, submit_fee_rate: 2 })), 4_000n);
  assert.equal(depositRate(minerRate({ slipstream_rate: 3, submit_fee_rate: 2, market_rate: 1.5 })), 6_000n);
  assert.equal(depositRate(minerRate({ slipstream_rate: 0.5, submit_fee_rate: 0.5 })), 2_000n);
});

test("a deposit must leave a vault that can pay its withdrawal fee", async () => {
  const { minimumDeposit, withdrawalReserve, WITHDRAWAL_VSIZE, vaultStep: step } = await import("../src/qsb/ledgerBackend.ts");
  const { SCRIPT_LEN: len } = await import("../src/vendor/pqb-ledger/pqb.ts");
  // At 2 sat/vB the floor of 20 sat/vB applies: 1,695 × 20 + dust + the one-input sweep fee, which
  // pays MARA twice its minimum (4 sat/vB).
  const sweepFee = BigInt(Math.ceil(((4 + 1 + 41 + 1 + 8 + 3 + len + 4) * 4 + 2 + 108) / 4)) * 4n;
  assert.equal(withdrawalReserve(2_000n), BigInt(WITHDRAWAL_VSIZE) * 20n + 546n);
  assert.equal(minimumDeposit(len, 2_000n), BigInt(WITHDRAWAL_VSIZE) * 20n + 546n + sweepFee);
  // More inputs, a bigger sweep fee.
  assert.equal(minimumDeposit(len, 2_000n, 3) - minimumDeposit(len, 2_000n), sweepQuote([0n, 0n, 0n], len, 4_000n).fee - sweepFee);
  // At 10 sat/vB the margin applies: five times today's rate.
  assert.ok(minimumDeposit(len, 10_000n) > BigInt(WITHDRAWAL_VSIZE) * 50n);
  const minimumSats = minimumDeposit(len, 2_000n);
  assert.deepEqual(step({ vault: { status: "unfunded" }, waitingSats: minimumSats - 1n, minimumSats }).step, "awaiting-bitcoin");
  assert.match(step({ vault: { status: "unfunded" }, waitingSats: minimumSats - 1n, minimumSats }).detail ?? "", /below the minimum/);
  assert.equal(step({ vault: { status: "unfunded" }, waitingSats: minimumSats, minimumSats }).step, "ready-to-deposit");
  // What one sweep can take decides, not everything at the address.
  assert.equal(step({ vault: { status: "unfunded" }, waitingSats: minimumSats, sweepableSats: minimumSats - 1n, minimumSats }).step, "awaiting-bitcoin");
});

test("a withdrawal is quoted above MARA's floor: max(2 × floor, floor + 2 sat/vB), unless the vault can't pay it", async () => {
  const { withdrawalRate, withdrawalQuoteRate, intentRate, withdrawalVsizeFor, WITHDRAWAL_VSIZE } = await import("../src/qsb/ledgerBackend.ts");
  assert.equal(withdrawalRate(1_000n), 3_000n);
  assert.equal(withdrawalRate(2_000n), 4_000n);
  assert.equal(withdrawalRate(5_000n), 10_000n);
  assert.equal(withdrawalRate(500n), 3_000n, "never below 1 sat/vB");
  assert.equal(withdrawalVsizeFor(34), WITHDRAWAL_VSIZE);
  assert.equal(withdrawalVsizeFor(22), WITHDRAWAL_VSIZE - 12);
  assert.equal(withdrawalQuoteRate(5_000n, 1_000_000n, 22), 10_000n);
  assert.equal(withdrawalQuoteRate(5_000n, 15_000n, 22), 5_000n, "falls back to the floor");
  // The SDK's fee is ceil(vsize × rate): the intent's rate reads back at least the quoted rate.
  const fee = (BigInt(withdrawalVsizeFor(22)) * 4_321n + 999n) / 1000n;
  assert.ok(intentRate({ fee: fee.toString(), outputScript: "00".repeat(22) }) >= 4_321n);
});

// ---- Flows: the backend with a fake Ledger and a fake SDK client. ----

type QsbErrorCode = import("@starknet-innovation/qsb-sdk").QsbErrorCode;
const { ledgerBackend, canonicalIntent, currentIntent, depositKey, descriptorKey, intentKey, reclaimProblem, withdrawalVsizeFor } = await import("../src/qsb/ledgerBackend.ts");
const { hex } = await import("@scure/base");
const { QsbClient, QsbError } = await import("@starknet-innovation/qsb-sdk");

const BROADCAST_URL = "https://broadcast.test/api/tx";
const VAULT_ID = "11111111-1111-4111-8111-111111111111";
const JOB_ID = "22222222-2222-4222-8222-222222222222";
const VAULT_SCRIPT = hex.decode("51".repeat(SCRIPT_LEN));
const SCRIPT_HASH = sha256(VAULT_SCRIPT);
const FUNDING_TXID_INTERNAL = Uint8Array.from({ length: 32 }, (_, i) => i);
/** The service writes txids in display order: the reverse of the bytes. */
const FUNDING = { txid: hex.encode(Uint8Array.from(FUNDING_TXID_INTERNAL).reverse()), vout: 0, value: "500000" };
const DESTINATION = p2wpkh(secp256k1.getPublicKey(secp256k1.utils.randomSecretKey(), true), NETWORK).address!;
const DEST_SCRIPT = hex.encode(OutScript.encode(Address(NETWORK).decode(DESTINATION)));

/** What the SDK is told the user's deposit is. */
const DEPOSIT = { txid: FUNDING.txid, vout: FUNDING.vout };

type Flow = ReturnType<typeof flow>;

/** A manifest in an order the service might store it (DynamoDB keeps no key order). */
function manifestFor(feeRateMilli: bigint, overrides: Record<string, unknown> = {}) {
  const fee = (BigInt(withdrawalVsizeFor(22)) * feeRateMilli + 999n) / 1000n;
  return {
    fee: fee.toString(),
    idempotencyKey: JOB_ID,
    costAccepted: true as const,
    destination: DESTINATION,
    funding: { value: FUNDING.value, vout: FUNDING.vout, txid: FUNDING.txid },
    outputScript: DEST_SCRIPT,
    outputValue: (BigInt(FUNDING.value) - fee).toString(),
    solverReleaseId: "pqb-release-1",
    vaultId: VAULT_ID,
    ...overrides,
  };
}

/** The SDK's manifestHash: SHA-256 of the withdrawalSchema-ordered JSON, written out by hand here. */
function schemaOrderedJson(m: ReturnType<typeof manifestFor>) {
  return JSON.stringify({
    vaultId: m.vaultId,
    funding: { txid: m.funding.txid, vout: m.funding.vout, value: m.funding.value },
    destination: m.destination,
    outputScript: m.outputScript,
    outputValue: m.outputValue,
    fee: m.fee,
    idempotencyKey: m.idempotencyKey,
    costAccepted: m.costAccepted,
    solverReleaseId: m.solverReleaseId,
  });
}
const hashOf = (text: string) => hex.encode(sha256(new TextEncoder().encode(text)));

const PUBLIC_STATE = "{}";

function flow(setup: {
  record?: { state?: "allocated" | "exposed" | "unknown"; funding?: { txid: Uint8Array; vout: number; value: bigint } | null };
  vault?: Record<string, unknown> | null;
  job?: Record<string, unknown> | null;
  rates?: { slipstream_rate: number; submit_fee_rate: number; market_rate?: number };
  utxos?: { txid: string; vout: number; value: string }[];
  status?: Record<string, unknown>;
  /** What QSB's deposit-status check answers for the vault (deposits.status). */
  depositStatus?: Record<string, unknown>;
  /** Previous transactions the service returns for /payment-input, by txid. */
  previous?: Map<string, Uint8Array>;
  /** The broadcast endpoint's answer to a raw transaction. */
  broadcast?: (rawHex: string) => Response;
  allocate?: "ok" | "response-lost";
  restored?: boolean;
  spent?: boolean;
  /** This site may not store data in the browser. */
  storageBlocked?: boolean;
  resendable?: boolean;
  resubmitFails?: number;
  changeManifest?: boolean;
  /** withdrawals.create fails with this code; the SDK has saved the intent by then. */
  createFails?: QsbErrorCode;
  /** withdrawals.cancel fails with this code, and releases nothing. */
  cancelFails?: QsbErrorCode;
}) {
  const { map, storage } = memoryStorage();
  // The Ledger's own copy of the vault's public state was checked before, in this browser.
  map.set(`qsb-journal:${descriptorKey(hex.encode(SCRIPT_HASH))}`, stateHash(PUBLIC_STATE)!);
  const log: string[] = [];
  const hints: string[] = [];
  let signIns = 0;
  let persisted = 0;
  const record = {
    walletId: new Uint8Array(16),
    v: 0,
    state: setup.record?.state ?? "allocated",
    flags: 1,
    root: new Uint8Array(32).fill(7),
    scriptHash: SCRIPT_HASH,
    funding: setup.record?.funding === undefined ? { txid: FUNDING_TXID_INTERNAL, vout: 0, value: 500_000n } : setup.record.funding,
    sweepInput: new Uint8Array(36),
    disclosure: null,
  };
  const refundCalls: { v: number; unsigned: Uint8Array; previous: Uint8Array[] }[] = [];
  const broadcasts: string[] = [];
  const records = setup.restored ? [] : [record];
  let resubmits = 0;
  const verifiedAddresses: number[] = [];
  let allocations = 0;
  const nextPublicKey = secp256k1.getPublicKey(new Uint8Array(32).fill(9));
  const nextAddress = p2wpkh(nextPublicKey, NETWORK).address!;
  const app = {
    async getState() {
      return { walletId: record.walletId, namespace: setup.restored ? 0 : 1, records: records.length };
    },
    async getVault() {
      return { root: record.root, scriptHash: SCRIPT_HASH, status: setup.restored ? "no-history" : "allocated" };
    },
    async getScript() {
      return VAULT_SCRIPT;
    },
    async getRecords() {
      return records;
    },
    async allocate() {
      allocations++;
      const v = records.length;
      records.push({ ...record, v, funding: null, scriptHash: new Uint8Array(32).fill(9) });
      if (setup.allocate === "response-lost") throw new Error("USB disconnected");
      return { v };
    },
    async getDepositAddress(v: number, verify?: boolean) {
      if (verify) verifiedAddresses.push(v);
      return v === 0 ? deposit : { address: nextAddress, publicKey: nextPublicKey };
    },
    // A Ledger holding the deposit key: real BIP-143 signatures over the streamed transaction.
    async signRefund(v: number, unsigned: Uint8Array, previous: Uint8Array[]) {
      refundCalls.push({ v, unsigned, previous });
      const tx = Transaction.fromRaw(unsigned, opts);
      for (let i = 0; i < tx.inputsLength; i++) {
        const input = tx.getInput(i);
        const prev = previous.map((raw) => Transaction.fromRaw(raw, opts)).find((p) => p.id === hex.encode(input.txid!))!;
        tx.updateInput(i, { witnessUtxo: prev.getOutput(input.index!) as { script: Uint8Array; amount: bigint } });
        tx.signIdx(key, i);
      }
      return Array.from({ length: tx.inputsLength }, (_, i) => tx.getInput(i).partialSig![0][1]);
    },
  };
  const device = {
    name: "fake",
    async use<T>(hint: string, _say: unknown, work: (a: never) => Promise<T>) {
      hints.push(hint);
      return work(app as never);
    },
    async signIn(v: number) {
      signIns++;
      // Slow enough that a second request would start its own sign-in without single-flight.
      await new Promise((r) => setTimeout(r, 5));
      return { address: v === 0 ? deposit.address : nextAddress, signature: "sig" };
    },
  };
  const fetch = (async (url: string, init?: RequestInit) => {
    if (url.startsWith("https://mempool.space/api/tx/")) {
      log.push(url.includes("/outspend/") ? "outspend" : "funding-tx");
      return Response.json(url.includes("/outspend/") ? { spent: setup.spent ?? false } : {
        txid: FUNDING.txid, status: { confirmed: true }, vout: [{ scriptpubkey: hex.encode(VAULT_SCRIPT), value: Number(FUNDING.value) }],
      });
    }
    if (String(url) === BROADCAST_URL) {
      broadcasts.push(String(init?.body));
      return setup.broadcast ? setup.broadcast(String(init?.body)) : new Response(Transaction.fromRaw(hex.decode(String(init?.body)), opts).id);
    }
    if (String(url).endsWith("/payment-input")) {
      const headers = init?.headers as Record<string, string>;
      assert.equal(headers["X-Qsb-Authorization"], `Bearer ${"t".repeat(43)}`);
      const point = JSON.parse(String(init?.body));
      const raw = setup.previous?.get(point.txid);
      return raw ? new Response(JSON.stringify({ previousTxHex: hex.encode(raw) })) : new Response("{}", { status: 404 });
    }
    if (String(url).includes("/auth/")) {
      // Sign-in sends the headers qsbvault.app's preflight allows.
      const headers = new Headers(init?.headers);
      assert.equal(headers.get("x-amz-content-sha256"), null);
    }
    const body = String(url).endsWith("/auth/challenge") ? { id: "c", message: "sign me" } : { token: "t".repeat(43) };
    return new Response(JSON.stringify(body), { status: 200 });
  }) as unknown as typeof globalThis.fetch;
  const vault =
    setup.vault === null
      ? null
      : { id: VAULT_ID, config: "PQB", scriptHash: hex.encode(SCRIPT_HASH), scriptHex: "51".repeat(SCRIPT_LEN), publicStateJson: PUBLIC_STATE, status: "confirmed", funding: FUNDING, ...setup.vault };
  const job = setup.job === null || setup.job === undefined ? undefined : { id: JOB_ID, vaultId: VAULT_ID, createdAt: "2026-11-01T00:00:00Z", ...setup.job };
  const backend = ledgerBackend(device as never, {
    api: "https://qsb.test",
    broadcastUrl: BROADCAST_URL,
    storage: setup.storageBlocked ? () => undefined : storage,
    fetch,
    persist: () => void persisted++,
    client: (o) => {
      const auth = () => o.credentials.get();
      return {
        async utxos() {
          await auth();
          return o.signer.address === nextAddress ? [] : setup.utxos ?? [];
        },
        async rates() {
          return setup.rates ?? { slipstream_rate: 5, submit_fee_rate: 5 };
        },
        vaults: {
          async list() {
            await auth();
            return { vaults: vault ? [vault] : [], resendable: setup.resendable ? [VAULT_ID] : [] };
          },
        },
        deposits: {
          async status(id: string) {
            await auth();
            log.push(`status ${id}`);
            return { vault: { ...vault, ...setup.depositStatus }, status: { confirmed: setup.depositStatus?.status === "confirmed" } };
          },
          async resubmit() {
            log.push("resubmit");
            if (++resubmits <= (setup.resubmitFails ?? 0)) throw new Error("offline");
            await o.pendingDeposits!.delete(VAULT_ID);
            return { vault: { ...vault, status: "unfunded", funding: undefined }, submission: "rejected", reason: "fee too low" };
          },
        },
        withdrawals: {
          async list() {
            await auth();
            return job ? [job] : [];
          },
          // As the SDK does: a cancellation is a record beside the intent, claimed once QSB confirmed it.
          async cancel(vaultId: string) {
            log.push(`cancel ${vaultId}`);
            if (setup.cancelFails) throw new QsbError(setup.cancelFails, "sdk message");
            const { key, text } = await currentIntent(o.authorizations!, hex.encode(SCRIPT_HASH));
            if (text === undefined) throw new QsbError("withdrawal_intent_missing", "sdk message");
            await o.authorizations!.claim(`${key}:cancelled`, hashOf(text));
            return { cancelled: JSON.parse(text) };
          },
          async create(input: { feeRate?: string; destination?: string }) {
            // As the SDK does: a new intent is saved before QSB is asked.
            if (input.feeRate) {
              const script = OutScript.encode(Address(NETWORK).decode(input.destination!));
              const fee = (BigInt(withdrawalVsizeFor(script.length)) * BigInt(Math.round(Number(input.feeRate) * 1000)) + 999n) / 1000n;
              const { key } = await currentIntent(o.authorizations!, hex.encode(SCRIPT_HASH));
              await o.authorizations!.claim(key, schemaOrderedJson(manifestFor(0n, {
                destination: input.destination, outputScript: hex.encode(script), fee: fee.toString(),
                outputValue: setup.changeManifest ? "1" : (BigInt(FUNDING.value) - fee).toString(),
              })));
            }
            if (setup.createFails) throw new QsbError(setup.createFails, "sdk message");
            log.push(`create ${JSON.stringify(input)}`);
            return { job: {} };
          },
          async status() {
            log.push("status");
            return setup.status ?? { job };
          },
          async resume() {
            log.push("resume");
            return { job };
          },
          async assemble() {
            log.push("assemble");
            // The real SDK checks the journal holds the exact intent before asking the Ledger.
            const { text: saved } = await currentIntent(o.authorizations!, hex.encode(SCRIPT_HASH));
            assert.equal(saved, job && canonicalIntent(job.manifest as never));
            return { jobId: JOB_ID, txid: "f".repeat(64), rawTxHex: "f00d" };
          },
          async submit(_signed: unknown, input: { approve: (r: { txid: string }) => string }) {
            log.push("submit");
            assert.equal(input.approve({ txid: "f".repeat(64) }), "f".repeat(64));
            // The service records the intent as submitted before its POST to the miner.
            Object.assign(job!, { status: "submitted", txid: "f".repeat(64) });
            return { txid: "f".repeat(64), status: "uncertain" };
          },
        },
      } as never;
    },
  });
  const journalKey = `qsb-journal:${intentKey(hex.encode(SCRIPT_HASH))}`;
  return {
    backend, job, map, log, hints, journalKey, refundCalls, broadcasts, verifiedAddresses,
    signIns: () => signIns, persisted: () => persisted, allocations: () => allocations,
  };
}
const quiet = () => {};
/** Reviews a refund's fee, then approves exactly that. */
const sendBack = async (backend: Backend, destination: string) => backend.refund(await backend.quoteRefund(destination, quiet), quiet);
const withdrawHint = "Check the withdrawal on your Ledger, then approve.";

for (const outcome of ["ok", "response-lost"] as const) {
  test(`the old funded address stays accessible when a new vault is allocated (${outcome})`, async () => {
    const f = flow({
      allocate: outcome,
      vault: { status: "unfunded", funding: undefined },
      utxos: [{ txid: "aa".repeat(32), vout: 0, value: "50000" }],
    });
    const old = await f.backend.snapshot(quiet);
    assert.deepEqual(old.vaultIndices, [0]);
    assert.equal(old.vault?.waitingSats, 50_000n);
    // The test double has no menu points. Registration fails after allocating on the device.
    await assert.rejects(f.backend.createVault(quiet, { newVault: true }), outcome === "ok" ? /Vault #1 is on your Ledger/ : /Couldn't confirm/);
    await assert.rejects(
      f.backend.createVault(quiet, outcome === "response-lost" ? { newVault: true } : undefined),
      /Vault #1 is on your Ledger/,
    );
    assert.equal(f.allocations(), 1);
    const next = await f.backend.snapshot(quiet);
    assert.deepEqual(next.vaultIndices, [1, 0]);
    assert.equal(next.vault?.v, 1);
    assert.equal(next.vault.registrationPending, true);
    f.backend.selectVault(0);
    const previous = await f.backend.snapshot(quiet);
    assert.equal(previous.vault?.v, 0);
    assert.equal(previous.vault.waitingSats, 50_000n);
    assert.equal(previous.vault.refundableSats, 50_000n);
    await f.backend.showDepositAddress(quiet);
    assert.deepEqual(f.verifiedAddresses, [0]);
  });
}

test("M1: a snapshot signs in once, though two requests need the session at the same time", async () => {
  const f = flow({ vault: { status: "unfunded", funding: undefined }, utxos: [{ txid: "aa".repeat(32), vout: 0, value: "1000" }] });
  await f.backend.snapshot(quiet);
  assert.equal(f.signIns(), 1);
  await f.backend.snapshot(quiet);
  assert.equal(f.signIns(), 1, "the session is reused");
});

test("H2: a saved intent is resumed with the vault only, never with a new destination or fee", async () => {
  const f = flow({ job: null });
  const m = manifestFor(10_000n);
  f.map.set(f.journalKey, schemaOrderedJson(m));
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "withdrawal-not-started");
  assert.equal(view.destination, DESTINATION);

  const quote = await f.backend.quoteWithdrawal(DESTINATION, quiet);
  assert.equal(quote.feeSats, BigInt(m.fee));
  assert.equal(quote.payoutSats, BigInt(m.outputValue));
  assert.deepEqual(f.log, []);
  await f.backend.withdraw(quote, quiet);
  assert.deepEqual(f.log, [`create ${JSON.stringify({ vaultId: VAULT_ID, costAccepted: true })}`]);

  f.log.length = 0;
  const other = p2wpkh(secp256k1.getPublicKey(secp256k1.utils.randomSecretKey(), true), NETWORK).address!;
  await assert.rejects(f.backend.quoteWithdrawal(other, quiet), /already set to withdraw to/);
  assert.deepEqual(f.log, [], "nothing is created for another address");
});

test("a new withdrawal is quoted at the margin rate, after the funding check", async () => {
  const f = flow({ job: null, rates: { slipstream_rate: 5, submit_fee_rate: 5 } });
  const quote = await f.backend.quoteWithdrawal(DESTINATION, quiet);
  assert.deepEqual(quote, { destination: DESTINATION, feeSats: 16_830n, payoutSats: 483_170n });
  assert.equal(f.map.get(f.journalKey), undefined);
  assert.deepEqual(f.log, []);
  await assert.rejects(f.backend.withdraw({ ...quote, payoutSats: 1n }, quiet), /Review the withdrawal/);
  await f.backend.withdraw(quote, quiet);
  assert.deepEqual(f.log, [`create ${JSON.stringify({ vaultId: VAULT_ID, destination: DESTINATION, feeRate: "10", funding: DEPOSIT, costAccepted: true })}`]);
});

// ---- Cancelling a withdrawal QSB never received. ----

test("the journal is read exactly as the SDK reads and writes it", async () => {
  const { map, storage } = memoryStorage();
  const journal = localJournal(storage, () => {});
  const scriptHash = hex.encode(SCRIPT_HASH);
  const sdk = new QsbClient({
    baseUrl: "https://qsb.test", signer: { address: deposit.address, publicKey: hex.encode(deposit.publicKey), signPsbt() {} },
    authorizations: journal, custody: { confirmVault() {}, authorizeWithdrawal() {} }, credentials: { get() {} },
  } as never);
  const fromSdk = () => (sdk as unknown as { signing: { currentIntent(v: { scriptHash: string }): Promise<unknown> } }).signing.currentIntent({ scriptHash });
  const same = async (expected: { key: string; text?: string }) => {
    assert.deepEqual(await currentIntent(journal, scriptHash), expected);
    assert.deepEqual(await fromSdk(), expected);
  };
  await same({ key: `qsb-intent:mainnet:${scriptHash}` });
  for (const [n, key] of [`qsb-intent:mainnet:${scriptHash}`, `qsb-intent:mainnet:${scriptHash}:1`, `qsb-intent:mainnet:${scriptHash}:2`].entries()) {
    await journal.claim(key, `intent ${n}`);
    await same({ key, text: `intent ${n}` });
    // The solved result the SDK keeps beside an intent, from 0.1.0-rc.4, isn't another intent.
    await journal.claim(`${key}:solved`, `solved ${n}`);
    await same({ key, text: `intent ${n}` });
    await journal.claim(`${key}:cancelled`, hashOf(`intent ${n}`));
  }
  await same({ key: `qsb-intent:mainnet:${scriptHash}:3` });
  // A cancellation record for other text stops both, rather than freeing or reviving an intent.
  map.set(`qsb-journal:qsb-intent:mainnet:${scriptHash}:1:cancelled`, hashOf("another"));
  await assert.rejects(currentIntent(journal, scriptHash), /damaged/);
  await assert.rejects(fromSdk(), /doesn't match/);

  await (sdk as unknown as { recordDeposit(v: { scriptHash: string }, p: { txid: string; vout: number }): Promise<void> }).recordDeposit({ scriptHash }, { txid: FUNDING.txid, vout: 0 });
  assert.equal(await journal.get(depositKey(scriptHash)), JSON.stringify({ txid: FUNDING.txid, vout: 0 }));
});

test("a withdrawal stuck below the minimum fee can be cancelled and replaced", async () => {
  const f = flow({ job: null, rates: { slipstream_rate: 5, submit_fee_rate: 5 } });
  const old = schemaOrderedJson(manifestFor(3_000n));
  f.map.set(f.journalKey, old);
  await assert.rejects(f.backend.quoteWithdrawal(DESTINATION, quiet), /Wait for fees to drop, or cancel it/);

  await f.backend.cancelWithdrawal(quiet);
  assert.deepEqual(f.log, [`cancel ${VAULT_ID}`]);
  assert.equal(f.map.get(f.journalKey), old, "the journal is never rewritten");
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "in-vault");
  assert.equal(view.destination, undefined);

  // Any address, at today's fee.
  const quote = await f.backend.quoteWithdrawal(P2TR_DESTINATION, quiet);
  await f.backend.withdraw(quote, quiet);
  assert.deepEqual(f.log.slice(1), [`create ${JSON.stringify({ vaultId: VAULT_ID, destination: P2TR_DESTINATION, feeRate: "10", funding: DEPOSIT, costAccepted: true })}`]);
  assert.equal(JSON.parse(f.map.get(`${f.journalKey}:1`)!).destination, P2TR_DESTINATION);
  assert.equal(f.map.get(f.journalKey), old);
});

test("a payout changed by the SDK is blocked for a replacement withdrawal too", async () => {
  const f = flow({ job: null, changeManifest: true });
  f.map.set(f.journalKey, schemaOrderedJson(manifestFor(3_000n)));
  await f.backend.cancelWithdrawal(quiet);
  const quote = await f.backend.quoteWithdrawal(DESTINATION, quiet);
  await assert.rejects(f.backend.withdraw(quote, quiet), /changed after review/);
  assert.equal(f.map.get(`${f.journalKey}:1`), undefined);
});

test("a cancellation QSB didn't confirm keeps the saved withdrawal", async () => {
  for (const [code, expected] of [["withdrawal_cancel_unconfirmed", /still stands/], ["withdrawal_exists", /already has a withdrawal/]] as const) {
    const f = flow({ job: null, cancelFails: code });
    f.map.set(f.journalKey, schemaOrderedJson(manifestFor(10_000n)));
    await assert.rejects(f.backend.cancelWithdrawal(quiet), expected);
    assert.equal(f.map.get(`${f.journalKey}:cancelled`), undefined);
    const view = (await f.backend.snapshot(quiet)).vault!;
    assert.equal(view.step, "withdrawal-not-started");
    assert.equal(view.destination, DESTINATION);
  }
});

test("a quote reviewed before the saved withdrawal was cancelled can't start one", async () => {
  const f = flow({ job: null });
  f.map.set(f.journalKey, schemaOrderedJson(manifestFor(10_000n)));
  const quote = await f.backend.quoteWithdrawal(DESTINATION, quiet);
  await f.backend.cancelWithdrawal(quiet);
  await assert.rejects(f.backend.withdraw(quote, quiet), /Review the withdrawal/);
  // Cancelled in another tab: this page still holds the review.
  const g = flow({ job: null });
  const saved = schemaOrderedJson(manifestFor(10_000n));
  g.map.set(g.journalKey, saved);
  const stale = await g.backend.quoteWithdrawal(DESTINATION, quiet);
  g.map.set(`${g.journalKey}:cancelled`, hashOf(saved));
  await assert.rejects(g.backend.withdraw(stale, quiet), /changed\. Review it again/);
  assert.deepEqual(g.log, []);
});

test("a replacement started in another browser is taken back beside the cancelled one", async () => {
  const m = manifestFor(10_000n);
  const f = flow({ job: { status: "awaiting_authorization", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) } });
  const old = schemaOrderedJson(manifestFor(3_000n, { idempotencyKey: "33333333-3333-4333-8333-333333333333" }));
  f.map.set(f.journalKey, old);
  f.map.set(`${f.journalKey}:cancelled`, hashOf(old));
  assert.equal((await f.backend.snapshot(quiet)).vault!.fromElsewhere, hashOf(schemaOrderedJson(m)));
  await f.backend.finishWithdrawal(quiet, hashOf(schemaOrderedJson(m)));
  assert.equal(f.map.get(`${f.journalKey}:1`), schemaOrderedJson(m));
  assert.equal(f.map.get(f.journalKey), old);
  assert.deepEqual(f.log, ["assemble", "submit"]);
});

test("a saved withdrawal QSB never got gives way to the one QSB has", async () => {
  const m = manifestFor(10_000n);
  const job = { status: "awaiting_authorization", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) };
  const old = schemaOrderedJson(manifestFor(9_000n, { idempotencyKey: "33333333-3333-4333-8333-333333333333" }));
  const f = flow({ job });
  f.map.set(f.journalKey, old);
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "ready-to-approve");
  assert.equal(view.fromElsewhere, hashOf(schemaOrderedJson(m)), "the user is asked to check the address");
  const saved = JSON.parse(old);
  assert.deepEqual(view.savedWithdrawal, { id: hashOf(old), destination: saved.destination, payoutSats: BigInt(saved.outputValue) });
  // Checking the other one isn't choosing it: the saved one is given up only by name.
  for (const replaces of [undefined, hashOf(schemaOrderedJson(m))]) {
    await assert.rejects(f.backend.finishWithdrawal(quiet, hashOf(schemaOrderedJson(m)), replaces), /isn't the one saved in this browser/);
    assert.deepEqual(f.log, []);
  }
  await f.backend.finishWithdrawal(quiet, hashOf(schemaOrderedJson(m)), hashOf(old));
  assert.deepEqual(f.log, [`cancel ${VAULT_ID}`, "assemble", "submit"]);
  assert.equal(f.map.get(`${f.journalKey}:cancelled`), hashOf(old));
  assert.equal(f.map.get(`${f.journalKey}:1`), schemaOrderedJson(m));

  // Nothing is taken over, or asked of the Ledger, unless QSB confirms the cancellation and its job checks out.
  const unconfirmed = flow({ job: { ...job }, cancelFails: "withdrawal_cancel_unconfirmed" });
  unconfirmed.map.set(unconfirmed.journalKey, old);
  await assert.rejects(unconfirmed.backend.finishWithdrawal(quiet, hashOf(schemaOrderedJson(m)), hashOf(old)), /Try approving again/);
  assert.deepEqual(unconfirmed.log, [`cancel ${VAULT_ID}`]);
  const forged = flow({ job: { ...job, manifestHash: "00".repeat(32) } });
  forged.map.set(forged.journalKey, old);
  assert.equal((await forged.backend.snapshot(quiet)).vault!.step, "failed");
  await assert.rejects(forged.backend.finishWithdrawal(quiet), /doesn't check out/);
  assert.deepEqual(forged.log, []);
  assert.equal(forged.map.get(`${forged.journalKey}:cancelled`), undefined);
});

test("a withdrawal that changed after the page showed it isn't approved", async () => {
  const mine = manifestFor(10_000n);
  const other = manifestFor(10_000n, { destination: P2TR_DESTINATION, outputScript: hex.encode(OutScript.encode(Address(NETWORK).decode(P2TR_DESTINATION))) });
  for (const saved of [schemaOrderedJson(mine), undefined]) {
    const f = flow({ job: { status: "awaiting_authorization", manifest: mine, manifestHash: hashOf(schemaOrderedJson(mine)) } });
    if (saved) f.map.set(f.journalKey, saved);
    const shown = (await f.backend.snapshot(quiet)).vault!;
    assert.equal(shown.destination, DESTINATION);
    Object.assign(f.job!, { manifest: other, manifestHash: hashOf(schemaOrderedJson(other)) });
    await assert.rejects(f.backend.finishWithdrawal(quiet, shown.fromElsewhere), /Check its address on this page/);
    // A check that was running at the click has read the change by now: the click was still on the first one.
    await f.backend.snapshot(quiet);
    await assert.rejects(f.backend.finishWithdrawal(quiet, shown.fromElsewhere), /Check its address on this page/);
    assert.deepEqual(f.log, [], "nothing is cancelled, assembled or sent");
    assert.equal(f.map.get(f.journalKey), saved);
  }
});

test("the SDK's error codes are shown in the user's words", async () => {
  for (const [code, expected] of [
    ["withdrawal_unconfirmed", /didn't confirm that the withdrawal started/],
    ["withdrawal_solver_changed", /Cancel it, then start a new one/],
    ["withdrawal_cancelled", /already cancelled/],
    ["refused_by_service", /is saved: start it later, or cancel it/],
    ["deposit_refused", /Don't approve or send another one/],
    ["submission_uncertain", /may have been sent/],
  ] as const) {
    const f = flow({ job: null, createFails: code });
    f.map.set(f.journalKey, schemaOrderedJson(manifestFor(10_000n)));
    const quote = await f.backend.quoteWithdrawal(DESTINATION, quiet);
    await assert.rejects(f.backend.withdraw(quote, quiet), expected);
  }
});

test("a recovered vault without a Ledger record names the deposit checked on Bitcoin", async () => {
  const f = flow({ restored: true, job: null });
  await f.backend.recoverVault!(0, RECOVERY_ATTESTATION, quiet);
  await f.backend.withdraw(await f.backend.quoteWithdrawal(DESTINATION, quiet), quiet);
  assert.deepEqual(f.log, ["funding-tx", "outspend", "funding-tx", "outspend",
    `create ${JSON.stringify({ vaultId: VAULT_ID, destination: DESTINATION, feeRate: "10", funding: DEPOSIT, costAccepted: true })}`]);
});

test("without a deposit on the Ledger's record, the SDK is left to its own journal", async () => {
  const f = flow({ job: null, record: { funding: null } });
  await f.backend.withdraw(await f.backend.quoteWithdrawal(DESTINATION, quiet), quiet);
  assert.deepEqual(f.log, [`create ${JSON.stringify({ vaultId: VAULT_ID, destination: DESTINATION, feeRate: "10", costAccepted: true })}`]);
});

test("a vault whose signed deposit was refused offers its bitcoin back, not another deposit", async () => {
  const f = flow({ vault: { status: "unfunded", funding: undefined }, utxos: [{ txid: "aa".repeat(32), vout: 0, value: "500000" }] });
  assert.equal((await f.backend.snapshot(quiet)).vault!.step, "ready-to-deposit");
  f.map.set(`qsb-journal:${depositKey(hex.encode(SCRIPT_HASH))}`, JSON.stringify(DEPOSIT));
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "deposit-closed");
  assert.equal(view.refundableSats, 500_000n);
});

test("a vault still opens, with its refund, when the browser stores nothing", async () => {
  const f = flow({ storageBlocked: true, vault: { status: "unfunded", funding: undefined }, utxos: [{ txid: "aa".repeat(32), vout: 0, value: "500000" }] });
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "ready-to-deposit");
  assert.equal(view.refundableSats, 500_000n);
});

test("a higher fee floor requires review of a fresh quote before starting a search", async () => {
  const rates = { slipstream_rate: 5, submit_fee_rate: 5 };
  const f = flow({ rates });
  const quote = await f.backend.quoteWithdrawal(DESTINATION, quiet);
  rates.slipstream_rate = 12;
  await assert.rejects(f.backend.withdraw(quote, quiet), /minimum network fee rose/);
  assert.deepEqual(f.log, []);
  assert.equal(f.map.get(f.journalKey), undefined);
  const updated = await f.backend.quoteWithdrawal(DESTINATION, quiet);
  assert.ok(updated.feeSats > quote.feeSats);
});

test("a payout changed by the SDK is blocked before the journal or job is written", async () => {
  const f = flow({ changeManifest: true });
  const quote = await f.backend.quoteWithdrawal(DESTINATION, quiet);
  await assert.rejects(f.backend.withdraw(quote, quiet), /changed after review/);
  assert.equal(f.map.get(f.journalKey), undefined);
  assert.deepEqual(f.log, []);
});

const { RECOVERY_ATTESTATION } = await import("../src/qsb/backend.ts");

test("a restored Ledger can recover a registered vault and continue its exact job", async () => {
  const m = manifestFor(10_000n);
  const f = flow({ restored: true, job: { status: "awaiting_authorization", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) } });
  assert.equal((await f.backend.snapshot(quiet)).vault, null);
  await assert.rejects(f.backend.recoverVault!(0, "", quiet), /Type the recovery statement/);
  await f.backend.recoverVault!(0, RECOVERY_ATTESTATION, quiet);
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.recovered, true);
  assert.equal(view.step, "ready-to-approve");
  await assert.rejects(f.backend.deposit(10_000n, quiet), /can't take new deposits/);
  await f.backend.finishWithdrawal(quiet, hashOf(schemaOrderedJson(m)));
  assert.deepEqual(f.log, ["funding-tx", "outspend", "assemble", "submit"]);
  assert.equal(f.map.get(f.journalKey), schemaOrderedJson(m));
});

test("recovery refuses an unknown script and fails closed before signing a spent output", async () => {
  const wrong = flow({ restored: true, vault: { scriptHex: "52" } });
  await assert.rejects(wrong.backend.recoverVault!(0, RECOVERY_ATTESTATION, quiet), /no registered vault matching/);
  const spent = flow({ restored: true, spent: true });
  await spent.backend.recoverVault!(0, RECOVERY_ATTESTATION, quiet);
  await assert.rejects(spent.backend.quoteWithdrawal(DESTINATION, quiet), /already shows a spend/);
  assert.deepEqual(spent.log, ["funding-tx", "outspend"]);
  assert.equal(spent.map.get(spent.journalKey), undefined);
});

test("H2: a failed withdrawal isn't restarted: it needs the operator", async () => {
  const f = flow({ job: { status: "failed", error: "Search range exhausted", manifest: manifestFor(10_000n) } });
  assert.equal((await f.backend.snapshot(quiet)).vault!.step, "failed");
  await assert.rejects(f.backend.quoteWithdrawal(DESTINATION, quiet), /operator/);
  assert.ok(!f.log.some((l) => l.startsWith("create")));
});

test("M2: below MARA's floor, the Ledger is never asked and the screen waits for fees", async () => {
  const m = manifestFor(3_000n);
  const f = flow({ job: { status: "awaiting_authorization", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) }, rates: { slipstream_rate: 5, submit_fee_rate: 1, market_rate: 1 } });
  f.map.set(f.journalKey, schemaOrderedJson(m));
  assert.equal((await f.backend.snapshot(quiet)).vault!.step, "waiting-for-fees");
  await assert.rejects(f.backend.finishWithdrawal(quiet), /fees drop/);
  assert.deepEqual(f.log, [], "no assembly, no submission");
  assert.ok(!f.hints.includes(withdrawHint), "no Ledger approval");
});

test("M5: a deposit the Ledger didn't record stops before any search or approval", async () => {
  const other = { txid: new Uint8Array(32).fill(9), vout: 0, value: 500_000n };
  const fresh = flow({ job: null, record: { funding: other } });
  assert.equal((await fresh.backend.snapshot(quiet)).vault!.step, "failed");
  await assert.rejects(fresh.backend.quoteWithdrawal(DESTINATION, quiet), /isn't the one your Ledger recorded/);
  assert.deepEqual(fresh.log, [], "no withdrawals.create");

  const m = manifestFor(10_000n);
  const ready = flow({ job: { status: "awaiting_authorization", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) }, record: { funding: other } });
  ready.map.set(ready.journalKey, schemaOrderedJson(m));
  await assert.rejects(ready.backend.finishWithdrawal(quiet), /isn't the one your Ledger recorded/);
  assert.deepEqual(ready.log, [], "no withdrawals.assemble");
});

test("H1: a withdrawal started elsewhere is taken back exactly from QSB's job, then approved", async () => {
  const m = manifestFor(10_000n);
  const f = flow({ job: { status: "awaiting_authorization", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) } });
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "ready-to-approve");
  assert.equal(view.fromElsewhere, hashOf(schemaOrderedJson(m)));
  assert.equal(view.destination, DESTINATION);

  await f.backend.finishWithdrawal(quiet, hashOf(schemaOrderedJson(m)));
  assert.equal(f.map.get(f.journalKey), schemaOrderedJson(m), "the SDK's exact journal value");
  assert.equal(f.persisted(), 1, "the browser is asked to keep the journal");
  assert.deepEqual(f.log, ["assemble", "submit"]);
  // Submit said "uncertain": the screen doesn't claim it was sent.
  assert.equal((await f.backend.snapshot(quiet)).vault!.step, "checking-send");
});

test("H1: a job that doesn't check out is never taken back", async () => {
  const m = manifestFor(10_000n);
  const tampered = flow({ job: { status: "awaiting_authorization", manifest: { ...m, destination: DESTINATION }, manifestHash: "00".repeat(32) } });
  assert.equal((await tampered.backend.snapshot(quiet)).vault!.step, "failed");
  await assert.rejects(tampered.backend.finishWithdrawal(quiet), /another browser/);
  assert.equal(tampered.map.get(tampered.journalKey), undefined);
  assert.deepEqual(tampered.log, []);

  const job = { id: JOB_ID, manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) };
  const vault = { id: VAULT_ID, funding: FUNDING };
  const allocated = { state: "allocated" as const, funding: { txid: FUNDING_TXID_INTERNAL, vout: 0, value: 500_000n } };
  assert.equal(reclaimProblem(allocated, vault, job), undefined);
  assert.equal(reclaimProblem({ state: "allocated", funding: null }, vault, job), undefined);
  assert.equal(reclaimProblem({ ...allocated, state: "exposed" }, vault, job), undefined);
  assert.ok(reclaimProblem({ state: "exposed", funding: null }, vault, job), "exposed needs the same recorded funding");
  assert.ok(reclaimProblem({ ...allocated, state: "unknown" }, vault, job));
  assert.ok(reclaimProblem({ ...allocated, state: "retired" }, vault, job));
  assert.ok(reclaimProblem(allocated, { id: VAULT_ID, funding: { ...FUNDING, vout: 1 } }, job), "QSB's vault funding must match");
  assert.ok(reclaimProblem(allocated, vault, { ...job, id: "33333333-3333-4333-8333-333333333333" }));
});

test("canonicalIntent rebuilds the SDK's schema-ordered JSON from any key order", () => {
  const m = manifestFor(10_000n);
  assert.equal(canonicalIntent(m as never), schemaOrderedJson(m));
  const { solverReleaseId: _, ...noRelease } = m;
  assert.equal(canonicalIntent(noRelease as never), schemaOrderedJson(m).replace(',"solverReleaseId":"pqb-release-1"', ""));
});

test("M3: a submitted withdrawal follows QSB's status, and only confirmation finishes the vault", async () => {
  const m = manifestFor(10_000n);
  const base = { status: "submitted", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)), txid: "f".repeat(64) };
  const uncertain = flow({ job: base, status: { job: base, submissionStatus: "uncertain" } });
  assert.equal((await uncertain.backend.snapshot(quiet)).vault!.step, "checking-send");
  const sending = flow({ job: base, status: { job: base, submissionStatus: "submitted" } });
  const view = (await sending.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "sending");
  assert.equal(view.txid, "f".repeat(64));
  const confirmed = flow({ job: base, status: { job: { ...base, status: "confirmed" }, includedTxid: "f".repeat(64) } });
  assert.equal((await confirmed.backend.snapshot(quiet)).vault!.step, "sent");
  // Checked at most once a minute.
  await sending.backend.snapshot(quiet);
  assert.deepEqual(sending.log, ["status"]);
});

test("M4: a paused search can be continued", async () => {
  const f = flow({ job: { status: "paused", manifest: manifestFor(10_000n) } });
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.deepEqual([view.step, view.canResume], ["paused", true]);
  await f.backend.resumeWithdrawal(quiet);
  assert.deepEqual(f.log, ["resume"]);

  const stuck = flow({ job: { status: "paused", error: "Submission outcome unknown. Reconcile compute provider before resuming.", manifest: manifestFor(10_000n) } });
  assert.equal((await stuck.backend.snapshot(quiet)).vault!.canResume, false);
  await assert.rejects(stuck.backend.resumeWithdrawal(quiet), /operator/);
  assert.deepEqual(stuck.log, []);
});

test("a failed signed deposit resend stays available until its outcome is known", async () => {
  const f = flow({ vault: { status: "unfunded", funding: undefined }, resubmitFails: 1,
    utxos: [{ txid: "aa".repeat(32), vout: 0, value: "500000" }] });
  f.map.set(`qsb-pending:${VAULT_ID}`, pendingDepositSpending([{ txid: "aa".repeat(32), vout: 0 }]));
  assert.equal((await f.backend.snapshot(quiet)).vault!.step, "deposit-retry");
  assert.ok(!f.log.includes("resubmit"));
  await assert.rejects(f.backend.retryDeposit(quiet), /confirm the resend/);
  assert.equal((await f.backend.snapshot(quiet)).vault!.step, "deposit-retry");
  await assert.rejects(f.backend.retryDeposit(quiet), /fee too low/);
  assert.equal(f.log.filter((line) => line === "resubmit").length, 2);
  const after = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(after.step, "deposit-closed");
  assert.match(after.detail ?? "", /fee too low/);
});

test("a submitted deposit can resend the service's transaction without browser storage", async () => {
  const f = flow({ vault: { status: "submitted" }, resendable: true, resubmitFails: 1 });
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "depositing");
  assert.equal(view.canRetryDeposit, true);
  await assert.rejects(f.backend.retryDeposit(quiet), /confirm the resend/);
  assert.equal((await f.backend.snapshot(quiet)).vault!.canRetryDeposit, true);
});

test("M6: bitcoin left at the deposit address after the deposit is shown", async () => {
  const f = flow({ job: null, utxos: [{ txid: "cc".repeat(32), vout: 1, value: "12000" }] });
  assert.equal((await f.backend.snapshot(quiet)).vault!.leftoverSats, 12_000n);
  const none = flow({ job: null });
  assert.equal((await none.backend.snapshot(quiet)).vault!.leftoverSats, undefined);
});

// ---- Refunds. ----

const { refundVsize, refundQuote, refundableUtxos, refundScript, verifyRefund } = await import("../src/qsb/ledgerBackend.ts");
const { p2tr, p2pkh } = await import("@scure/btc-signer");
const P2TR_DESTINATION = p2tr(secp256k1.getPublicKey(secp256k1.utils.randomSecretKey(), true).subarray(1), undefined, NETWORK).address!;

test("a refund's vsize and fee: P2WPKH inputs, one output sized by the destination", () => {
  // n = 1 to P2WPKH (22-byte script): base = 4 + 1 + 41 + 1 + 8 + 1 + 22 + 4 = 82, witness = 2 + 108.
  assert.equal(refundVsize(1, 22), Math.ceil((82 * 4 + 110) / 4));
  assert.equal(refundVsize(1, 22), 110);
  // To P2TR (34-byte script): 12 bytes more.
  assert.equal(refundVsize(1, 34), 122);
  // Three inputs to P2TR: base = 4 + 1 + 123 + 1 + 8 + 1 + 34 + 4 = 176, witness = 2 + 324.
  assert.equal(refundVsize(3, 34), Math.ceil((176 * 4 + 326) / 4));
  assert.deepEqual(refundQuote([40_000n, 60_000n], 22, 2_500n), { total: 100_000n, fee: 445n, vsize: 178, amount: 99_555n });
  // n = 2 to P2WPKH: base = 4 + 1 + 82 + 1 + 8 + 1 + 22 + 4 = 123, witness = 2 + 216: ceil(710 / 4) = 178; 178 × 2.5 = 445.

  // An upper bound on a real signed refund, within a byte per input.
  for (const [n, to] of [[1, DESTINATION], [3, P2TR_DESTINATION], [8, DESTINATION]] as const) {
    const tx = new Transaction(opts);
    for (let i = 0; i < n; i++)
      tx.addInput({ txid: sha256(Uint8Array.of(i)), index: 0, witnessUtxo: { amount: 10_000n, script: p2wpkh(publicKey, NETWORK).script } });
    tx.addOutputAddress(to, 1_000n, NETWORK);
    for (let i = 0; i < n; i++) tx.signIdx(key, i);
    tx.finalize();
    const scriptLength = tx.getOutput(0).script!.length;
    assert.ok(tx.vsize <= refundVsize(n, scriptLength), `${n} inputs`);
    assert.ok(refundVsize(n, scriptLength) - tx.vsize <= n);
  }
});

test("a refund goes only to another valid mainnet address", () => {
  const own = { depositScript: p2wpkh(publicKey, NETWORK).script, vaultScript: new Uint8Array(SCRIPT_LEN).fill(0x51) };
  assert.equal(refundScript(DESTINATION, own).length, 22);
  assert.equal(refundScript(P2TR_DESTINATION, own).length, 34);
  assert.throws(() => refundScript(deposit.address, own), /own address/);
  for (const bad of ["", "bc1qnotanaddress", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "1BoatSLRHtKNngkdXEeobR76b53LETtpyX"])
    assert.throws(() => refundScript(bad, own), Plain, bad);
});

test("what's refundable leaves out a pending deposit's inputs, and keeps the 8 largest", () => {
  const utxos = Array.from({ length: 10 }, (_, i) => ({ txid: hex.encode(sha256(Uint8Array.of(i))), vout: i % 2, value: String((i + 1) * 1000) }));
  const picked = refundableUtxos(utxos, [{ txid: utxos[9].txid.toUpperCase(), vout: 1 }]);
  assert.equal(picked.length, 8);
  assert.ok(!picked.includes(utxos[9]), "the reserved output is left out");
  assert.deepEqual(picked.map((u) => u.value), ["9000", "8000", "7000", "6000", "5000", "4000", "3000", "2000"]);
});

/** Outputs at the deposit address, with the previous transactions the service holds for them. */
function depositOutputs(values: bigint[]) {
  const previous = new Map<string, Uint8Array>();
  const utxos = values.map((value, i) => {
    const prev = previousTx(value, 100 + i);
    previous.set(prev.id, prev.toBytes(true, true));
    return { txid: prev.id, vout: 0, value: value.toString() };
  });
  return { utxos, previous };
}

/** A signed deposit spending `inputs`, as the SDK keeps it. */
function pendingDepositSpending(inputs: { txid: string; vout: number }[]) {
  const tx = new Transaction({ ...opts, version: 2 });
  for (const i of inputs) tx.addInput({ txid: i.txid, index: i.vout });
  tx.addOutput({ amount: 1_000n, script: new Uint8Array(SCRIPT_LEN).fill(0x51) });
  return JSON.stringify({ txid: tx.id, amount: "1000", rawTxHex: hex.encode(tx.unsignedTx) });
}

test("nothing is refundable while a deposit is pending; a pending deposit's inputs are never refunded", async () => {
  const { utxos, previous } = depositOutputs([200_000n, 50_000n]);
  const depositing = flow({ vault: { status: "unfunded", funding: undefined }, record: { funding: null }, utxos, previous });
  depositing.map.set(`qsb-pending:${VAULT_ID}`, pendingDepositSpending([utxos[0]]));
  const view = (await depositing.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "deposit-retry");
  assert.equal(view.refundableSats, undefined);
  depositing.map.set(`qsb-pending:${VAULT_ID}`, pendingDepositSpending([utxos[0]]));
  await assert.rejects(sendBack(depositing.backend, DESTINATION), /deposit is on its way/);
  assert.equal(depositing.refundCalls.length, 0);

  // A funded vault whose browser still holds the old deposit: its input stays out of a refund.
  const funded = flow({ job: null, utxos, previous });
  funded.map.set(`qsb-pending:${VAULT_ID}`, pendingDepositSpending([utxos[0]]));
  assert.equal((await funded.backend.snapshot(quiet)).vault!.refundableSats, 50_000n);
  await sendBack(funded.backend, DESTINATION);
  assert.deepEqual(Transaction.fromRaw(funded.refundCalls[0].unsigned, opts).getInput(0).txid, hex.decode(utxos[1].txid));

  // Before funding, with no deposit pending, everything there can go back.
  const unfunded = flow({ vault: { status: "unfunded", funding: undefined }, record: { funding: null }, utxos, previous });
  const ready = (await unfunded.backend.snapshot(quiet)).vault!;
  assert.equal(ready.refundableSats, 250_000n);
  // Dust after the fee: not offered.
  const dust = flow({ job: null, ...depositOutputs([700n]) });
  assert.equal((await dust.backend.snapshot(quiet)).vault!.refundableSats, undefined);
  await assert.rejects(sendBack(dust.backend, DESTINATION), /too little/);
});

test("a refund to the deposit address or a bad address never reaches the Ledger", async () => {
  const f = flow({ job: null, ...depositOutputs([100_000n]) });
  await assert.rejects(sendBack(f.backend, deposit.address), /own address/);
  await assert.rejects(sendBack(f.backend, "bc1qnope"), /isn't a Bitcoin address/);
  assert.equal(f.refundCalls.length, 0);
  assert.equal(f.broadcasts.length, 0);
});

test("a refund is signed on the Ledger, verified, broadcast, and shown until it confirms", async () => {
  const { utxos, previous } = depositOutputs([30_000n, 80_000n]);
  const f = flow({ job: null, utxos, previous, rates: { slipstream_rate: 7, submit_fee_rate: 1, market_rate: 3.5 } });
  const { txid } = await sendBack(f.backend, P2TR_DESTINATION);
  assert.ok(f.hints.includes("Check the address and amount on your Ledger, then approve."));
  assert.equal(f.refundCalls.length, 1);
  assert.equal(f.broadcasts.length, 1);

  const tx = Transaction.fromRaw(hex.decode(f.broadcasts[0]), opts);
  assert.equal(tx.id, txid);
  assert.equal(tx.version, 2);
  assert.equal(tx.lockTime, 0);
  assert.equal(tx.inputsLength, 2);
  assert.equal(tx.outputsLength, 1);
  // Largest first; fee at the market rate (3.5 sat/vB) on the P2TR estimate.
  const fee = (BigInt(refundVsize(2, 34)) * 3_500n + 999n) / 1000n;
  assert.equal(tx.getOutput(0).amount, 110_000n - fee);
  assert.equal(hex.encode(tx.getOutput(0).script!), hex.encode(OutScript.encode(Address(NETWORK).decode(P2TR_DESTINATION))));
  for (let i = 0; i < 2; i++) {
    const input = tx.getInput(i);
    assert.equal(input.sequence, 0xfffffffd);
    const [signature, witnessKey] = input.finalScriptWitness!;
    assert.deepEqual(witnessKey, publicKey);
    const amount = BigInt(utxos.find((u) => u.txid === hex.encode(input.txid!))!.value);
    // BIP-143 over the P2PKH scriptCode, SIGHASH_ALL.
    const digest = tx.preimageWitnessV0(i, p2pkh(publicKey, NETWORK).script, 1, amount);
    assert.ok(secp256k1.verify(signature.subarray(0, -1), digest, publicKey, { prehash: false, format: "der" }), `input ${i}`);
  }
  assert.ok(f.map.has(`qsb-refund:${deposit.address}`), "kept in localStorage");

  // Until it confirms, the snapshot shows it and nothing else is refundable or waiting.
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.refundTxid, txid);
  assert.equal(view.refundableSats, undefined);
  assert.equal(view.leftoverSats, undefined);
  await assert.rejects(sendBack(f.backend, P2TR_DESTINATION), /already sent back/);

  // Confirmed: its inputs left the deposit address, and it's forgotten.
  utxos.length = 0;
  const after = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(after.refundTxid, undefined);
  assert.ok(!f.map.has(`qsb-refund:${deposit.address}`));
});

test("a failed broadcast is retried with the same bytes, without asking the Ledger again", async () => {
  let fail = true;
  const { utxos, previous } = depositOutputs([100_000n]);
  const f = flow({
    job: null,
    utxos,
    previous,
    broadcast: (raw) => (fail ? new Response("Service Unavailable", { status: 503 }) : new Response(Transaction.fromRaw(hex.decode(raw), opts).id)),
  });
  await assert.rejects(sendBack(f.backend, DESTINATION), (e: Error) => e instanceof Plain && /same transaction is resent/.test(e.message) && !!e.cause);
  assert.equal((await f.backend.snapshot(quiet)).vault!.refundTxid, undefined, "not shown as sent");
  await assert.rejects(sendBack(f.backend, P2TR_DESTINATION), /already approved sending it back to/);
  fail = false;
  const { txid } = await sendBack(f.backend, DESTINATION);
  assert.equal(f.refundCalls.length, 1, "one Ledger approval");
  assert.equal(f.broadcasts.length, 2);
  assert.equal(f.broadcasts[1], f.broadcasts[0], "identical bytes");
  assert.equal((await f.backend.snapshot(quiet)).vault!.refundTxid, txid);
});

test("a broadcast that answers another txid is refused", async () => {
  const f = flow({ job: null, ...depositOutputs([100_000n]), broadcast: () => new Response("ab".repeat(32)) });
  await assert.rejects(sendBack(f.backend, DESTINATION), /different transaction/);
  assert.equal((await f.backend.snapshot(quiet)).vault!.refundTxid, undefined);
});

test("verifyRefund refuses a signature by another key", () => {
  const tx = new Transaction(opts);
  tx.addInput({ txid: sha256(Uint8Array.of(1)), index: 0, witnessUtxo: { amount: 10_000n, script: p2wpkh(publicKey, NETWORK).script } });
  tx.addOutputAddress(DESTINATION, 9_000n, NETWORK);
  const signed = Transaction.fromRaw(tx.unsignedTx, opts);
  signed.updateInput(0, { witnessUtxo: { amount: 10_000n, script: p2wpkh(publicKey, NETWORK).script } });
  signed.signIdx(key, 0);
  const good = signed.getInput(0).partialSig![0][1];
  verifyRefund(tx, publicKey, [good]);
  const other = secp256k1.utils.randomSecretKey();
  const forged = Transaction.fromRaw(tx.unsignedTx, opts);
  forged.updateInput(0, { witnessUtxo: { amount: 10_000n, script: p2wpkh(secp256k1.getPublicKey(other, true), NETWORK).script } });
  forged.signIdx(other, 0);
  assert.throws(() => verifyRefund(tx, publicKey, [forged.getInput(0).partialSig![0][1]]), /doesn't verify/);
});

test("a mined deposit is checked with QSB, which then records it as confirmed", async () => {
  const f = flow({ job: null, vault: { status: "submitted" }, depositStatus: { status: "confirmed" } });
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.deepEqual(f.log, [`status ${VAULT_ID}`]);
  assert.equal(view.step, "in-vault");

  const unmined = flow({ job: null, vault: { status: "submitted" }, depositStatus: { status: "submitted" } });
  assert.equal((await unmined.backend.snapshot(quiet)).vault!.step, "depositing");

  const confirmed = flow({ job: null });
  await confirmed.backend.snapshot(quiet);
  assert.ok(!confirmed.log.some((l) => l.startsWith("status")), "a confirmed vault isn't checked again");
});

test("an error this page doesn't recognise is shown with its cause", async () => {
  const { plain } = await import("../src/qsb/ledgerBackend.ts");
  const { ApiRequestError } = await import("@starknet-innovation/qsb-sdk");
  const show = (error: unknown) => plain(error, "It didn't work.").message;
  assert.equal(show(new Error("Wallet changed the transaction.")), "It didn't work. Details: Wallet changed the transaction.");
  assert.equal(show(new ApiRequestError("Chain unavailable.", 503, "chain_unavailable")), "It didn't work. Details: Chain unavailable. (HTTP 503, chain_unavailable)");
  // The Ledger kit's errors aren't Error instances.
  assert.equal(show({ _tag: "DeviceDisconnected", originalError: new Error("device closed") }), "It didn't work. Details: DeviceDisconnected: device closed");
  assert.equal(show(new PqbStatusError(0xb007)), "It didn't work. Details: QSB app refused the command: 0xb007 (UNSUPPORTED_LAYOUT)");
  assert.equal(show(undefined), "It didn't work.");
  assert.ok(show(new Error("x".repeat(5000))).length < 400);
  // Known errors keep their own words, and the original stays as the cause.
  assert.match(show(new PqbStatusError(0x6901)), /^Dismiss the status screen/);
  assert.match(show(new PqbStatusError(0x5515)), /^Your Ledger is locked/);
  assert.equal(show(new Plain("Already plain.")), "Already plain.");
  const cause = new Error("why");
  assert.equal(plain(cause, "It didn't work.").cause, cause);
});

test("a withdrawal pays only an address with an owner, and QSB's must pay the address it shows", async () => {
  const f = flow({ job: null });
  await assert.rejects(f.backend.quoteWithdrawal("bc1pfeessrawgf", quiet), /isn't a Bitcoin address this page can withdraw to/);
  const m = manifestFor(10_000n, { destination: P2TR_DESTINATION });
  const other = flow({ job: { status: "awaiting_authorization", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) } });
  assert.match((await other.backend.snapshot(quiet)).vault!.detail!, /isn't the one it pays/);
  await assert.rejects(other.backend.finishWithdrawal(quiet, hashOf(schemaOrderedJson(m))), /isn't the one it pays/);
  assert.deepEqual(other.log, []);
});

test("a saved withdrawal's damaged record stops the vault's withdrawal, not the page", async () => {
  const f = flow({ job: null });
  f.map.set(f.journalKey, "{}");
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.equal(view.step, "failed");
  assert.match(view.detail!, /record of your withdrawal is damaged/);
  await assert.rejects(f.backend.quoteWithdrawal(DESTINATION, quiet), /damaged/);
});

test("the finished withdrawal shows its exact fee, and its signed copy can be saved", async () => {
  const m = manifestFor(10_000n);
  const f = flow({ job: { status: "awaiting_authorization", manifest: m, manifestHash: hashOf(schemaOrderedJson(m)) } });
  f.map.set(f.journalKey, schemaOrderedJson(m));
  const view = (await f.backend.snapshot(quiet)).vault!;
  assert.deepEqual([view.feeSats, view.payoutSats, view.signedTxHex], [BigInt(m.fee), BigInt(m.outputValue), undefined]);
  await f.backend.finishWithdrawal(quiet);
  assert.equal((await f.backend.snapshot(quiet)).vault!.signedTxHex, "f00d");
});

test("a rate above 1,000 sat/vB is never signed", async () => {
  const rates = { slipstream_rate: 1_001, submit_fee_rate: 1, market_rate: 1_001 };
  const f = flow({ job: null, rates, ...depositOutputs([100_000_000n]) });
  await assert.rejects(f.backend.quoteRefund(DESTINATION, quiet), /far above normal/);
  await assert.rejects(f.backend.quoteWithdrawal(DESTINATION, quiet), /far above normal|too little|fees are higher/);
  assert.equal(f.refundCalls.length, 0);
  const m = manifestFor(200_000n, {});
  const far = { ...m, fee: (BigInt(withdrawalVsizeFor(22)) * 1_001n).toString() };
  const vault = { id: VAULT_ID, funding: FUNDING };
  assert.match(reclaimProblem({ state: "allocated", funding: null }, vault, { id: JOB_ID, manifest: far, manifestHash: hashOf(schemaOrderedJson(far)) })!, /far above normal/);
});

test("a deposit whose fee rose after the page showed it isn't signed", async () => {
  const rates = { slipstream_rate: 2, submit_fee_rate: 2 };
  const f = flow({ vault: { status: "unfunded", funding: undefined }, rates, ...depositOutputs([500_000n]) });
  const view = (await f.backend.snapshot(quiet)).vault!;
  const quote = sweepQuote([500_000n], SCRIPT_LEN, 4_000n);
  assert.deepEqual([view.step, view.feeSats, view.payoutSats], ["ready-to-deposit", quote.fee, quote.amount]);
  rates.slipstream_rate = 3;
  await assert.rejects(f.backend.deposit(view.feeSats!, quiet), /more than this page showed/);
});

test("a refund is signed exactly as reviewed, or not at all", async () => {
  const outputs = depositOutputs([100_000n]);
  const rates = { slipstream_rate: 5, submit_fee_rate: 5 };
  const f = flow({ job: null, rates, ...outputs });
  const quote = await f.backend.quoteRefund(DESTINATION, quiet);
  assert.equal(quote.feeSats + quote.payoutSats, 100_000n);
  await assert.rejects(f.backend.refund({ ...quote }, quiet), /Review the network fee again/);
  rates.submit_fee_rate = 900;
  const more = depositOutputs([100_000n, 70_000n]);
  outputs.utxos.push(more.utxos[1]);
  await assert.rejects(f.backend.refund(quote, quiet), /deposit address changed/);
  outputs.utxos.pop();
  await f.backend.refund(quote, quiet);
  assert.equal(Transaction.fromRaw(hex.decode(f.broadcasts[0]), opts).getOutput(0).amount, quote.payoutSats);
});

test("a stored refund that the deposit key didn't sign is dropped", async () => {
  const { utxos, previous } = depositOutputs([100_000n]);
  const signed = flow({ job: null, utxos, previous });
  await sendBack(signed.backend, DESTINATION);
  const recordKey = `qsb-refund:${deposit.address}`;
  const good = JSON.parse(signed.map.get(recordKey)!);
  const tx = Transaction.fromRaw(hex.decode(good.hex), opts);
  const [signature, witnessKey] = tx.getInput(0).finalScriptWitness!;
  const bad = signature.slice();
  bad[10] ^= 1;
  tx.updateInput(0, { finalScriptWitness: [bad, witnessKey] }, true);
  for (const record of [{ ...good, hex: hex.encode(tx.toBytes(true, true)) }, { ...good, amount: "1" }, { ...good, destination: P2TR_DESTINATION }, { broadcast: true }]) {
    const f = flow({ job: null, utxos, previous });
    f.map.set(recordKey, JSON.stringify(record));
    const view = (await f.backend.snapshot(quiet)).vault!;
    assert.deepEqual([view.refundTxid, view.refundableSats], [undefined, 100_000n]);
  }
  const kept = flow({ job: null, utxos, previous });
  kept.map.set(recordKey, JSON.stringify(good));
  assert.equal((await kept.backend.snapshot(quiet)).vault!.refundTxid, good.txid);
});
