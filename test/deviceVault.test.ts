// The device path (src/qsb/deviceVault.ts) against pqb's own seed-based path, byte for byte.
// A fake device answers from a full pqb lock built from a random seed, the way the PQB Ledger app
// derives a vault; the device path never sees that lock's secrets except what a disclosure carries.
// Run with: npm test
import assert from "node:assert/strict";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { CONSTRUCTION, assembleDisclosed, descriptorFor, readDeviceVault } from "../src/qsb/deviceVault.ts";
import { stagesFromLock } from "../src/vendor/pqb-core/grind.ts";
import { buildLock, type Lock } from "../src/vendor/pqb-core/lock.ts";
import { hex } from "../src/vendor/pqb-core/primitives.ts";
import { assemble, cosigSign, pinFields } from "../src/vendor/pqb-core/spend.ts";
import { serializeTx, type Tx } from "../src/vendor/pqb-core/tx.ts";
import type { PqbApp } from "../src/vendor/pqb-ledger/app.ts";
import { commitmentRoot, legacySighashAll, verifyDisclosure, withdrawalTx } from "../src/vendor/pqb-ledger/pqb.ts";

const seed = crypto.getRandomValues(new Uint8Array(32));
const full = buildLock("PQB", seed, { version: CONSTRUCTION });
const d = full.detail;
const menus = [d.menu!, d.rmenu[0]!, d.rmenu[1]!];
const commitments = [...d.comm, ...d.menu!.comm, ...d.rmenu[0]!.comm, ...d.rmenu[1]!.comm, d.cosig.h160];

const fullStages = stagesFromLock(full);
/** Answers like the PQB Ledger app for vault 7 of this seed. */
const device = {
  async getCommitments() {
    return commitments.map((c) => c.slice());
  },
  async getVault() {
    return { root: commitmentRoot(commitments), scriptHash: sha256(full.script), status: "allocated", funded: false };
  },
  async getScript() {
    return full.script.slice();
  },
  async getMenuR(_v: number, stage: number) {
    return menus[stage].r;
  },
  async getMenuPoints(_v: number, stage: number, variant: number) {
    const st = fullStages[stage];
    const found = st.menuR!.variants.find((x) => ((x.add_n ? 2 : 0) | (x.odd ? 1 : 0)) === variant)!;
    return found.points.map((p) => secp256k1.Point.fromHex(p).toBytes(true));
  },
} as unknown as PqbApp;

/** What qsb-app registers for this seed: src/lib/pqb.ts publicState(lock). */
function qsbAppPublicState(lock: Lock) {
  return JSON.stringify({
    config: "PQB",
    version: lock.version,
    full_script_hex: hex(lock.script),
    round_table: lock.detail.dsig.map(hex),
    stages: stagesFromLock(lock).map((st) => ({
      menu: { r_inv: st.menuR!.r_inv.toString(), variants: st.menuR!.variants.map((v) => ({ add_n: v.add_n, odd: v.odd, points: v.points })) },
    })),
  });
}

test("the device's vault is this construction with its commitments swapped in", async () => {
  const vault = await readDeviceVault(device, 7);
  assert.equal(hex(vault.script), hex(full.script));
  assert.equal(vault.lock.sha256, full.sha256);
  // No secret of the seed made it into the device-path lock.
  assert.equal(vault.lock.detail.cosig.d, 0n);
  assert.ok(vault.lock.detail.wit.flat().every((w) => w.length === 0));
});

test("the descriptor is the one qsb-app builds from the seed", async () => {
  const vault = await readDeviceVault(device, 7);
  const descriptor = await descriptorFor(device, vault);
  assert.equal(descriptor.config, "PQB");
  assert.equal(descriptor.scriptHex, hex(full.script));
  assert.equal(descriptor.scriptHash, full.sha256);
  assert.equal(descriptor.publicStateJson, qsbAppPublicState(full));
});

test("the SDK takes the Ledger's descriptor, and refuses one with another menu constant", async () => {
  process.env.QSB_NETWORK ??= "mainnet";
  const { QsbClient } = await import("@starknet-innovation/qsb-sdk");
  const { NETWORK, p2wpkh } = await import("@scure/btc-signer");
  const publicKey = secp256k1.getPublicKey(seed, true);
  const posts: string[] = [];
  const confirmed: string[] = [];
  const claims: string[] = [];
  const sdk = new QsbClient({
    baseUrl: "https://qsb.test",
    signer: { address: p2wpkh(publicKey, NETWORK).address!, publicKey: hex(publicKey), signPsbt: async () => "" },
    authorizations: { get: async () => undefined, claim: async (key) => void claims.push(key) },
    custody: { confirmVault: async (v) => void confirmed.push(v.scriptHash), authorizeWithdrawal: async () => "" },
    credentials: { get: async () => "t".repeat(43) },
    fetch: (async (url: string, init?: RequestInit) => {
      if (init?.method === "POST") posts.push(new URL(url).pathname);
      return url.endsWith("/config") ? Response.json({ network: "mainnet" }) : Response.json({ vaults: [], vault: init?.body && JSON.parse(String(init.body)) });
    }) as unknown as typeof fetch,
  });
  const descriptor = await descriptorFor(device, await readDeviceVault(device, 7));
  for (const stage of [0, 1, 2]) {
    const state = JSON.parse(descriptor.publicStateJson);
    state.stages[stage].menu.r_inv = "2";
    await assert.rejects(sdk.vaults.create({ name: "v", descriptor: { ...descriptor, publicStateJson: JSON.stringify(state) } }), /construction's constant/);
  }
  assert.deepEqual([posts, confirmed, claims], [[], [], []]);
  // The Ledger's own passes every check: it is confirmed, recorded and sent to the service.
  await sdk.vaults.create({ name: "v", descriptor });
  assert.deepEqual(confirmed, [full.sha256]);
  assert.deepEqual(claims, [`qsb-policy:mainnet:${full.sha256}`]);
  assert.deepEqual(posts, ["/v1/vaults"]);
});

test("a script from another construction is refused", async () => {
  const other = buildLock("PQB", seed, { version: "v0" });
  const wrong = { ...device, getScript: async () => other.script, getVault: async () => ({ root: commitmentRoot(commitments), scriptHash: sha256(other.script) }) } as unknown as PqbApp;
  await assert.rejects(readDeviceVault(wrong, 7), /construction/);
});

test("the withdrawal assembled from a disclosure equals pqb's from the seed", async () => {
  const vault = await readDeviceVault(device, 7);
  // Any selection, picks and pin: this checks the assembly, not a solved puzzle.
  const round0 = [3, 11, 20, 33, 47, 58, 70, 99];
  const round1 = [0, 5, 18, 26, 41, 66, 80, 91, 108];
  const picks: [number, number, number] = [4, 9, 15];
  const pinNonce = 123456789n;
  const [locktime, sequence] = pinFields(pinNonce);
  const tx: Tx = {
    version: 1, locktime,
    vin: [{ txid: "ab".repeat(32), vout: 1, sequence, scriptSig: new Uint8Array() }],
    vout: [{ value: 90_000n, script: Uint8Array.of(0x00, 0x14, ...new Uint8Array(20).fill(7)) }],
  };
  const plan = {
    pinNonce, selection: [round0, round1], menuPick: { pin: picks[0], "0": picks[1], "1": picks[2] },
    hashPick: {}, puzzleKeys: {}, complete: true, stages: 3,
  };

  // The device's T and disclosure, as the app computes them.
  const t = withdrawalTx({
    version: 1, prevTxid: Uint8Array.from(Buffer.from("ab".repeat(32), "hex")).reverse(), vout: 1, sequence, lockTime: locktime,
    outputs: [{ amount: 90_000n, script: tx.vout[0].script }],
  });
  assert.equal(hex(t), hex(serializeTx(tx)));
  const z = BigInt("0x" + hex(legacySighashAll(t, full.script)));
  const disclosure = {
    round0Preimages: round0.map((j) => d.wit[0][j]),
    round1Preimages: round1.map((j) => d.wit[1][j]),
    menuSignatures: menus.map((m, k) => m.sigs[picks[k]]) as [Uint8Array, Uint8Array, Uint8Array],
    cosignature: cosigSign(d.cosig.d, z),
    Q: d.cosig.pk,
    transaction: t, binding: sha256(t), digest: new Uint8Array(32),
  };
  verifyDisclosure(commitments, { round0, round1, picks }, t, disclosure);

  const ours = assembleDisclosed(vault, tx, plan, picks, disclosure);
  const theirs = assemble(full, { txid: "ab".repeat(32), vout: 1, amount: 0 }, [], { ...plan, transaction: structuredClone(tx), inputIndex: 0 });
  assert.equal(ours.hex, theirs.hex);
  assert.equal(ours.simError, theirs.simError);
});

test("a co-signature over another transaction is refused", async () => {
  const vault = await readDeviceVault(device, 7);
  const round0 = [0, 1, 2, 3, 4, 5, 6, 7];
  const round1 = [8, 9, 10, 11, 12, 13, 14, 15, 16];
  const picks: [number, number, number] = [0, 0, 0];
  const [locktime, sequence] = pinFields(1n);
  const tx: Tx = { version: 1, locktime, vin: [{ txid: "cd".repeat(32), vout: 0, sequence, scriptSig: new Uint8Array() }],
    vout: [{ value: 1000n, script: Uint8Array.of(0x00, 0x14, ...new Uint8Array(20).fill(1)) }] };
  const disclosure = {
    round0Preimages: round0.map((j) => d.wit[0][j]), round1Preimages: round1.map((j) => d.wit[1][j]),
    menuSignatures: menus.map((m) => m.sigs[0]) as [Uint8Array, Uint8Array, Uint8Array],
    cosignature: cosigSign(d.cosig.d, 42n), Q: d.cosig.pk,
    transaction: new Uint8Array(), binding: new Uint8Array(), digest: new Uint8Array(),
  };
  assert.throws(
    () => assembleDisclosed(vault, tx, { pinNonce: 1n, selection: [round0, round1], menuPick: { pin: 0, "0": 0, "1": 0 }, hashPick: {}, puzzleKeys: {}, complete: true, stages: 3 }, picks, disclosure),
    /co-signature/,
  );
});

test("QSB's copy of a vault must be the Ledger's own before the Ledger is asked for anything", async () => {
  process.env.QSB_NETWORK ??= "mainnet";
  const { ledgerBackend, descriptorKey } = await import("../src/qsb/ledgerBackend.ts");
  const honest = qsbAppPublicState(full);
  const { stages, ...rest } = JSON.parse(honest);
  const changed = structuredClone(stages);
  changed[1].menu.variants[0].points[3] = changed[1].menu.variants[0].points[4];
  const otherInverse = structuredClone(stages);
  otherInverse[0].menu.r_inv = "2";

  const open = async (map = new Map<string, string>()) => {
    const calls = { exports: 0, withdrawals: 0 };
    const app = {
      ...device,
      async getState() { return { walletId: new Uint8Array(16), namespace: 1 }; },
      async getRecords() { return [{ v: 7, state: "allocated", root: commitmentRoot(commitments), scriptHash: sha256(full.script), funding: null }]; },
      async getDepositAddress() { return { address: "bc1qtest", publicKey: secp256k1.getPublicKey(seed, true) }; },
      async authorizeMenuPoints() { calls.exports++; },
      async withdraw() { calls.withdrawals++; throw new Error("asked the Ledger"); },
    };
    let custody: { confirmVault(v: unknown): Promise<void>; authorizeWithdrawal(r: unknown): Promise<string> } | undefined;
    const backend = ledgerBackend({ use: async (_h: string, _s: unknown, work: (a: unknown) => unknown) => work(app) } as never, {
      api: "https://qsb.test", persist: () => {}, broadcastUrl: "https://broadcast.test",
      storage: () => ({ getItem: (k) => map.get(k) ?? null, setItem: (k, v) => void map.set(k, v), removeItem: (k) => void map.delete(k) }),
      client: (o) => ((custody = o.custody as never), {} as never),
    });
    await backend.snapshot(() => {}).catch(() => {});
    return { custody: custody!, calls, map };
  };
  const vault = (publicStateJson: string) => ({ scriptHex: hex(full.script), publicStateJson });
  const request = (publicStateJson: string) => ({ vault: vault(publicStateJson), solved: { manifest: {}, solution: {} } });

  for (const state of [{ ...rest, stages: changed }, { ...rest, stages: otherInverse }, { ...rest, stages, policy: {} }, { ...rest, stages, round_table: [] }]) {
    const { custody, calls, map } = await open();
    await assert.rejects(custody.confirmVault(vault(JSON.stringify(state))), /doesn't match your Ledger/);
    await assert.rejects(custody.authorizeWithdrawal(request(JSON.stringify(state))), /doesn't match your Ledger/);
    assert.equal(calls.withdrawals, 0);
    assert.equal(map.size, 0, "nothing is recorded for it");
  }

  // The Ledger's own data passes in any key order, and this browser asks for the export once.
  const first = await open();
  await first.custody.confirmVault(vault(JSON.stringify({ stages, ...rest })));
  assert.equal(first.calls.exports, 1);
  assert.ok(first.map.has(`qsb-journal:${descriptorKey(full.sha256)}`));
  const again = await open(first.map);
  await again.custody.confirmVault(vault(honest));
  assert.equal(again.calls.exports, 0);
  await assert.rejects(again.custody.authorizeWithdrawal(request(JSON.stringify({ ...rest, stages: changed }))), /doesn't match your Ledger/);
  await assert.rejects(again.custody.authorizeWithdrawal(request(honest)), /no PQB solution/, "past the check");
});
