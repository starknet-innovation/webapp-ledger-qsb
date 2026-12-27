// The real Backend: a vault held by the PQB Ledger app, registered with and run by the QSB service
// through its SDK (github.com/starknet-innovation/qsb-app, sdk/).
//
// Each vault has its own deposit address (P2WPKH, derived on the Ledger). That address is the SDK's
// one wallet: it signs in, owns the vault on the service and pays the deposit. So there is one
// QsbClient per vault index v. The Ledger signs a deposit only as a sweep (exactly one output, into
// the vault's script), so a deposit moves everything at the deposit address with no change.
//
// Vault discovery: the newest record on the Ledger that isn't retired opens by default. If the
// service doesn't know it (createVault was interrupted between the Ledger and the service), the
// snapshot still shows it from its deposit address, and the next createVault or deposit finishes
// the registration before anything moves into the vault. Nothing is ever swept into an unregistered
// vault, and bitcoin at the deposit address stays the Ledger's.
//
// Every device interaction goes through device.use / device.signIn, with the `say` of the backend
// call in progress. Calls are serialized: the Ledger does one thing at a time, and the SDK's
// credentials, signer and custody callbacks read `say` from the call that is running.
import {
  ApiRequestError,
  QsbClient,
  QsbError,
  type AuthorizationStore,
  type Credentials,
  type ExternalCustody,
  type PendingDeposit,
  type PendingDeposits,
  type QsbClientOptions,
  type QsbErrorCode,
  type Signer,
  type SignedWithdrawal,
  type WithdrawalSigningRequest,
} from "@starknet-innovation/qsb-sdk";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64, hex } from "@scure/base";
import { Address, NETWORK, OutScript, RawTx, SigHash, Transaction, p2pkh, p2wpkh } from "@scure/btc-signer";
import { Plain, PqbStatusError, type Device, type PqbApp, type Say } from "../ledger/session";
import { fingerprint, SCRIPT_LEN } from "../vendor/pqb-ledger/pqb";
import type { VaultRecord } from "../vendor/pqb-ledger/pqb";
import { btc, RECOVERY_ATTESTATION, type Backend, type RefundQuote, type Snapshot, type VaultStep, type VaultView, type WithdrawalQuote } from "./backend";
import { authorizeOnDevice, descriptorFor, readDeviceVault, stateHash, type DeviceVault } from "./deviceVault";

const HINT = {
  create: "On your Ledger, confirm creating the vault.",
  export: "On your Ledger, allow sharing the vault's search data with QSB.",
  check: "On your Ledger, allow exporting the vault's search data, so this page can check QSB's copy of it.",
  deposit: "Check the deposit on your Ledger, then approve.",
  withdraw: "Check the withdrawal on your Ledger, then approve.",
  address: "Compare the address on your Ledger with this page, then confirm.",
  refund: "Check the address and amount on your Ledger, then approve.",
  read: "",
};

/** The Ledger signs a sweep with at most this many inputs. */
export const MAX_SWEEP_INPUTS = 8;
/** A sign-in session lasts an hour on the service; sign in again a little before. */
const SESSION_MS = 50 * 60_000;

// ---- Fee math: qsb-app src/lib/transactions.ts, for a native P2WPKH sweep with no change. ----

const varintSize = (n: number) => (n < 0xfd ? 1 : n <= 0xffff ? 3 : 5);

/**
 * The SDK's fundingVsize(inputCount, nested = false, vaultScriptLength, change = false): one
 * output (the vault), every input a P2WPKH spend counted at the 72-byte DER maximum.
 */
export function sweepVsize(inputCount: number, vaultScriptLength: number): number {
  if (!Number.isSafeInteger(inputCount) || inputCount < 1) throw new Error("A sweep has at least one input.");
  const outputs = 8 + varintSize(vaultScriptLength) + vaultScriptLength;
  const base = 4 + varintSize(inputCount) + inputCount * 41 + varintSize(1) + outputs + 4;
  const witness = 2 + inputCount * (1 + 1 + 72 + 1 + 33);
  return Math.ceil((base * 4 + witness) / 4);
}

/**
 * Everything in `values`, less the miner fee, as one vault output. The fee is the SDK's
 * rate × vsize rounded up (rate in millisatoshis per vB), so with this amount the SDK's
 * fundingFeeForRate picks the no-change transaction and the same fee.
 */
export function sweepQuote(values: bigint[], vaultScriptLength: number, milliSatPerVb: bigint) {
  const vsize = sweepVsize(values.length, vaultScriptLength);
  const fee = (BigInt(vsize) * milliSatPerVb + 999n) / 1000n;
  const total = values.reduce((sum, value) => sum + value, 0n);
  return { total, fee, vsize, amount: total - fee };
}

/**
 * Upper bound on a one-input PQB withdrawal's size in vB: qsb-app's
 * withdrawalVsize(null, 34, PQB_MAX_SCRIPTSIG) at 29fd868 (scriptSig bound 1,599 bytes, the largest
 * output script a P2WSH/P2TR destination has).
 */
export const WITHDRAWAL_VSIZE = 1695;
/**
 * The SDK's withdrawalVsize(null, outputScriptLength, PQB bound): the same as WITHDRAWAL_VSIZE less
 * the bytes a shorter destination script saves (output bytes count one vB each).
 */
export const withdrawalVsizeFor = (outputScriptLength: number) => WITHDRAWAL_VSIZE - 34 + outputScriptLength;
/** The withdrawal fee a vault must be able to pay: at five times today's rate, and at least 20 sat/vB. */
const WITHDRAWAL_RATE_MARGIN = 5n;
const WITHDRAWAL_RATE_FLOOR = 20_000n; // millisat/vB
const DUST = 546n;

/** What a vault must hold after its deposit: its withdrawal fee if fees rise, plus a non-dust output. */
export function withdrawalReserve(milliSatPerVb: bigint): bigint {
  const withdrawalRate = milliSatPerVb * WITHDRAWAL_RATE_MARGIN > WITHDRAWAL_RATE_FLOOR ? milliSatPerVb * WITHDRAWAL_RATE_MARGIN : WITHDRAWAL_RATE_FLOOR;
  return (BigInt(WITHDRAWAL_VSIZE) * withdrawalRate + 999n) / 1000n + DUST;
}

/**
 * The rate a deposit pays MARA: twice its minimum (minerRate). A deposit is signed once and can't
 * be bumped, and at the bare minimum MARA skips it whenever its block fills with better-paying
 * transactions.
 */
export const depositRate = (minerMilliSatPerVb: bigint) => minerMilliSatPerVb * 2n;

/**
 * The least a deposit address must hold before it's moved into a vault: the sweep's own fee (for
 * `inputs` inputs, at depositRate) plus the withdrawal reserve. `milliSatPerVb` is MARA's minimum
 * (minerRate). The deposit itself checks the real quote's amount.
 */
export function minimumDeposit(vaultScriptLength: number, milliSatPerVb: bigint, inputs = 1): bigint {
  const n = Math.min(Math.max(inputs, 1), MAX_SWEEP_INPUTS);
  return withdrawalReserve(milliSatPerVb) + sweepQuote(Array<bigint>(n).fill(0n), vaultScriptLength, depositRate(milliSatPerVb)).fee;
}

/** The most this page pays, in millisat/vB: the SDK's own limit. Above it, the quoted rate is wrong. */
export const MAX_FEE_RATE = 1_000_000n;
const RATE_REFUSED = "The network fee rate QSB quotes is far above normal, so nothing was signed or sent. Try again later.";
const assertRate = (milliSatPerVb: bigint) => {
  if (milliSatPerVb > MAX_FEE_RATE) throw new Plain(RATE_REFUSED);
  return milliSatPerVb;
};

/** The rates the QSB service quotes, in sat/vB (GET /v1/rates). */
export type MinerRates = { slipstream_rate?: number; submit_fee_rate: number; market_rate?: number };

const ceilMilliSat = (satPerVb: number) => BigInt(Math.ceil(Math.round(satPerVb * 1e6) / 1e3));

/**
 * MARA's minimum exactly as the SDK checks it (ceilMilliSatPerVb(minerMinimumRate)), in millisat/vB:
 * the higher of its Slipstream rate and its absolute floor. The market rate isn't a minimum for MARA,
 * which charges a multiple of it. A quote without a Slipstream rate is refused, as the SDK refuses it,
 * so the Ledger is never asked to approve a fee the SDK then won't send.
 */
export function minerFloor(rates: MinerRates): bigint {
  const { slipstream_rate: rate, submit_fee_rate: floor } = rates;
  if (typeof rate !== "number" || !Number.isFinite(rate) || rate <= 0 || !Number.isFinite(floor) || floor < 0)
    throw new Error("Invalid miner fee floor.");
  return ceilMilliSat(Math.max(rate, floor));
}

/** MARA's minimum (the SDK's minerMinimumRate), in millisatoshis per vB rounded up, at least 1 sat/vB. */
export function minerRate(rates: MinerRates): bigint {
  const rate = minerFloor(rates);
  return rate < 1000n ? 1000n : rate;
}

/** The rate a refund pays: it's broadcast to the public network, not sent to MARA, so the market rate applies. */
export function refundRate(rates: MinerRates): bigint {
  const { submit_fee_rate: floor, market_rate: market } = rates;
  if (!Number.isFinite(floor) || floor < 0) throw new Error("Invalid network fee rate.");
  const rate = ceilMilliSat(typeof market === "number" && Number.isFinite(market) && market > floor ? market : floor);
  return rate < 1000n ? 1000n : rate;
}

/**
 * The rate a withdrawal is quoted at: max(2 × floor, floor + 2 sat/vB). The search takes hours and
 * the Ledger signs once, with no fee bump, and MARA's floor is checked again only at submission.
 * Doubling covers the usual swings of a few hours; the +2 sat/vB matters when fees are near
 * 1 sat/vB, where doubling adds almost nothing. It costs little: at a 2 sat/vB floor, 4 sat/vB on
 * at most 1,695 vB, about 3,400 sats more. The deposit reserved 5× its own rate (and at least
 * 20 sat/vB), so a vault pays this unless fees rose more than 2.5× since its deposit; then the
 * floor itself is used (see withdrawalQuoteRate).
 */
export function withdrawalRate(floorMilliSatPerVb: bigint): bigint {
  const floor = floorMilliSatPerVb < 1000n ? 1000n : floorMilliSatPerVb;
  const doubled = floor * 2n;
  const plus = floor + 2000n;
  return doubled > plus ? doubled : plus;
}

/** The margin rate when the vault can pay it with a non-dust output left, otherwise the floor. */
export function withdrawalQuoteRate(floorMilliSatPerVb: bigint, vaultSats: bigint, outputScriptLength: number): bigint {
  const rate = withdrawalRate(floorMilliSatPerVb);
  const fee = (BigInt(withdrawalVsizeFor(outputScriptLength)) * rate + 999n) / 1000n;
  if (vaultSats - fee > DUST) return rate;
  return floorMilliSatPerVb < 1000n ? 1000n : floorMilliSatPerVb;
}

/** A withdrawal's fee rate in millisat/vB, as the SDK computes it before signing (a lower bound on the signed rate). */
export function intentRate(manifest: { fee: string; outputScript: string }): bigint {
  return (BigInt(manifest.fee) * 1000n) / BigInt(withdrawalVsizeFor(manifest.outputScript.length / 2));
}

/** A millisat/vB rate as the SDK's parseFeeRate takes it, e.g. "2" or "2.25". */
export function feeRateText(milliSatPerVb: bigint): string {
  const fraction = (milliSatPerVb % 1000n).toString().padStart(3, "0").replace(/0+$/, "");
  return `${milliSatPerVb / 1000n}${fraction ? `.${fraction}` : ""}`;
}

// ---- Refunds: bitcoin at the deposit address sent back out, never into the vault. ----

/** Output script types with an owner, which this page pays (for refunds: app-qsb docs/apdu.md, SIGN_DEPOSIT kind 0x02). */
const PAYABLE_TYPES = new Set(["pkh", "sh", "wpkh", "wsh", "tr"]);

/** The output script of a mainnet address this page may pay; throws for any other. */
function payableScript(address: string): Uint8Array {
  const decoded = Address(NETWORK).decode(address);
  if (!PAYABLE_TYPES.has(decoded.type)) throw new Error(`unsupported ${decoded.type}`);
  return OutScript.encode(decoded);
}

/**
 * A refund's size in vB: every input a P2WPKH spend from the deposit address (72-byte DER maximum),
 * one output with a `outputScriptLength`-byte script, no change.
 */
export function refundVsize(inputCount: number, outputScriptLength: number): number {
  if (!Number.isSafeInteger(inputCount) || inputCount < 1) throw new Error("A refund has at least one input.");
  const base = 4 + varintSize(inputCount) + 41 * inputCount + varintSize(1) + 8 + varintSize(outputScriptLength) + outputScriptLength + 4;
  const witness = 2 + inputCount * (1 + 1 + 72 + 1 + 33);
  return Math.ceil((base * 4 + witness) / 4);
}

/** Everything in `values`, less the fee at `milliSatPerVb` (rounded up), as one output. */
export function refundQuote(values: bigint[], outputScriptLength: number, milliSatPerVb: bigint) {
  const vsize = refundVsize(values.length, outputScriptLength);
  const fee = (BigInt(vsize) * milliSatPerVb + 999n) / 1000n;
  const total = values.reduce((sum, value) => sum + value, 0n);
  return { total, fee, vsize, amount: total - fee };
}

/** The longest script a refund may pay (P2WSH, P2TR): what `refundableSats` is quoted for. */
const LONGEST_REFUND_SCRIPT = 34;

/**
 * The refund's output script for `destination` (a mainnet address the Ledger can pay), refusing
 * the vault's own deposit address and its script.
 */
export function refundScript(destination: string, own: { depositScript: Uint8Array; vaultScript?: Uint8Array }): Uint8Array {
  let script: Uint8Array;
  try {
    script = payableScript(destination);
  } catch (cause) {
    throw new Plain("That isn't a Bitcoin address your Ledger can send to. Check it and try again.", { cause });
  }
  const same = (a: Uint8Array, b?: Uint8Array) => !!b && a.length === b.length && a.every((x, i) => x === b[i]);
  if (same(script, own.depositScript) || same(script, own.vaultScript))
    throw new Plain("That's this vault's own address. Send it back to another address.");
  return script;
}

type Outpoint = { txid: string; vout: number };
const pointKey = (p: Outpoint) => `${p.txid.toLowerCase()}:${p.vout}`;

const txidOf = (rawTxHex: string) =>
  Transaction.fromRaw(hex.decode(rawTxHex), { allowUnknownInputs: true, allowUnknownOutputs: true, disableScriptCheck: true }).id;

/** The outpoints a raw transaction spends, as the service writes them (txid in display order). */
export function spentBy(rawTxHex: string): Outpoint[] {
  const tx = Transaction.fromRaw(hex.decode(rawTxHex), { allowUnknownInputs: true, allowUnknownOutputs: true, disableScriptCheck: true });
  return Array.from({ length: tx.inputsLength }, (_, i) => {
    const input = tx.getInput(i);
    return { txid: hex.encode(input.txid!), vout: input.index! };
  });
}

/**
 * What a refund may spend: the largest MAX_SWEEP_INPUTS outputs at the deposit address, leaving
 * out those a pending deposit, a withdrawal's helper or an already-sent refund spends.
 */
export function refundableUtxos<T extends Outpoint & { value: string }>(utxos: T[], reserved: Outpoint[]): T[] {
  const taken = new Set(reserved.map(pointKey));
  return [...utxos]
    .filter((u) => !taken.has(pointKey(u)))
    .sort((a, b) => (BigInt(b.value) > BigInt(a.value) ? 1 : BigInt(b.value) < BigInt(a.value) ? -1 : 0))
    .slice(0, MAX_SWEEP_INPUTS);
}

/** A signed refund, kept until its inputs leave the deposit address so a retry resends these bytes. */
export type SignedRefund = { txid: string; hex: string; destination: string; inputs: Outpoint[]; amount: string; broadcast: boolean };

/** True when the record's transaction is what the record says, with every input signed by `address`'s key. */
function isRefundFrom(refund: SignedRefund, address: string): boolean {
  const tx = Transaction.fromRaw(hex.decode(refund.hex), { allowUnknownInputs: true, allowUnknownOutputs: true });
  const inputs = spentBy(refund.hex).map(pointKey);
  const out = tx.outputsLength === 1 ? tx.getOutput(0) : undefined;
  return tx.id === refund.txid && typeof refund.broadcast === "boolean" && out?.amount === BigInt(refund.amount) &&
    hex.encode(out.script!) === hex.encode(payableScript(refund.destination)) &&
    inputs.length > 0 && JSON.stringify(inputs) === JSON.stringify(refund.inputs.map(pointKey)) &&
    inputs.every((_, i) => {
      const witness = tx.getInput(i).finalScriptWitness;
      return witness?.length === 2 && p2wpkh(witness[1], NETWORK).address === address;
    });
}

/** Signed refunds by deposit address, in localStorage (`qsb-refund:<address>`) with a copy in memory. */
export function localRefunds(storage: () => KeyValue | undefined = browserStorage) {
  const key = (address: string) => `qsb-refund:${address}`;
  const memory = new Map<string, SignedRefund>();
  /** A stored record, if it is one this page could have written for `address`. */
  const checked = (raw: string, address: string): SignedRefund | undefined => {
    const refund = JSON.parse(raw) as SignedRefund;
    return isRefundFrom(refund, address) ? refund : undefined;
  };
  return {
    get(address: string): SignedRefund | undefined {
      try {
        const raw = storage()?.getItem(key(address));
        const refund = raw ? checked(raw, address) : undefined;
        if (refund) return refund;
      } catch {
        // Fall back to this page's copy.
      }
      return memory.get(address);
    },
    set(address: string, refund: SignedRefund) {
      memory.set(address, refund);
      try {
        storage()?.setItem(key(address), JSON.stringify(refund));
      } catch {
        // Kept in memory for this page.
      }
    },
    delete(address: string) {
      memory.delete(address);
      try {
        storage()?.removeItem(key(address));
      } catch {
        // Nothing to do.
      }
    },
  };
}

/** Throws unless every input's signature is a valid BIP-143 SIGHASH_ALL signature by `publicKey`. */
export function verifyRefund(tx: Transaction, publicKey: Uint8Array, signatures: Uint8Array[]) {
  // BIP-143: a P2WPKH input's scriptCode is the P2PKH script of its key.
  const scriptCode = p2pkh(publicKey, NETWORK).script;
  if (signatures.length !== tx.inputsLength) throw new Error("The Ledger returned the wrong number of signatures.");
  signatures.forEach((signature, i) => {
    if (signature.at(-1) !== SigHash.ALL) throw new Error("The Ledger signed with an unexpected sighash type.");
    const amount = tx.getInput(i).witnessUtxo?.amount;
    if (amount === undefined) throw new Error("A refund input is missing its amount.");
    const digest = tx.preimageWitnessV0(i, scriptCode, SigHash.ALL, amount);
    if (!secp256k1.verify(signature.subarray(0, -1), digest, publicKey, { prehash: false, format: "der" }))
      throw new Error(`The Ledger's signature for input ${i} doesn't verify.`);
  });
}

/** True when every input of the signed refund carries a valid signature, given the values it spends. */
function refundSigned(refund: SignedRefund, values: bigint[]): boolean {
  try {
    const tx = Transaction.fromRaw(hex.decode(refund.hex), { allowUnknownInputs: true, allowUnknownOutputs: true });
    return values.every((value, i) => {
      const [signature, publicKey] = tx.getInput(i).finalScriptWitness!;
      const digest = tx.preimageWitnessV0(i, p2pkh(publicKey, NETWORK).script, SigHash.ALL, value);
      return signature.at(-1) === SigHash.ALL && secp256k1.verify(signature.subarray(0, -1), digest, publicKey, { prehash: false, format: "der" });
    });
  } catch {
    return false;
  }
}

// ---- What the screens show. ----

type JobLike = { status: string; error?: string };

const SAFE = "Your bitcoin is safe in the vault.";
const OPERATOR = "This needs QSB's operator: contact them and mention the reference below.";
/** For screens without a reference. */
const CONTACT = "This needs QSB's operator: contact them.";

/**
 * A failed withdrawal, in the user's words. A failed withdrawal can't be retried: QSB keeps the
 * vault's deposit reserved to it, and refuses another withdrawal for the vault (qsb-app runbook,
 * "Deterministic pinning failures": no recovery path yet).
 */
export function jobFailure(error: string | undefined): string {
  const e = error ?? "";
  const why = /fee|rate|mara/i.test(e)
    ? "The network fee went up while the search ran."
    : /budget|gpu|limit|quota|capacity/i.test(e)
      ? "The search hit one of QSB's limits."
      : /destination|address/i.test(e)
        ? "QSB couldn't use the withdrawal address."
        : "The search stopped.";
  return `${why} ${SAFE} It can't be restarted from this page. ${OPERATOR}`;
}

/**
 * Pauses an owner may lift with withdrawals.resume (qsb-app src/lib/withdrawal-machine.ts). For all of
 * these QSB stopped before sending the next GPU work. Anything else needs the operator (runbook),
 * including a stop the API would let the owner resume by paying for the same range again.
 */
const OWNER_RESUMABLE: { reason: string; detail: string }[] = [
  { reason: "Mainnet disabled by deployment.", detail: `QSB has paused withdrawals for now. ${SAFE} Once QSB is back, continue the search.` },
  { reason: "Wallet is not allowed by deployment configuration.", detail: `QSB isn't taking withdrawals from this vault right now. ${SAFE} Try to continue later.` },
  {
    reason: "Compute provider configuration or GPU price unconfirmed; nothing was submitted. Resume reads them again.",
    detail: `QSB couldn't confirm its GPU provider's settings or price, so it sent no new GPU work. ${SAFE} Once QSB has fixed this, continue the search.`,
  },
  {
    reason: "Solver contract or compute provider configuration unconfirmed; nothing was submitted. Resume after correcting it.",
    detail: `QSB couldn't confirm its search setup, so it sent no new GPU work. ${SAFE} Once QSB has fixed this, continue the search.`,
  },
  {
    reason: "Chain provider unavailable. Resume after checking the provider.",
    detail: `QSB couldn't read the Bitcoin network. ${SAFE} Try to continue in a few minutes.`,
  },
];

/** A paused withdrawal: whether the owner can continue it, and why it stopped. */
export function jobPause(error: string | undefined): { canResume: boolean; detail: string } {
  const all = (error ?? "").replace(/\s+/g, " ").trim();
  let rest = all;
  for (const { reason } of OWNER_RESUMABLE) rest = rest.replace(reason, "").trim();
  if (rest) {
    const said = all.length > 300 ? `${all.slice(0, 299)}…` : all;
    return { canResume: false, detail: `The search stopped and needs QSB's operator before it can go on. ${SAFE} Nothing is needed from you now. Details: ${said}` };
  }
  const known = OWNER_RESUMABLE.find(({ reason }) => all.includes(reason));
  return { canResume: true, detail: known?.detail ?? `The search is paused. ${SAFE} Continue it when you're ready.` };
}

const DAMAGED_INTENT = `This browser's record of your withdrawal is damaged, so nothing was started or signed. ${SAFE} ${CONTACT}`;

export type StepInput = {
  vault?: { status: "unfunded" | "submitted" | "confirmed" | "spent" } | null;
  /** A signed deposit is kept in this browser, waiting for the miner to take it. */
  pendingDeposit?: boolean;
  waitingSats: bigint;
  /** What one deposit can sweep (the largest MAX_SWEEP_INPUTS outputs); defaults to waitingSats. */
  sweepableSats?: bigint;
  /** Below this, bitcoin at the deposit address waits for more (see minimumDeposit). */
  minimumSats?: bigint;
  /** The miner refused this vault's deposit, with its reason. */
  depositRejected?: string;
  /** This browser's journal records a signed deposit for the vault: the SDK never signs another. */
  depositRecorded?: boolean;
  job?: JobLike | null;
  /** This browser's journal holds a withdrawal intent for the vault, but QSB has no withdrawal yet. */
  savedIntent?: boolean;
  /** That entry isn't a withdrawal this page could have saved. */
  savedIntentDamaged?: boolean;
  /** The Ledger recorded a different deposit than QSB's vault: nothing may go on. */
  fundingMismatch?: boolean;
  /** The finished search's fee is now below MARA's minimum. */
  feeTooLow?: boolean;
  /** Why this browser can't take over a withdrawal started elsewhere, if it can't. */
  reclaimProblem?: string;
  /** For a submitted withdrawal: what QSB last observed (GET /jobs/:id/status, or submit's answer). */
  submission?: { status?: string; alert?: unknown };
};

/** The step a vault is at, from the service's vault and newest withdrawal and what's at the deposit address. */
export function vaultStep(input: StepInput): { step: VaultStep; detail?: string; canResume?: boolean } {
  const { vault, job } = input;
  if (job && (job.status === "submitted" || job.status === "confirmed")) {
    if (job.status === "confirmed") return { step: "sent" };
    const s = input.submission;
    if (s?.alert || s?.status === "conflict")
      return {
        step: "failed",
        detail: `The vault's bitcoin was spent by a different transaction than the one you approved. Don't approve anything else. ${OPERATOR}`,
      };
    if (s?.status === "confirmed") return { step: "sent" };
    if (s?.status === "submitted") return { step: "sending" };
    return { step: "checking-send" };
  }
  if (vault?.status === "spent") return { step: "sent" };
  if (!vault || vault.status === "unfunded") {
    if (input.pendingDeposit) return { step: "deposit-retry" };
    if (input.depositRejected !== undefined || input.depositRecorded)
      return {
        step: "deposit-closed",
        ...(input.depositRejected ? { detail: `The miner didn't accept this vault's deposit (${input.depositRejected}).` } : {}),
      };
    if (input.waitingSats === 0n) return { step: "awaiting-bitcoin" };
    if (input.minimumSats !== undefined && (input.sweepableSats ?? input.waitingSats) < input.minimumSats)
      return { step: "awaiting-bitcoin", detail: "This is below the minimum needed to move it into this vault." };
    return { step: "ready-to-deposit" };
  }
  if (vault.status === "submitted") return { step: "depositing" };
  if (input.fundingMismatch)
    return {
      step: "failed",
      detail: `The deposit QSB has for this vault isn't the one your Ledger recorded, so nothing can go on from this page. ${OPERATOR}`,
    };
  if (!job && input.savedIntentDamaged) return { step: "failed", detail: DAMAGED_INTENT };
  if (!job) return input.savedIntent ? { step: "withdrawal-not-started" } : { step: "in-vault" };
  switch (job.status) {
    case "awaiting_authorization":
      if (input.reclaimProblem) return { step: "failed", detail: input.reclaimProblem };
      return input.feeTooLow ? { step: "waiting-for-fees" } : { step: "ready-to-approve" };
    case "failed":
      return { step: "failed", detail: jobFailure(job.error) };
    case "paused": {
      const { canResume, detail } = jobPause(job.error);
      return { step: "paused", detail, canResume };
    }
    default:
      return { step: "searching" };
  }
}

// ---- The SDK's withdrawal intent, as its journal holds it. ----

type Point = { txid: string; vout: number; value: string };
/** The SDK's Withdrawal (qsb-app src/lib/model.ts withdrawalSchema). */
export type Manifest = {
  vaultId: string;
  funding: Point;
  helper?: Point;
  destination: string;
  outputScript: string;
  outputValue: string;
  fee: string;
  idempotencyKey: string;
  costAccepted: true;
  solverReleaseId?: string;
};

function matchesWithdrawalQuote(review: ReviewedWithdrawal, manifest: Manifest): boolean {
  const { quote } = review;
  return manifest.vaultId === review.vaultId && samePoint(manifest.funding, review.funding) &&
    !manifest.helper && manifest.destination === quote.destination && manifest.outputScript === review.outputScript &&
    BigInt(manifest.fee) === quote.feeSats && BigInt(manifest.outputValue) === quote.payoutSats;
}

const sha256Hex = (text: string) => hex.encode(sha256(new TextEncoder().encode(text)));

/**
 * The SDK's journal key for a vault's nth intent: `qsb-intent:${NETWORK_ID}:${scriptHash}`, then
 * `:1`, `:2`… for each one that replaced a cancelled intent. QSB is mainnet only.
 */
export const intentKey = (scriptHash: string, n = 0) => `qsb-intent:mainnet:${scriptHash}${n ? `:${n}` : ""}`;

/** The SDK's journal key for the outpoint of a vault's signed deposit, claimed before it is sent. */
export const depositKey = (scriptHash: string) => `qsb-deposit:mainnet:${scriptHash}`;

/** A saved intent's contents, or undefined for an entry that isn't one. */
function parsedIntent(text: string): Manifest | undefined {
  try {
    const m = JSON.parse(text) as Manifest;
    return canonicalIntent(m) === text && paysDestination(m) && BigInt(m.fee) > 0n && BigInt(m.outputValue) > 0n ? m : undefined;
  } catch {
    return undefined;
  }
}

/** This page's journal key for the hash of the public state the Ledger itself gave for a vault. */
export const descriptorKey = (scriptHash: string) => `qsb-descriptor:mainnet:${scriptHash}`;

/** True for the key of any of the vault's intents, and false for a cancellation record's. */
const isIntentKey = (key: string, scriptHash: string) => {
  const base = intentKey(scriptHash);
  return key.startsWith(base) && /^(:[1-9]\d*)?$/.test(key.slice(base.length));
};

/**
 * The vault's current intent, or the free key for its next one, read as the SDK reads it. The
 * journal is never rewritten: a cancelled intent keeps its entry, with the SHA-256 of its text
 * beside it at `<key>:cancelled`, and the next intent takes the next key.
 */
export async function currentIntent(journal: Pick<AuthorizationStore, "get">, scriptHash: string): Promise<{ key: string; text?: string }> {
  for (let n = 0; ; n++) {
    const key = intentKey(scriptHash, n);
    const text = await journal.get(key);
    if (text === undefined) return { key };
    const cancelled = await journal.get(`${key}:cancelled`);
    if (cancelled === undefined) return { key, text };
    if (cancelled !== sha256Hex(text)) throw new Plain(`This browser's record of a cancelled withdrawal is damaged, so nothing was started or signed. ${CONTACT}`);
  }
}

/**
 * The SDK's journal value for an intent: JSON.stringify(canonicalManifest(manifest)), where
 * canonicalManifest re-parses with withdrawalSchema, so keys come in the schema's order and absent
 * optional ones are left out. The service's manifestHash is SHA-256 over the same text, so a match
 * proves this is exactly what the SDK wrote.
 */
export function canonicalIntent(m: Manifest): string {
  const point = (p: Point) => ({ txid: p.txid, vout: p.vout, value: p.value });
  return JSON.stringify({
    vaultId: m.vaultId,
    funding: point(m.funding),
    ...(m.helper !== undefined ? { helper: point(m.helper) } : {}),
    destination: m.destination,
    outputScript: m.outputScript,
    outputValue: m.outputValue,
    fee: m.fee,
    idempotencyKey: m.idempotencyKey,
    costAccepted: m.costAccepted,
    ...(m.solverReleaseId !== undefined ? { solverReleaseId: m.solverReleaseId } : {}),
  });
}

/** The Ledger record's deposit, as the service writes an outpoint (txid in display order). */
export function recordFunding(record: Pick<VaultRecord, "funding">): Point | undefined {
  const f = record.funding;
  return f ? { txid: hex.encode(Uint8Array.from(f.txid).reverse()), vout: f.vout, value: f.value.toString() } : undefined;
}

/** Check the exact output against Bitcoin before starting or authorizing emergency withdrawal. */
export async function verifyRecoveryFunding(fetcher: typeof fetch, script: string, funding: Point): Promise<void> {
  const unknown = () => new Plain("Couldn't verify the recovered vault's funding on Bitcoin. Try again before withdrawing.");
  if (!/^[a-f0-9]{64}$/i.test(funding.txid) || !Number.isSafeInteger(funding.vout) || funding.vout < 0) throw unknown();
  const url = `https://mempool.space/api/tx/${funding.txid}`;
  const read = async (path: string) => {
    const response = await fetcher(path, { cache: "no-store", signal: AbortSignal.timeout(10_000) });
    if (!response.ok) throw unknown();
    return response.json();
  };
  let transaction: { txid?: string; status?: { confirmed?: boolean }; vout?: { scriptpubkey: string; value: number }[] };
  let spend: { spent?: boolean };
  try {
    [transaction, spend] = await Promise.all([read(url), read(`${url}/outspend/${funding.vout}`)]);
  } catch {
    throw unknown();
  }
  const output = transaction?.vout?.[funding.vout];
  if (transaction?.txid !== funding.txid.toLowerCase() || transaction.status?.confirmed !== true ||
      output?.scriptpubkey !== script || !Number.isSafeInteger(output.value) || BigInt(output.value) !== BigInt(funding.value))
    throw unknown();
  if (spend?.spent === true)
    throw new Plain("Bitcoin already shows a spend of this vault output. Check your existing withdrawal before continuing.");
  if (spend?.spent !== false) throw unknown();
}

/** True when the output script is the one of the address shown beside it. */
function paysDestination(m: Manifest): boolean {
  try {
    return hex.encode(OutScript.encode(Address(NETWORK).decode(m.destination))) === m.outputScript.toLowerCase();
  } catch {
    return false;
  }
}

const samePoint = (a: Point, b: Point) => a.txid.toLowerCase() === b.txid.toLowerCase() && a.vout === b.vout && BigInt(a.value) === BigInt(b.value);

/** True when the Ledger recorded a deposit for this vault and QSB's is a different one. */
export function fundingDiffers(record: Pick<VaultRecord, "funding">, funding: Point | undefined): boolean {
  const recorded = recordFunding(record);
  return !!recorded && (!funding || !samePoint(recorded, funding));
}

/**
 * Why this browser may not take over a withdrawal started elsewhere (undefined when it may): the
 * job's manifest must hash to its manifestHash, spend QSB's recorded deposit of this vault, and
 * match the Ledger's record (allocated, or exposed with that same deposit).
 */
export function reclaimProblem(
  record: Pick<DeviceRecord, "state" | "funding">,
  vault: { id: string; funding?: Point },
  job: { id: string; manifest: Manifest; manifestHash: string },
  recovered = false,
): string | undefined {
  const blocked = (why: string) => `This withdrawal was started in another browser, and ${why} So this page won't ask your Ledger to approve it. ${SAFE} ${OPERATOR}`;
  const m = job.manifest;
  if (sha256Hex(canonicalIntent(m)) !== job.manifestHash.toLowerCase())
    return blocked("QSB's copy of it doesn't check out.");
  if (!paysDestination(m)) return blocked("the address QSB shows for it isn't the one it pays.");
  if (intentRate(m) > MAX_FEE_RATE) return blocked("its network fee is far above normal.");
  if (m.vaultId !== vault.id || m.idempotencyKey !== job.id) return blocked("it belongs to another vault.");
  if (!vault.funding || !samePoint(m.funding, vault.funding)) return blocked("it doesn't spend this vault's deposit.");
  const recorded = recordFunding(record);
  if (recovered && record.state === "no-history" && !recorded && !m.helper) return undefined;
  if (recovered && record.state === "unknown" && recorded && samePoint(recorded, m.funding) && !m.helper) return undefined;
  if (record.state === "allocated" && (!recorded || samePoint(recorded, m.funding))) return undefined;
  if (record.state === "exposed" && recorded && samePoint(recorded, m.funding)) return undefined;
  return blocked("your Ledger's record of this vault doesn't match it.");
}

// ---- The SDK's stores, in this browser. ----

type KeyValue = Pick<Storage, "getItem" | "setItem" | "removeItem">;

const browserStorage = (): KeyValue | undefined => {
  try {
    return globalThis.localStorage ?? undefined;
  } catch {
    return undefined;
  }
};

const CANT_SAVE = "This browser can't save what QSB needs. Allow this site to store data (not in a private window), then try again.";

/** Asks the browser not to evict this site's storage (best effort; it may say no or not ask). */
const requestPersistence = () => {
  try {
    void globalThis.navigator?.storage?.persist?.().catch(() => {});
  } catch {
    // Not offered here.
  }
};

/**
 * The SDK's one-time authorization journal, in localStorage. The SDK asks for a store that is
 * durable and shared by every device using the vault; localStorage is per browser and is lost with
 * the site's data. So: the first write asks the browser to keep the site's storage
 * (navigator.storage.persist), and a withdrawal whose intent this browser lost is taken back from
 * QSB's job, only when it checks out exactly (see reclaimProblem). The Ledger itself records the
 * one disclosure a vault allows and refuses a second, different one.
 */
export function localJournal(storage: () => KeyValue | undefined = browserStorage, persist: () => void = requestPersistence): AuthorizationStore {
  let persisted = false;
  const key = (k: string) => `qsb-journal:${k}`;
  const read = (k: string) => {
    try {
      const s = storage();
      if (!s) throw new Error("no storage");
      return s.getItem(key(k)) ?? undefined;
    } catch (cause) {
      throw new Plain(CANT_SAVE, { cause });
    }
  };
  return {
    async get(k) {
      return read(k);
    },
    async claim(k, value) {
      const existing = read(k);
      if (existing !== undefined) {
        if (existing === value) return;
        throw new Plain("This vault is already set to a different withdrawal. Finish that one instead.");
      }
      try {
        storage()!.setItem(key(k), value);
      } catch (cause) {
        throw new Plain(CANT_SAVE, { cause });
      }
      if (read(k) !== value) throw new Plain(CANT_SAVE);
      if (!persisted) {
        persisted = true;
        persist();
      }
    },
  };
}

/**
 * Signed deposits waiting for the miner, in localStorage (with a copy in memory if storage fails),
 * so that a retry can only resend those bytes. The service keeps them too (deposits.resubmit).
 */
export function localPendingDeposits(storage: () => KeyValue | undefined = browserStorage): PendingDeposits {
  const key = (id: string) => `qsb-pending:${id}`;
  const memory = new Map<string, PendingDeposit>();
  return {
    async get(id) {
      try {
        const raw = storage()?.getItem(key(id));
        if (raw) {
          const deposit = JSON.parse(raw) as PendingDeposit;
          if (spentBy(deposit.rawTxHex).length && txidOf(deposit.rawTxHex) === deposit.txid) return deposit;
        }
      } catch {
        // Fall back to this page's copy.
      }
      return memory.get(id);
    },
    async set(id, deposit) {
      memory.set(id, deposit);
      try {
        storage()?.setItem(key(id), JSON.stringify(deposit));
      } catch {
        // Kept in memory; the service holds the same bytes for deposits.resubmit.
      }
    },
    async delete(id) {
      memory.delete(id);
      try {
        storage()?.removeItem(key(id));
      } catch {
        // Nothing to do.
      }
    },
  };
}

// ---- The SDK's wallet: vault v's deposit key on the Ledger. ----

/**
 * The SDK's Signer for vault `v`'s deposit address. It signs only a sweep into the vault: every
 * input, exactly one output; the Ledger checks the output is the vault's script. Never broadcasts.
 */
export function sweepSigner(device: Pick<Device, "use">, v: number, deposit: { address: string; publicKey: Uint8Array }, say: () => Say): Signer {
  return {
    address: deposit.address,
    publicKey: hex.encode(deposit.publicKey),
    async signPsbt(address, psbt, inputs) {
      if (address !== deposit.address) throw new Error("This deposit is for another address.");
      const tx = Transaction.fromPSBT(base64.decode(psbt), { allowUnknownInputs: true, allowUnknownOutputs: true });
      if (tx.outputsLength !== 1)
        throw new Plain("Your Ledger only moves everything at the deposit address into the vault, with no change. Try the deposit again.");
      if (tx.inputsLength < 1 || tx.inputsLength > MAX_SWEEP_INPUTS) throw new Error("A sweep has 1 to 8 inputs.");
      if (inputs.length !== tx.inputsLength || inputs.some((i, k) => i !== k)) throw new Error("A sweep signs every input.");
      const previous = Array.from({ length: tx.inputsLength }, (_, i) => {
        const prev = tx.getInput(i).nonWitnessUtxo;
        if (!prev) throw new Error("The deposit is missing an input's previous transaction.");
        return RawTx.encode(prev);
      });
      const unsigned = tx.unsignedTx;
      const signatures = await device.use(HINT.deposit, say(), (app) => app.signSweep(v, unsigned, previous));
      if (signatures.length !== tx.inputsLength) throw new Error("The Ledger returned the wrong number of signatures.");
      signatures.forEach((signature, i) => tx.updateInput(i, { partialSig: [[deposit.publicKey, signature]] }));
      return base64.encode(tx.toPSBT());
    },
  };
}

// ---- Errors. ----

const VAULT_REFUSED: Record<string, string> = {
  vault_secrets_reused: "QSB already has a vault with this vault's secrets. Create a new vault.",
  vault_script_registered: "Another QSB vault already uses this vault's script. Create a new vault.",
  vault_script_paid: "This vault's script was already paid on chain. Create a new vault.",
};

const FEES_TOO_HIGH =
  "Network fees are higher right now than this withdrawal pays, so it can't be sent yet. It can be sent once fees drop; this page checks by itself. Your bitcoin is safe in the vault, and nothing was asked of your Ledger.";

const SAVED_FEE_TOO_LOW =
  "Network fees are higher right now than your saved withdrawal pays, so it wasn't started. Wait for fees to drop, or cancel it and start a new one. Your bitcoin is safe in the vault.";

// A withdrawal's POST may have reached the miner (SDK submitWithdrawal; server/submit-exact.ts).
const MAYBE_SENT =
  "Your withdrawal may have been sent. QSB is checking, and this page will update by itself. If it asks you to approve again, that's safe: exactly the same transaction is sent.";

/** The SDK's stable error codes, in the user's words. A code left out falls back to its message. */
const SDK_ERRORS: Partial<Record<QsbErrorCode, string>> = {
  fee_below_minimum: FEES_TOO_HIGH.replace(", and nothing was asked of your Ledger", ""),
  miner_quote_unavailable: "The network fee couldn't be checked. Try again in a moment.",
  refused_by_service: "QSB isn't taking this request right now. A withdrawal you were starting is saved: start it later, or cancel it.",
  deposit_refused: `QSB can't take a deposit into this vault. Don't approve or send another one for it. One that was already sent may still confirm. ${CONTACT}`,
  deposit_recorded: "A deposit into this vault was already signed, so it can't take another. Create a new vault for this bitcoin.",
  funding_unrecorded: `Neither your Ledger nor this browser has a record of this vault's deposit. Nothing was started. ${SAFE} ${CONTACT}`,
  funding_mismatch: `This browser recorded another deposit for this vault than the one QSB has. Nothing was started. ${SAFE} If you made the deposit from another browser, withdraw from that one. Otherwise contact QSB's operator.`,
  withdrawal_signature_required: `QSB is set to ask for a signature this page can't make before starting a withdrawal from this vault. Nothing was started. ${CONTACT}`,
  withdrawal_intent_elsewhere: `This browser's saved withdrawal belongs to another QSB record of this vault. Nothing was changed. ${CONTACT}`,
  withdrawal_exists: "QSB already has a withdrawal from this vault, so it can't be cancelled or replaced. This page follows that one.",
  withdrawal_solver_changed: "QSB can't run this saved withdrawal any more. Nothing was started. Cancel it, then start a new one.",
  withdrawal_unconfirmed: "QSB didn't confirm that the withdrawal started. If this page still offers to start it, review it again or cancel it. Both are safe.",
  withdrawal_cancelled: "This withdrawal was already cancelled, so it wasn't started. Cancel it here too, then start a new one.",
  withdrawal_intent_missing: "There's no saved withdrawal to cancel. You can start a new one.",
  withdrawal_authorized: "You may have already approved this withdrawal on your Ledger, so it can't be cancelled.",
  withdrawal_cancel_unconfirmed: "QSB didn't confirm the cancellation, so your saved withdrawal still stands. Try cancelling it again.",
  submission_disabled: "QSB isn't taking transactions right now. Try again later.",
  submission_uncertain: MAYBE_SENT,
};

/** What an unrecognised error says about itself: its message, and the service's status and code. */
function details(error: unknown): string {
  // The Ledger kit rejects with tagged objects that aren't Errors.
  const e = (typeof error === "object" && error !== null ? error : { message: error }) as {
    _tag?: unknown; message?: unknown; originalError?: { message?: unknown };
  };
  const said = [...new Set([e._tag, e.message, e.originalError?.message])]
    .filter((x): x is string => typeof x === "string" && x.trim() !== "")
    .join(": ");
  const answer = error instanceof ApiRequestError ? `HTTP ${error.status}${error.code ? `, ${error.code}` : ""}` : "";
  const all = [said, answer && `(${answer})`].filter(Boolean).join(" ").replace(/\s+/g, " ");
  return all.length > 300 ? `${all.slice(0, 299)}…` : all;
}

/** What the Ledger app's refusal means for the user, where there is something they can do. */
const DEVICE_REFUSED: Record<number, string> = {
  0x5515: "Your Ledger is locked. Unlock it, open the QSB app and try again.",
  0x6901: "Dismiss the status screen on your Ledger, then try again.",
};

/**
 * A Plain error for anything that went wrong, with the original kept as `cause`. An error this page
 * doesn't recognise is shown after the fallback, so the user can report it.
 */
export function plain(error: unknown, fallback: string): Plain {
  if (error instanceof Plain) return error;
  if (error instanceof QsbError && SDK_ERRORS[error.code]) return new Plain(SDK_ERRORS[error.code]!, { cause: error });
  if (error instanceof ApiRequestError) {
    if (error.code && VAULT_REFUSED[error.code]) return new Plain(VAULT_REFUSED[error.code], { cause: error });
    if (error.code === "reconcile_required" || error.code === "operator_review_required")
      return new Plain(`This needs QSB's operator before it can go on. ${SAFE}`, { cause: error });
    if (error.status === 401) return new Plain("Your QSB sign-in expired. Try again.", { cause: error });
    if (error.status === 403) return new Plain("QSB isn't open to this vault right now. Try again later.", { cause: error });
    if (error.status === 429) return new Plain("QSB is busy. Try again in a minute.", { cause: error });
  }
  if (error instanceof PqbStatusError && DEVICE_REFUSED[error.statusWord])
    return new Plain(DEVICE_REFUSED[error.statusWord], { cause: error });
  const message = error instanceof Error ? error.message : "";
  if (error instanceof TypeError && /fetch|network|load/i.test(message))
    return new Plain("Couldn't reach QSB. Check your internet connection and try again.", { cause: error });
  if (/insufficient funds/i.test(message))
    return new Plain("There isn't enough at the deposit address to pay the network fee.", { cause: error });
  if (/spent by a different transaction/i.test(message))
    return new Plain(`The vault's bitcoin was spent by a different transaction. Don't approve anything else. ${OPERATOR}`, { cause: error });
  if (/switched off|disabled/i.test(message)) return new Plain("QSB isn't taking transactions right now. Try again later.", { cause: error });
  if (/submission to MARA isn't confirmed/i.test(message))
    return new Plain("Your deposit is signed, but QSB couldn't confirm it was sent. Try again: the same deposit is resent.", { cause: error });
  const more = details(error);
  return new Plain(more ? `${fallback} Details: ${more}` : fallback, { cause: error });
}

// ---- The backend. ----

type PublicVault = Parameters<ExternalCustody["confirmVault"]>[0];
/** The parts of QsbClient this backend uses. */
export type QsbClientLike = Pick<QsbClient, "utxos" | "rates" | "vaults" | "deposits" | "withdrawals">;
type Job = Awaited<ReturnType<QsbClient["withdrawals"]["list"]>>[number];

type DeviceRecord = Pick<VaultRecord, "v" | "root" | "scriptHash" | "funding"> & {
  state: VaultRecord["state"] | "no-history";
};

const emergencyRecord = (record: DeviceRecord) => record.state === "no-history" || record.state === "unknown";

/** Vault v as this page knows it. */
type Current = {
  v: number;
  /** The Ledger's record of the vault, as last read. */
  record: DeviceRecord;
  fingerprint: string;
  scriptHash: string;
  address: string;
  signer: Signer;
  client: QsbClientLike;
  /** The device's vault (commitments, script), read once when custody needs it. */
  deviceVault?: DeviceVault;
  /** The public state's hash, from the device's own data (see checkDescriptor). */
  deviceState?: string;
  /** The service's vault: undefined until looked up, null when the service doesn't have it. */
  serviceVault?: PublicVault | null;
  /** The service has the signed bytes for an unconfirmed deposit. */
  canResendDeposit?: boolean;
};

type ReviewedWithdrawal = {
  quote: WithdrawalQuote;
  vaultId: string;
  scriptHash: string;
  funding: Point;
  outputScript: string;
  rate: bigint;
  saved?: string;
};

export type LedgerBackendOptions = {
  /** The QSB service's origin; defaults to config.api. */
  api?: string;
  storage?: () => KeyValue | undefined;
  fetch?: typeof fetch;
  /** Makes the SDK client (tests); defaults to `new QsbClient(options)`. */
  client?: (options: QsbClientOptions) => QsbClientLike;
  /** Asks the browser to keep this site's storage; defaults to navigator.storage.persist. */
  persist?: () => void;
  /** Clock, in ms (tests). */
  now?: () => number;
  /** Where a refund is broadcast (POST, raw hex as text); defaults to config.broadcastUrl. */
  broadcastUrl?: string;
};

/** A submitted withdrawal's status is checked at most this often (the webapp's own pace, docs/API.md). */
const STATUS_MS = 60_000;

/** qsbvault.app's CORS policy does not allow the SDK's legacy CloudFront body hash header. */
export function qsbFetch(fetch: typeof globalThis.fetch): typeof globalThis.fetch {
  return (input, init) => {
    if (typeof input === "string" && input.startsWith("https://qsbvault.app/v1/") && init?.headers) {
      const headers = new Headers(init.headers);
      headers.delete("x-amz-content-sha256");
      return fetch(input, { ...init, headers, redirect: "error" });
    }
    return fetch(input, { ...init, redirect: "error" });
  };
}

export function ledgerBackend(device: Device, options: LedgerBackendOptions = {}): Backend {
  let say: Say = () => {};
  let selectedIndex: number | undefined;
  let allocationAfter: number | undefined;
  let recovery: { walletId: string; record: DeviceRecord } | undefined;
  const currentSay = () => say;
  const now = options.now ?? Date.now;
  const journal = localJournal(options.storage, options.persist);
  const pending = localPendingDeposits(options.storage);
  const sessions = new Map<string, { token: string; at: number }>();
  /** A sign-in in progress, by address: concurrent requests share it (one SIGN_IN on the Ledger). */
  const signingIn = new Map<string, Promise<string>>();
  const known = new Map<number, Current>();
  /** A signed withdrawal not yet accepted, by job: a retry resends these bytes. */
  const signed = new Map<string, SignedWithdrawal>();
  /** The signed withdrawals of this page, by job, also once sent: the user may save a copy. */
  const signedTx = new Map<string, string>();
  /** What QSB last said about a submitted withdrawal, by job. */
  const observed = new Map<string, { at: number; status?: string; alert?: unknown }>();
  let reviewed: ReviewedWithdrawal | undefined;
  let starting: ReviewedWithdrawal | undefined;
  /** The refund the user is reviewing: exactly this one is signed. */
  let reviewedRefund: { quote: RefundQuote; address: string; inputs: string[] } | undefined;
  /** The miner's refusal of a vault's last deposit, by vault, until a deposit goes through. */
  const rejected = new Map<string, string>();
  const makeClient = options.client ?? ((o: QsbClientOptions) => new QsbClient(o));
  /** Signed refunds by deposit address: a retry resends these bytes; dropped once their inputs are spent. */
  const refunds = localRefunds(options.storage);

  const fetcher = qsbFetch((input, init) => (options.fetch ?? globalThis.fetch)(input, init));
  let api: Promise<string> | undefined;
  const origin = () => (api ??= options.api !== undefined ? Promise.resolve(options.api) : import("../env").then((m) => m.config.api));
  let broadcastTo: Promise<string> | undefined;
  const broadcastUrl = () =>
    (broadcastTo ??= options.broadcastUrl !== undefined ? Promise.resolve(options.broadcastUrl) : import("../env").then((m) => m.config.broadcastUrl));

  // One call at a time: each owns the Ledger and `say` until it finishes.
  let queue: Promise<unknown> = Promise.resolve();
  const serial = <T>(hint: Say, fallback: string, work: () => Promise<T>): Promise<T> => {
    const run = queue.then(async () => {
      say = hint;
      try {
        return await work();
      } catch (error) {
        throw plain(error, fallback);
      } finally {
        say("");
        say = () => {};
      }
    });
    queue = run.catch(() => {});
    return run;
  };

  /** A POST to the QSB service; with `token`, as the signed-in deposit address. */
  const post = async <T>(path: string, body: unknown, token?: string): Promise<T> => {
    const json = JSON.stringify(body);
    const response = await fetcher(`${(await origin()).replace(/\/$/, "")}/v1${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        // qsbvault.app accepts this body as sent. Its browser preflight allows content-type and
        // X-Qsb-Authorization.
        ...(token ? { "X-Qsb-Authorization": `Bearer ${token}` } : {}),
      },
      body: json,
    });
    if (!response.ok) {
      if (!token) throw new Plain("Couldn't sign in to QSB. Try again in a moment.");
      const answer = (await response.json().catch(() => ({}))) as { code?: string; error?: string; message?: string };
      throw new ApiRequestError(answer.message ?? answer.error ?? `QSB answered ${response.status}.`, response.status, answer.code);
    }
    return (await response.json()) as T;
  };

  const credentials = (v: number, address: string): Credentials => ({
    get() {
      const session = sessions.get(address);
      if (session && now() - session.at < SESSION_MS) return Promise.resolve(session.token);
      // Two requests at once (e.g. utxos and vaults.list) share one sign-in: the Ledger does one thing at a time.
      let flight = signingIn.get(address);
      if (!flight) {
        flight = (async () => {
          const challenge = await post<{ id: string; message: string }>("/auth/challenge", { address });
          const { signature, address: signedAs } = await device.signIn(v, challenge.message, currentSay());
          if (signedAs !== address) throw new Error("The Ledger signed in as another address.");
          const { token } = await post<{ token: string }>("/auth/verify", { id: challenge.id, signature });
          sessions.set(address, { token, at: now() });
          return token;
        })().finally(() => signingIn.delete(address));
        signingIn.set(address, flight);
      }
      return flight;
    },
  });

  const deviceVaultOf = async (c: Current) =>
    (c.deviceVault ??= await device.use(HINT.read, currentSay(), (app) => readDeviceVault(app, c.v)));

  /** The vault's public descriptor, rebuilt from the Ledger after the user allows the export. */
  const readDescriptor = async (c: Current, hint: string) => {
    const dv = await deviceVaultOf(c);
    const descriptor = await device.use(hint, currentSay(), async (app) => {
      await app.authorizeMenuPoints(c.v);
      return descriptorFor(app, dv);
    });
    c.deviceState = stateHash(descriptor.publicStateJson);
    return descriptor;
  };

  /**
   * Throws unless QSB's copy of the vault's public state is the Ledger's. A solution is checked
   * against this data before the Ledger's one disclosure, so every part of it must come from the
   * device, not only the script. The hash is recorded, so each browser asks for the export once.
   */
  const checkDescriptor = async (c: Current, publicStateJson: string) => {
    const copy = stateHash(publicStateJson);
    const key = descriptorKey(c.scriptHash);
    const recorded = await journal.get(key);
    if (copy !== undefined && copy === recorded) return;
    if (c.deviceState === undefined) await readDescriptor(c, HINT.check);
    if (copy === undefined || copy !== c.deviceState)
      throw new Plain(`QSB's data for this vault doesn't match your Ledger, so nothing was approved or sent. ${CONTACT}`);
    if (recorded === undefined) await journal.claim(key, copy);
  };

  const custody = (c: Current): ExternalCustody => ({
    async confirmVault(vault) {
      if (c.record.state === "retired") throw new Plain("This vault was retired on your Ledger.");
      const dv = await deviceVaultOf(c);
      if (vault.scriptHex.toLowerCase() !== hex.encode(dv.script)) throw new Plain("This vault doesn't match the one on your Ledger.");
      await checkDescriptor(c, vault.publicStateJson);
    },
    async authorizeWithdrawal(request: WithdrawalSigningRequest) {
      const dv = await deviceVaultOf(c);
      await checkDescriptor(c, request.vault.publicStateJson);
      return device.use(HINT.withdraw, currentSay(), (app) => authorizeOnDevice(app, dv, request));
    },
  });

  /** The client for vault `record.v`, whose wallet is its deposit address. */
  const open = async (app: PqbApp, record: DeviceRecord): Promise<Current> => {
    const { v } = record;
    const cached = known.get(v);
    if (cached && cached.scriptHash === hex.encode(record.scriptHash)) {
      cached.record = record;
      return cached;
    }
    const deposit = await app.getDepositAddress(v);
    const signer = sweepSigner(device, v, deposit, currentSay);
    const c: Current = {
      v,
      record,
      fingerprint: fingerprint(record.root),
      scriptHash: hex.encode(record.scriptHash),
      address: deposit.address,
      signer,
      client: undefined as unknown as QsbClientLike,
    };
    c.client = makeClient({
      baseUrl: await origin(),
      signer,
      custody: custody(c),
      authorizations: {
        get: (key) => journal.get(key),
        async claim(key, value) {
          if (starting && isIntentKey(key, starting.scriptHash) && !matchesWithdrawalQuote(starting, JSON.parse(value)))
            throw new Plain("The withdrawal changed after review. Get a new quote before starting it.");
          await journal.claim(key, value);
        },
      },
      credentials: credentials(v, deposit.address),
      pendingDeposits: pending,
      fetch: fetcher,
    });
    known.set(v, c);
    return c;
  };

  const discover = () =>
    device.use(HINT.read, currentSay(), async (app) => {
      const state = await app.getState();
      if (recovery && hex.encode(state.walletId) !== recovery.walletId) {
        recovery = undefined;
        selectedIndex = undefined;
        known.clear();
        sessions.clear();
        reviewed = undefined;
      }
      const records: DeviceRecord[] = await app.getRecords();
      const available = records.filter((r) => r.state !== "retired" && (!emergencyRecord(r) || isRecovered(r)));
      const restored = recovery?.record;
      if (restored && !records.some((r) => r.v === restored.v)) available.push(restored);
      available.sort((a, b) => b.v - a.v);
      const record = selectedIndex === undefined ? available[0] : available.find((r) => r.v === selectedIndex);
      if (!record && selectedIndex !== undefined)
        throw new Plain(`Vault #${selectedIndex} is no longer available on this Ledger. Reconnect to load its vaults.`);
      return {
        current: record ? await open(app, record) : null,
        vaultIndices: available.map((r) => r.v),
        canRecover: state.namespace !== 1 || records.some(emergencyRecord),
      };
    });

  const isRecovered = (record: DeviceRecord) => !!recovery && emergencyRecord(record) &&
    recovery.record.v === record.v && hex.encode(recovery.record.scriptHash) === hex.encode(record.scriptHash);

  const checkRecoveryFunding = async (c: Current, vault: PublicVault) => {
    if (!emergencyRecord(c.record)) return;
    if (!isRecovered(c.record) || !vault.funding)
      throw new Plain("Recover this vault before asking your Ledger to withdraw.");
    await verifyRecoveryFunding(fetcher, vault.scriptHex, vault.funding);
  };

  /** Runs `work` with c's client, signing in again once if the session expired. */
  const withClient = async <T>(c: Current, work: (client: QsbClientLike) => Promise<T>): Promise<T> => {
    try {
      return await work(c.client);
    } catch (error) {
      if (!(error instanceof ApiRequestError && error.status === 401)) throw error;
      sessions.delete(c.address);
      return work(c.client);
    }
  };

  const serviceVault = async (c: Current) => {
    const { vaults, resendable } = await withClient(c, (q) => q.vaults.list());
    c.serviceVault = vaults.find((x) => x.config === "PQB" && x.scriptHash === c.scriptHash) ?? null;
    c.canResendDeposit = !!c.serviceVault && !!resendable?.includes(c.serviceVault.id);
    return c.serviceVault;
  };

  /** Registers c with the service: the user allows the export of its menu points, then it's created. */
  const register = async (c: Current): Promise<PublicVault> => {
    const descriptor = await readDescriptor(c, HINT.export);
    const { vault } = await withClient(c, (q) => q.vaults.create({ name: `Ledger vault #${c.v}`, descriptor }));
    c.serviceVault = vault as PublicVault;
    return c.serviceVault;
  };

  const newestJob = async (c: Current, vaultId: string): Promise<Job | undefined> =>
    (await withClient(c, (q) => q.withdrawals.list()))
      .filter((j) => j.vaultId === vaultId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

  const withdrawalTarget = async () => {
    const c = await needCurrent();
    const vault = await serviceVault(c);
    if (!vault || vault.status !== "confirmed" || !vault.funding) throw new Plain("The vault isn't ready to withdraw from yet.");
    assertFunding(c, vault);
    await checkRecoveryFunding(c, vault);
    const job = await newestJob(c, vault.id);
    if (job?.status === "failed") throw new Plain(jobFailure(job.error));
    if (job) throw new Plain("A withdrawal from this vault has already started.");
    if (c.record.state === "unknown")
      throw new Plain("This Ledger already approved an emergency withdrawal. Contact QSB support with the original withdrawal before starting any search.");
    return { c, vault, funding: vault.funding };
  };

  const resendDeposit = async (c: Current, vaultId: string) => {
    const answer = await withClient(c, (q) => q.deposits.resubmit(vaultId));
    if (answer.submission === "rejected") {
      rejected.set(vaultId, answer.reason ?? "");
      throw new Plain(`The miner didn't accept the deposit${answer.reason ? `: ${answer.reason}` : "."}`);
    }
    rejected.delete(vaultId);
  };

  /** This browser's saved intent for the vault, or undefined (also when storage can't be read). */
  const savedIntent = async (vault: PublicVault) => {
    try {
      return (await currentIntent(journal, vault.scriptHash)).text;
    } catch {
      return undefined;
    }
  };

  /** True when this browser's journal records a deposit for the vault (false when storage can't be read). */
  const depositRecorded = async (vault: PublicVault) => {
    try {
      return (await journal.get(depositKey(vault.scriptHash))) !== undefined;
    } catch {
      return false;
    }
  };

  /** Stops before any paid search or Ledger approval when the Ledger recorded another deposit. */
  const assertFunding = (c: Current, vault: PublicVault) => {
    if (fundingDiffers(c.record, vault.funding))
      throw new Plain(
        `The deposit QSB has for this vault isn't the one your Ledger recorded. Nothing was started or signed. ${SAFE} ${CONTACT}`,
      );
  };

  /**
   * Makes sure this browser's journal holds the job's exact intent, as the SDK needs before it
   * asks the Ledger. One started in another browser (or before site data was cleared) is taken
   * back from QSB's job, only when it checks out against QSB's vault and the Ledger's record. If
   * this browser saved another one that never reached QSB, that one is cancelled at QSB first.
   * Only `shown`, the one the page asked the user to check (VaultView.fromElsewhere), is taken back,
   * and only in place of `replaces`, the saved one the user chose to give up (VaultView.savedWithdrawal).
   */
  const ensureIntent = async (c: Current, vault: PublicVault, job: Job, shown?: string, replaces?: string) => {
    const value = canonicalIntent(job.manifest as Manifest);
    const { text: saved } = await currentIntent(journal, vault.scriptHash);
    const recovered = isRecovered(c.record);
    if (recovered || saved !== value) {
      const problem = reclaimProblem(c.record, vault, job as Parameters<typeof reclaimProblem>[2], recovered);
      if (problem) throw new Plain(problem);
    }
    if (saved === value) return;
    if (shown !== sha256Hex(value))
      throw new Plain("This withdrawal was started in another browser. Nothing was asked of your Ledger. Check its address on this page, then approve it.");
    if (saved !== undefined && !parsedIntent(saved)) throw new Plain(DAMAGED_INTENT);
    if (saved !== undefined && replaces !== sha256Hex(saved))
      throw new Plain("QSB's withdrawal isn't the one saved in this browser. Nothing was asked of your Ledger. Compare both on this page and choose before you approve.");
    if (saved !== undefined)
      try {
        await withClient(c, (q) => q.withdrawals.cancel(vault.id));
      } catch (error) {
        if (!(error instanceof QsbError && error.code === "withdrawal_cancel_unconfirmed")) throw error;
        throw new Plain("QSB didn't answer clearly, so nothing was asked of your Ledger. Try approving again.", { cause: error });
      }
    const { key, text } = await currentIntent(journal, vault.scriptHash);
    if (text !== undefined) throw new Plain("The saved withdrawal changed. Nothing was signed. Try again.");
    await journal.claim(key, value);
  };

  /** What QSB says about a submitted withdrawal, at most once a minute. */
  const observe = async (c: Current, job: Job) => {
    const last = observed.get(job.id);
    if (last && now() - last.at < STATUS_MS) return last;
    try {
      const answer = await withClient(c, (q) => q.withdrawals.status(job.id));
      const status = answer.job.status === "confirmed" ? "confirmed" : typeof answer.submissionStatus === "string" ? answer.submissionStatus : undefined;
      const seen = { at: now(), status: status ?? last?.status, alert: answer.alert };
      observed.set(job.id, seen);
      return seen;
    } catch {
      return last;
    }
  };

  const needCurrent = async () => {
    const { current: c } = await discover();
    if (!c) throw new Plain("There's no vault on this Ledger yet. Create one first.");
    return c;
  };

  const byValue = <T extends { value: string }>(utxos: T[]) =>
    [...utxos].sort((a, b) => (BigInt(b.value) > BigInt(a.value) ? 1 : BigInt(b.value) < BigInt(a.value) ? -1 : 0));

  /**
   * This address's signed refund, if its inputs are all still at the deposit address; one whose
   * inputs left (confirmed, or spent otherwise) is dropped.
   */
  const liveRefund = (address: string, utxos: (Outpoint & { value: string })[]): SignedRefund | undefined => {
    const refund = refunds.get(address);
    if (!refund) return undefined;
    const unspent = new Map(utxos.map((u) => [pointKey(u), BigInt(u.value)]));
    const values = refund.inputs.map((i) => unspent.get(pointKey(i)));
    // Its signatures are checked too: another page of this site's origin can write to the same storage.
    if (values.every((v) => v !== undefined) && refundSigned(refund, values)) return refund;
    refunds.delete(address);
    return undefined;
  };

  /** The deposit address's outputs, less those a refund already sent spends: they're on their way out. */
  const notRefunded = <T extends Outpoint>(utxos: T[], refund?: SignedRefund) => {
    if (!refund?.broadcast) return utxos;
    const sent = new Set(refund.inputs.map(pointKey));
    return utxos.filter((u) => !sent.has(pointKey(u)));
  };

  /** What a refund to `to` spends now, or the refund already approved on the Ledger. */
  const refundTarget = async (to: string) => {
    const c = await needCurrent();
    const publicKey = hex.decode(c.signer.publicKey);
    const depositScript = p2wpkh(publicKey, NETWORK).script;
    const vault = await serviceVault(c);
    const script = refundScript(to, { depositScript, vaultScript: vault ? hex.decode(vault.scriptHex) : undefined });
    const all = await withClient(c, (q) => q.utxos());
    const base = { c, publicKey, depositScript, script, all };
    const signedRefund = liveRefund(c.address, all);
    if (signedRefund?.broadcast) throw new Plain("It was already sent back. Wait for it to confirm.");
    if (signedRefund && signedRefund.destination !== to)
      throw new Plain(`You already approved sending it back to ${signedRefund.destination}. Send it there: the same transaction is resent.`);
    if (signedRefund) return { ...base, inputs: [], signedRefund };
    const waiting = vault ? await pending.get(vault.id) : undefined;
    if (vault && (vault.status === "submitted" || (vault.status === "unfunded" && waiting)))
      throw new Plain("Your deposit is on its way, so nothing can be sent back now. Wait for it to confirm.");
    const job = vault && vault.status !== "unfunded" ? await newestJob(c, vault.id) : undefined;
    const inputs = refundableUtxos(all, [...(waiting ? spentBy(waiting.rawTxHex) : []), ...(job?.manifest.helper ? [job.manifest.helper] : [])]);
    if (!inputs.length) throw new Plain("There's no confirmed bitcoin at the deposit address to send back.");
    return { ...base, inputs, signedRefund: undefined };
  };

  /** The deposit address's previous transaction for `utxo`, from the service, checked against it. */
  const previousTx = async (c: Current, depositScript: Uint8Array, utxo: Outpoint & { value: string }) => {
    const ask = async () =>
      post<{ previousTxHex: string }>("/payment-input", { txid: utxo.txid, vout: utxo.vout, value: utxo.value }, await credentials(c.v, c.address).get());
    let answer: { previousTxHex: string };
    try {
      answer = await ask();
    } catch (error) {
      if (!(error instanceof ApiRequestError && error.status === 401)) throw error;
      sessions.delete(c.address);
      answer = await ask();
    }
    const raw = hex.decode(answer.previousTxHex);
    const prev = Transaction.fromRaw(raw, { allowUnknownInputs: true, allowUnknownOutputs: true, disableScriptCheck: true });
    const out = utxo.vout < prev.outputsLength ? prev.getOutput(utxo.vout) : undefined;
    if (prev.id !== utxo.txid.toLowerCase() || !out?.script || out.amount !== BigInt(utxo.value) || hex.encode(out.script) !== hex.encode(depositScript))
      throw new Error(`QSB's previous transaction for ${utxo.txid}:${utxo.vout} doesn't match it.`);
    return { raw, amount: out.amount };
  };

  /** POSTs the raw refund to the broadcast URL; the answer must be its txid. */
  const broadcast = async (refund: SignedRefund) => {
    const resend = "Nothing new needs approving: try again and the same transaction is resent.";
    let response: Response;
    try {
      response = await fetcher(await broadcastUrl(), { method: "POST", headers: { "content-type": "text/plain" }, body: refund.hex });
    } catch (cause) {
      throw new Plain(`Couldn't reach the Bitcoin network to send it back. Check your connection. ${resend}`, { cause });
    }
    const text = (await response.text().catch(() => "")).trim();
    if (!response.ok) {
      // Sent before (this page lost the answer): it's out there already.
      if (/already in (block ?chain|mempool)|txn-already-(known|in-mempool)/i.test(text)) return;
      throw new Plain(`The Bitcoin network didn't take it${text ? ` (${text.slice(0, 160)})` : ""}. ${resend}`, {
        cause: new Error(`Broadcast answered ${response.status}: ${text}`),
      });
    }
    if (text.toLowerCase() !== refund.txid)
      throw new Plain(`The broadcast answered with a different transaction than the one you approved. ${resend}`, {
        cause: new Error(`Broadcast answered ${text}, expected ${refund.txid}.`),
      });
  };

  return {
    selectVault(index) {
      selectedIndex = index;
    },

    snapshot: (s) =>
      serial(s, "Couldn't read your vault. Try again in a moment.", async (): Promise<Snapshot> => {
        const { current: c, vaultIndices, canRecover } = await discover();
        if (!c) return { vault: null, vaultIndices, canRecover };
        selectedIndex ??= c.v;
        // Both may need a sign-in: they share one (see credentials).
        const [allUtxos, vault] = await Promise.all([withClient(c, (q) => q.utxos()), serviceVault(c)]);
        const refund = liveRefund(c.address, allUtxos);
        const utxos = notRefunded(allUtxos, refund);
        const waitingSats = utxos.reduce((sum, u) => sum + BigInt(u.value), 0n);
        const sweepable = byValue(utxos).slice(0, MAX_SWEEP_INPUTS);
        const sweepableSats = sweepable.reduce((sum, u) => sum + BigInt(u.value), 0n);
        const waiting = vault ? await pending.get(vault.id) : undefined;
        // QSB records a deposit as confirmed only when asked for its funding status; the vault
        // list alone stays "submitted" after the deposit is mined.
        if (c.serviceVault?.status === "submitted" || (c.serviceVault?.status === "unfunded" && waiting)) {
          const id = c.serviceVault.id;
          const answer = await withClient(c, (q) => q.deposits.status(id)).catch(() => undefined);
          if (answer) c.serviceVault = answer.vault;
        }
        const current = c.serviceVault ?? null;
        const funded = !!current && current.status !== "unfunded";
        const job = funded ? await newestJob(c, current.id) : undefined;
        const depositInFlight = current?.status === "submitted" || (!funded && !!waiting);
        const needRates = !depositInFlight && (!funded || job?.status === "awaiting_authorization" || utxos.length > 0);
        const rates = needRates ? await withClient(c, (q) => q.rates()) : undefined;
        const minimumSats =
          !funded && rates ? minimumDeposit(current ? current.scriptHex.length / 2 : SCRIPT_LEN, minerRate(rates), sweepable.length) : undefined;
        const intent = funded && current ? await savedIntent(current) : undefined;
        // Also when this browser saved another withdrawal, which never reached QSB.
        const fromElsewhere = job?.status === "awaiting_authorization" && intent !== canonicalIntent(job.manifest as Manifest);
        const submission = job && (job.status === "submitted" || job.status === "confirmed") ? await observe(c, job) : undefined;
        const saved = intent !== undefined ? parsedIntent(intent) : undefined;
        const viewState = vaultStep({
          vault: current,
          pendingDeposit: !!waiting,
          waitingSats,
          sweepableSats,
          minimumSats,
          depositRejected: current ? rejected.get(current.id) : undefined,
          depositRecorded: !!current && !funded && (await depositRecorded(current)),
          job,
          savedIntent: intent !== undefined,
          savedIntentDamaged: intent !== undefined && !saved,
          fundingMismatch: !!current && funded && fundingDiffers(c.record, current.funding),
          feeTooLow: job?.status === "awaiting_authorization" && !!rates && intentRate(job.manifest) < minerFloor(rates),
          reclaimProblem:
            job && current && fromElsewhere
              ? reclaimProblem(c.record, current, job as Parameters<typeof reclaimProblem>[2], isRecovered(c.record))
              : undefined,
          submission,
        });
        const recovered = isRecovered(c.record);
        const { detail, canResume } = viewState;
        const step = recovered && ["ready-to-deposit", "awaiting-bitcoin", "deposit-closed"].includes(viewState.step)
          ? "recovery-unfunded"
          : viewState.step;
        const savedDestination = !job ? saved?.destination : undefined;
        const jobManifest = job?.manifest as Manifest | undefined;
        const signedTxHex = job && signedTx.get(job.id);
        const depositQuote = step === "ready-to-deposit" && rates
          ? sweepQuote(sweepable.map((u) => BigInt(u.value)), current ? current.scriptHex.length / 2 : SCRIPT_LEN, depositRate(minerRate(rates)))
          : undefined;
        const withdrawn = (job?.status === "submitted" || job?.status === "confirmed") && job.txid;
        // After the deposit confirmed, anything at the deposit address arrived later or didn't fit the sweep.
        const leftoverSats = current && (current.status === "confirmed" || current.status === "spent") && waitingSats > 0n ? waitingSats : undefined;
        // While a deposit is pending, nothing is refundable: a refund would spend its inputs.
        const refundable =
          step === "depositing" || step === "deposit-retry" || !rates
            ? []
            : refundableUtxos(utxos, [...(waiting ? spentBy(waiting.rawTxHex) : []), ...(job?.manifest.helper ? [job.manifest.helper] : [])]);
        const refundQuoted = refundable.length ? refundQuote(refundable.map((u) => BigInt(u.value)), LONGEST_REFUND_SCRIPT, refundRate(rates!)) : undefined;
        const refundableSats = refundQuoted && refundQuoted.amount >= DUST ? refundQuoted.total : undefined;
        const view: VaultView = {
          v: c.v,
          fingerprint: c.fingerprint,
          step,
          depositAddress: c.address,
          ...(recovered ? { recovered: true } : {}),
          ...(current === null ? { registrationPending: true } : {}),
          waitingSats,
          ...(minimumSats !== undefined ? { minimumSats } : {}),
          ...(current?.funding ? { vaultSats: BigInt(current.funding.value) } : {}),
          ...(withdrawn ? { txid: job.txid } : current?.funding ? { txid: current.funding.txid } : waiting ? { txid: waiting.txid } : {}),
          ...(job ? { destination: job.manifest.destination } : savedDestination ? { destination: savedDestination } : {}),
          ...(step === "ready-to-approve" && jobManifest ? { feeSats: BigInt(jobManifest.fee), payoutSats: BigInt(jobManifest.outputValue) } : {}),
          ...(depositQuote ? { feeSats: depositQuote.fee, payoutSats: depositQuote.amount } : {}),
          ...(signedTxHex ? { signedTxHex } : {}),
          ...(detail ? { detail } : {}),
          ...(canResume !== undefined ? { canResume } : {}),
          ...(step === "ready-to-approve" && fromElsewhere ? { fromElsewhere: sha256Hex(canonicalIntent(job!.manifest as Manifest)) } : {}),
          ...(step === "ready-to-approve" && fromElsewhere && saved && intent !== undefined
            ? { savedWithdrawal: { id: sha256Hex(intent), destination: saved.destination, payoutSats: BigInt(saved.outputValue) } }
            : {}),
          ...(leftoverSats !== undefined ? { leftoverSats } : {}),
          ...(refundableSats !== undefined ? { refundableSats } : {}),
          ...(step === "deposit-retry" || (step === "depositing" && (waiting || c.canResendDeposit)) ? { canRetryDeposit: true } : {}),
          ...(refund?.broadcast ? { refundTxid: refund.txid } : {}),
          ...(job ? { reference: job.id } : current ? { reference: current.id } : {}),
        };
        return { vault: view, vaultIndices, canRecover };
      }),

    recoverVault: (index, attestation, s) =>
      serial(s, "Couldn't recover the vault. Check the index and your Ledger connection.", async () => {
        if (!Number.isInteger(index) || index < 0 || index >= 2 ** 31) throw new Plain("Enter a valid vault index.");
        if (attestation.trim() !== RECOVERY_ATTESTATION) throw new Plain("Type the recovery statement to continue.");
        const { walletId, current, script } = await device.use(HINT.read, s, async (app) => {
          const info = await app.getVault(index);
          if (info.status !== "no-history" && info.status !== "unknown")
            throw new Plain("This Ledger doesn't report a lost record for that vault index. Use the existing vault picker if it appears there.");
          const state = await app.getState();
          let record: DeviceRecord = { v: index, state: "no-history", root: info.root, scriptHash: info.scriptHash, funding: null };
          if (info.status === "unknown") {
            const found = (await app.getRecords()).find((r) => r.v === index && r.state === "unknown");
            if (!found || hex.encode(found.scriptHash) !== hex.encode(info.scriptHash))
              throw new Plain("The Ledger's emergency vault record couldn't be verified.");
            record = found;
          }
          const script = await app.getScript(index);
          if (hex.encode(sha256(script)) !== hex.encode(info.scriptHash))
            throw new Plain("The recovered script doesn't match the Ledger's vault fingerprint.");
          return { walletId: hex.encode(state.walletId), current: await open(app, record), script: hex.encode(script) };
        });
        const vault = await serviceVault(current);
        if (!vault || vault.scriptHex.toLowerCase() !== script)
          throw new Plain("QSB has no registered vault matching this Ledger and index. Check the restored seed and vault index.");
        assertFunding(current, vault);
        // Existing submitted/spent withdrawals must remain viewable. An unspent check is repeated
        // before any attempt to create a withdrawal or authorize a disclosure.
        recovery = { walletId, record: current.record };
        selectedIndex = index;
        reviewed = undefined;
      }),

    createVault: (s, options) =>
      serial(s, "Couldn't start vault setup. Check that the Ledger is connected and the QSB app is open.", async () => {
        const { current: selected, vaultIndices } = await discover();
        if (selected && emergencyRecord(selected.record))
          throw new Plain("This vault was recovered for withdrawal or refunds only.");
        const latestIndex = vaultIndices[0] ?? -1;
        const setup = async (c: Current, retry: boolean) => {
          try {
            if (!retry || !(await serviceVault(c))) await register(c);
          } catch (error) {
            const reason = plain(error, "Try finishing setup again from this vault.");
            throw new Plain(`Vault #${c.v} is on your Ledger, but QSB setup is incomplete. ${reason.message}`, { cause: error });
          }
        };
        // The device may have kept the record even if the host lost the allocation response.
        if (allocationAfter !== undefined && latestIndex > allocationAfter) {
          selectedIndex = latestIndex;
          allocationAfter = undefined;
          await setup(await needCurrent(), true);
          return;
        }
        if (!options?.newVault && selected?.serviceVault === null) {
          await setup(selected, true);
          return;
        }
        allocationAfter = latestIndex;
        let v: number;
        try {
          ({ v } = await device.use(HINT.create, s, (app) => app.allocate()));
        } catch (error) {
          if (error instanceof PqbStatusError) {
            if (error.status === "NO_HISTORY")
              throw new Plain("This Ledger can't safely choose a new vault index because it doesn't have this seed's vault history.", { cause: error });
            if (error.status === "NO_ROOM")
              throw new Plain("The QSB app has no room for another vault record on this Ledger.", { cause: error });
            if (error.statusWord === 0x6901)
              throw new Plain("Dismiss the status screen on your Ledger, then try again.", { cause: error });
          }
          throw plain(error, "Couldn't confirm that the Ledger created a vault. Check the Ledger before trying again.");
        }
        selectedIndex = v;
        allocationAfter = undefined;
        const c = await needCurrent();
        c.serviceVault = null;
        await setup(c, false);
      }),

    showDepositAddress: (s) =>
      serial(s, "Couldn't show the address. Try again.", async () => {
        const c = await needCurrent();
        if (emergencyRecord(c.record)) throw new Plain("A recovered vault can't take new deposits.");
        const shown = await device.use(HINT.address, s, (app) => app.getDepositAddress(c.v, true));
        if (shown.address !== c.address) throw new Plain("Your Ledger showed a different address. Don't use this one; reconnect and try again.");
      }),

    deposit: (maxFeeSats, s) =>
      serial(s, "The deposit didn't go through. Try again in a moment.", async () => {
        const c = await needCurrent();
        if (emergencyRecord(c.record)) throw new Plain("A recovered vault can't take new deposits.");
        const vault = (await serviceVault(c)) ?? (await register(c));
        const refused = (reason?: string) => {
          rejected.set(vault.id, reason ?? "");
          return new Plain(`The deposit wasn't accepted${reason ? `: ${reason}` : "."} Nothing left the deposit address. This vault can't take another deposit.`);
        };
        if (await pending.get(vault.id)) {
          await resendDeposit(c, vault.id);
          return;
        }
        if (vault.status !== "unfunded" || vault.funding) throw new Plain("This vault already has its deposit.");
        const all = await withClient(c, (q) => q.utxos());
        const utxos = byValue(notRefunded(all, liveRefund(c.address, all))).slice(0, MAX_SWEEP_INPUTS);
        if (!utxos.length) throw new Plain("There's no confirmed bitcoin at the deposit address yet.");
        const floor = minerRate(await c.client.rates());
        const rate = assertRate(depositRate(floor));
        const quote = sweepQuote(
          utxos.map((u) => BigInt(u.value)),
          vault.scriptHex.length / 2,
          rate,
        );
        if (quote.fee > maxFeeSats)
          throw new Plain(`The deposit's network fee is now ${btc(quote.fee)}, more than this page showed. Nothing was signed. Check the new fee, then try again.`);
        // What the vault will hold, after this sweep's real fee, must cover its withdrawal later.
        if (quote.amount < withdrawalReserve(floor))
          throw new Plain("There isn't enough at the deposit address yet: the vault must be able to pay its withdrawal fee later. Send more to the same address.");
        const prepared = await withClient(c, (q) =>
          q.deposits.prepare(vault.id, {
            amount: quote.amount,
            feeRate: feeRateText(rate),
            utxos: utxos.map(({ txid, vout }) => ({ txid, vout })),
          }),
        );
        const outputs = Transaction.fromPSBT(base64.decode(prepared.psbt), { allowUnknownInputs: true, allowUnknownOutputs: true }).outputsLength;
        if (prepared.change !== "0" || outputs !== 1 || prepared.amount !== quote.amount.toString() || prepared.serviceFee)
          throw new Plain("QSB proposed a deposit your Ledger can't sign (it must move everything, with no change). Nothing was sent.");
        const signedPsbt = await c.signer.signPsbt(c.address, prepared.psbt, prepared.signInputs);
        const sent = await withClient(c, (q) => q.deposits.submit(prepared, signedPsbt, { costAccepted: true }));
        c.serviceVault = sent.vault;
        if (sent.submission === "rejected") throw refused(sent.reason);
        rejected.delete(vault.id);
      }),

    retryDeposit: (s) =>
      serial(s, "QSB couldn't confirm the resend. Try again to resend the same transaction.", async () => {
        const c = await needCurrent();
        const vault = await serviceVault(c);
        if (!vault || (vault.status !== "submitted" && vault.status !== "unfunded")) return;
        if (!(await pending.get(vault.id)) && !c.canResendDeposit)
          throw new Plain("There is no signed deposit to resend for this vault.");
        await resendDeposit(c, vault.id);
      }),

    quoteWithdrawal: (destination, s) =>
      serial(s, "Couldn't check the withdrawal fee. Try again in a moment.", async () => {
        reviewed = undefined;
        const to = destination.trim();
        let script: Uint8Array;
        try {
          script = payableScript(to);
        } catch {
          throw new Plain("That isn't a Bitcoin address this page can withdraw to. Check it and try again.");
        }
        const { c, vault, funding } = await withdrawalTarget();
        const rates = await withClient(c, (q) => q.rates());
        const { text: saved } = await currentIntent(journal, vault.scriptHash);
        const manifest = saved === undefined ? undefined : parsedIntent(saved);
        if (saved !== undefined && !manifest) throw new Plain(DAMAGED_INTENT);
        if (manifest && manifest.destination !== to)
          throw new Plain(`This vault is already set to withdraw to ${manifest.destination}. Review that withdrawal, or cancel it to choose another address.`);
        const outputScript = hex.encode(script);
        const value = BigInt(funding.value);
        const rate = manifest ? intentRate(manifest) : withdrawalQuoteRate(minerRate(rates), value, script.length);
        assertRate(rate);
        if (rate < minerFloor(rates)) throw new Plain(manifest ? SAVED_FEE_TOO_LOW : FEES_TOO_HIGH);
        const feeSats = manifest ? BigInt(manifest.fee) : (BigInt(withdrawalVsizeFor(script.length)) * rate + 999n) / 1000n;
        const payoutSats = value - feeSats;
        const minimumPayout = manifest ? 1n : DUST;
        if (payoutSats < minimumPayout)
          throw new Plain("The current network fee leaves too little bitcoin to withdraw. Try again when fees are lower.");
        const quote = Object.freeze({ destination: to, feeSats, payoutSats });
        const review = { quote, vaultId: vault.id, scriptHash: vault.scriptHash, funding: { ...funding }, outputScript, rate, saved };
        if (manifest && !matchesWithdrawalQuote(review, manifest))
          throw new Plain("The saved withdrawal doesn't match this vault's deposit. Contact QSB support.");
        reviewed = review;
        return quote;
      }),

    withdraw: (quote, s) =>
      serial(s, "The withdrawal didn't start. Check its status before trying again.", async () => {
        const review = reviewed;
        if (!review || review.quote !== quote) throw new Plain("Review the withdrawal fee and payout again before starting.");
        reviewed = undefined;
        const { c, vault, funding } = await withdrawalTarget();
        if (vault.id !== review.vaultId || vault.scriptHash !== review.scriptHash || !samePoint(funding, review.funding))
          throw new Plain("The vault changed. Get a new withdrawal quote.");
        const { text: saved } = await currentIntent(journal, vault.scriptHash);
        if (saved !== review.saved) throw new Plain("The withdrawal changed. Review it again before starting.");
        if (review.rate < minerFloor(await withClient(c, (q) => q.rates())))
          throw new Plain("The minimum network fee rose. Get a new withdrawal quote.");
        // Which output is the user's deposit, for a vault this browser's journal has none for. The Ledger
        // records it with every sweep. A recovered vault may have no record: then it is the one QSB
        // reports, which withdrawalTarget has just checked on Bitcoin.
        const deposit = recordFunding(c.record) ?? (isRecovered(c.record) ? funding : undefined);
        // Before a paid search: its result would only be as good as QSB's copy of the vault.
        await checkDescriptor(c, vault.publicStateJson);
        starting = review;
        try {
          await withClient(c, (q) => q.withdrawals.create(saved === undefined
            ? {
                vaultId: vault.id,
                destination: quote.destination,
                feeRate: feeRateText(review.rate),
                ...(deposit ? { funding: { txid: deposit.txid, vout: deposit.vout } } : {}),
                costAccepted: true,
              }
            : { vaultId: vault.id, costAccepted: true }));
        } finally {
          starting = undefined;
        }
      }),

    cancelWithdrawal: (s) =>
      serial(s, "The withdrawal wasn't cancelled. Try again in a moment.", async () => {
        reviewed = undefined;
        const c = await needCurrent();
        const vault = await serviceVault(c);
        if (!vault) throw new Plain("There's no withdrawal to cancel.");
        // QSB decides in one step whether it has this withdrawal. The SDK drops the saved one only
        // once QSB has confirmed that it doesn't and never will.
        await withClient(c, (q) => q.withdrawals.cancel(vault.id));
      }),

    resumeWithdrawal: (s) =>
      serial(s, "The search didn't continue. Try again in a moment.", async () => {
        const c = await needCurrent();
        const vault = await serviceVault(c);
        const job = vault && (await newestJob(c, vault.id));
        if (!job || job.status !== "paused") return;
        if (!jobPause(job.error).canResume) throw new Plain(jobPause(job.error).detail);
        await withClient(c, (q) => q.withdrawals.resume(job.id));
      }),

    finishWithdrawal: (s, fromElsewhere, replaces) =>
      serial(s, "The withdrawal wasn't sent. Try again in a moment.", async () => {
        const c = await needCurrent();
        const vault = await serviceVault(c);
        const job = vault && (await newestJob(c, vault.id));
        if (!vault || !job) throw new Plain("There's no withdrawal to finish.");
        if (job.status === "submitted" || job.status === "confirmed") return;
        let result = signed.get(job.id);
        if (!result) {
          if (job.status !== "awaiting_authorization") throw new Plain("The search isn't done yet.");
          assertFunding(c, vault);
          await checkRecoveryFunding(c, vault);
          // The Ledger signs once, with no fee bump: don't ask it unless the fee can be sent now.
          if (intentRate(job.manifest) < minerFloor(await c.client.rates())) throw new Plain(FEES_TOO_HIGH);
          // Before the SDK binds the vault to this solution in the journal, which can't be undone.
          await checkDescriptor(c, vault.publicStateJson);
          await ensureIntent(c, vault, job, fromElsewhere, replaces);
          result = await withClient(c, (q) => q.withdrawals.assemble(job.id));
          // Kept so a retry after a failed send resends these bytes instead of asking the Ledger again.
          signed.set(job.id, result);
          signedTx.set(job.id, result.rawTxHex);
        }
        // The user approved this exact transaction (outputs and fee) on the Ledger's screen.
        const sent = await withClient(c, (q) => q.withdrawals.submit(result, { approve: (review) => review.txid }));
        signed.delete(job.id);
        // "submitted" means the miner acknowledged it, "uncertain" that it may not have it: the
        // snapshot shows which until QSB's own checks say more.
        observed.set(job.id, { at: now(), status: sent.status });
      }),

    quoteRefund: (destination, s) =>
      serial(s, "Couldn't check the network fee. Try again in a moment.", async () => {
        reviewedRefund = undefined;
        const to = destination.trim();
        const { c, script, inputs, signedRefund, all } = await refundTarget(to);
        let quote: RefundQuote;
        if (signedRefund) {
          // Already approved: only those bytes can be sent, whatever the rate is now.
          const values = new Map(all.map((u) => [pointKey(u), BigInt(u.value)]));
          const total = signedRefund.inputs.reduce((sum, i) => sum + values.get(pointKey(i))!, 0n);
          quote = Object.freeze({ destination: to, feeSats: total - BigInt(signedRefund.amount), payoutSats: BigInt(signedRefund.amount) });
        } else {
          const { fee, amount } = refundQuote(inputs.map((u) => BigInt(u.value)), script.length, assertRate(refundRate(await withClient(c, (q) => q.rates()))));
          if (amount < DUST) throw new Plain("There's too little at the deposit address to pay the network fee and send it back.");
          quote = Object.freeze({ destination: to, feeSats: fee, payoutSats: amount });
        }
        reviewedRefund = { quote, address: c.address, inputs: inputs.map(pointKey) };
        return quote;
      }),

    refund: (quote, s) =>
      serial(s, "It wasn't sent back. Try again in a moment.", async () => {
        const review = reviewedRefund;
        if (!review || review.quote !== quote) throw new Plain("Review the network fee again before sending it back.");
        const to = quote.destination;
        const { c, publicKey, depositScript, script, inputs, signedRefund } = await refundTarget(to);
        if (c.address !== review.address || (!signedRefund && JSON.stringify(inputs.map(pointKey)) !== JSON.stringify(review.inputs)))
          throw new Plain("The bitcoin at the deposit address changed. Nothing was signed. Review it again.");
        let refund = signedRefund;
        if (!refund) {
          const previous: { raw: Uint8Array; amount: bigint }[] = [];
          for (const u of inputs) previous.push(await previousTx(c, depositScript, u));
          const tx = new Transaction({ version: 2, lockTime: 0 });
          inputs.forEach((u, i) =>
            tx.addInput({ txid: u.txid, index: u.vout, sequence: 0xfffffffd, witnessUtxo: { script: depositScript, amount: previous[i].amount } }),
          );
          tx.addOutput({ script, amount: quote.payoutSats });
          const signatures = await device.use(HINT.refund, s, (app) => app.signRefund(c.v, tx.unsignedTx, previous.map((p) => p.raw)));
          verifyRefund(tx, publicKey, signatures);
          signatures.forEach((signature, i) => {
            tx.updateInput(i, { partialSig: [[publicKey, signature]] });
            tx.finalizeIdx(i);
          });
          refund = { txid: tx.id, hex: hex.encode(tx.extract()), destination: to, inputs: inputs.map(({ txid, vout }) => ({ txid, vout })), amount: quote.payoutSats.toString(), broadcast: false };
          // Kept before broadcasting, so a retry resends these bytes instead of asking the Ledger again.
          refunds.set(c.address, refund);
        }
        await broadcast(refund);
        refunds.set(c.address, { ...refund, broadcast: true });
        reviewedRefund = undefined;
        return { txid: refund.txid };
      }),
  };
}
