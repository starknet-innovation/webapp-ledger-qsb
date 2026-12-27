// A simulated Ledger and QSB service (add ?demo to the address). No device, no network, no bitcoin.
// Other screens: ?demo=fail (the withdrawal needs the operator), ?demo=pause (the search pauses),
// ?demo=fees (fees rose before approval), ?demo=uncertain (the send is being checked),
// ?demo=unsent (QSB never got the withdrawal), ?demo=leftover (bitcoin left at the deposit address),
// ?demo=underfunded (below the sweep minimum), ?demo=elsewhere (QSB has another withdrawal than this browser).
import type { Device, Say } from "../ledger/device";
import type { Backend, VaultView } from "./backend";

const wait = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const addressFor = (v: number) => `bc1qdemo${v.toString(16).padStart(31, "0")}demo`;
const DEPOSIT_TXID = "d".repeat(64);
const WITHDRAW_TXID = "e".repeat(64);
const REFUND_TXID = "b".repeat(64);
const FEE = 420n;

let installed = false;
let vaults = 0;

export const demoDevice: Device = {
  name: "Ledger (demo)",
  async openApp() {
    await wait(500);
    return installed;
  },
  async install(progress, say) {
    say("On your Ledger, allow Ledger Manager.");
    await wait(1500);
    say("");
    for (let i = 1; i <= 20; i++) {
      await wait(120);
      progress(i / 20);
    }
    installed = true;
  },
  async status() {
    return { version: "0.3.0", profile: "PQB-v1", vaults, signIn: true };
  },
  async depositAddress(v) {
    return { address: addressFor(v) };
  },
  async use() {
    throw new Error("The demo has no Ledger.");
  },
  async signIn() {
    throw new Error("The demo doesn't sign in.");
  },
  async disconnect() {},
};

const fingerprintFor = (v: number) =>
  Array.from({ length: 4 }, (_, i) => ((0x6c37 + v * 0x1f3d + i * 0x9e27) & 0xffff).toString(16).padStart(4, "0")).join(" ");

export function demoBackend(): Backend {
  const vaultByIndex = new Map<number, VaultView>();
  let selected: VaultView | null = null;
  let signedIn = false;
  const variant = new URLSearchParams(location.search).get("demo");
  let failNext = variant === "fail";
  let pauseNext = variant === "pause";
  let feesNext = variant === "fees";
  let unsentNext = variant === "unsent";

  /** A Ledger approval: the hint stays up while the "user" reads the screen. */
  const approve = async (say: Say, hint = "Check the details on your Ledger, then approve.") => {
    say(hint);
    await wait(2000);
    say("");
  };
  const vault = () => {
    if (!selected) throw new Error("You don't have a vault yet.");
    return selected;
  };
  /** Moves a vault on after `ms` if it is still at the same step. */
  const later = (ms: number, from: VaultView, change: Partial<VaultView>) => {
    const step = from.step;
    setTimeout(() => {
      if (from.step === step) Object.assign(from, change);
    }, ms);
  };

  /** The finished search, waiting for approval. ?demo=elsewhere: QSB's isn't the one saved here. */
  const approval = (v: VaultView): Partial<VaultView> => ({
    step: "ready-to-approve",
    feeSats: FEE,
    payoutSats: (v.vaultSats ?? 0n) - FEE,
    ...(variant === "elsewhere"
      ? { fromElsewhere: "demo", destination: addressFor(0xe15e), savedWithdrawal: { id: "saved", destination: v.destination ?? "", payoutSats: (v.vaultSats ?? 0n) - FEE } }
      : {}),
  });

  return {
    async snapshot(say) {
      if (!signedIn) {
        await approve(say, "Approve the sign-in on your Ledger.");
        signedIn = true;
      }
      return { vault: structuredClone(selected), vaultIndices: [...vaultByIndex.keys()].reverse() };
    },
    selectVault(index) {
      const target = vaultByIndex.get(index);
      if (!target) throw new Error("That vault is not available.");
      selected = target;
    },
    async createVault(say) {
      await approve(say, "On your Ledger, approve creating the vault (1 of 3).");
      await approve(say, "On your Ledger, approve sharing the vault's details (2 of 3).");
      await approve(say, "On your Ledger, approve the sign-in (3 of 3).");
      const v = vaults++;
      const created: VaultView = { v, fingerprint: fingerprintFor(v), step: "awaiting-bitcoin", depositAddress: addressFor(v), waitingSats: 0n, minimumSats: 41_000n };
      vaultByIndex.set(v, created);
      selected = created;
      // Someone sends bitcoin to the deposit address and it confirms.
      later(
        5000,
        created,
        variant === "underfunded"
          ? { waitingSats: 12_000n, refundableSats: 12_000n, detail: "The balance is below the minimum needed to move it into this vault." }
          : { step: "ready-to-deposit", waitingSats: 250_000n, minimumSats: undefined, refundableSats: 250_000n, feeSats: FEE, payoutSats: 250_000n - FEE },
      );
    },
    async showDepositAddress(say) {
      await approve(say, "Compare the address on your Ledger with the one on this page.");
    },
    async deposit(_maxFeeSats, say) {
      const current = vault();
      await approve(say, `On your Ledger, check the amount and approve the deposit.`);
      Object.assign(current, { step: "depositing", vaultSats: current.waitingSats - FEE, waitingSats: 0n, refundableSats: undefined, refundTxid: undefined, txid: DEPOSIT_TXID });
      later(
        6000,
        current,
        variant === "leftover" ? { step: "in-vault", waitingSats: 12_000n, leftoverSats: 12_000n, refundableSats: 12_000n } : { step: "in-vault" },
      );
    },
    async retryDeposit() {},
    async quoteWithdrawal(destination) {
      return { destination, feeSats: FEE, payoutSats: (vault().vaultSats ?? 0n) - FEE };
    },
    async withdraw({ destination }) {
      const current = vault();
      await wait(600);
      if (unsentNext) {
        unsentNext = false;
        Object.assign(current, { step: "withdrawal-not-started", destination });
        throw new Error("QSB didn't confirm that the withdrawal started. If this page still offers to start it, review it again or cancel it. Both are safe.");
      }
      Object.assign(current, { step: "searching", destination, detail: undefined, txid: DEPOSIT_TXID, reference: "3f1c2a9e-demo" });
      if (failNext) {
        failNext = false;
        later(6000, current, {
          step: "failed",
          detail:
            "The search stopped. Your bitcoin is safe in the vault. It can't be restarted from this page. This needs QSB's operator: contact them and mention the reference below.",
        });
      } else if (pauseNext) {
        pauseNext = false;
        later(5000, current, { step: "paused", canResume: true, detail: "QSB has paused withdrawals for now. Your bitcoin is safe in the vault. Once QSB is back, continue the search." });
      } else if (feesNext) {
        feesNext = false;
        later(6000, current, { step: "waiting-for-fees" });
        setTimeout(() => current.step === "waiting-for-fees" && Object.assign(current, approval(current)), 14000);
      } else later(8000, current, approval(current));
    },
    async cancelWithdrawal() {
      const current = vault();
      await wait(600);
      Object.assign(current, { step: "in-vault", destination: undefined });
    },
    async resumeWithdrawal() {
      const current = vault();
      await wait(600);
      Object.assign(current, { step: "searching", detail: undefined, canResume: undefined });
      later(6000, current, approval(current));
    },
    async finishWithdrawal(say) {
      const current = vault();
      await approve(say, "On your Ledger, check the address and amount, then approve the withdrawal.");
      Object.assign(current, { step: variant === "uncertain" ? "checking-send" : "sending", txid: WITHDRAW_TXID, signedTxHex: "00", fromElsewhere: undefined, savedWithdrawal: undefined });
      if (variant === "uncertain") later(6000, current, { step: "sending" });
      setTimeout(() => current.step === "sending" && Object.assign(current, { step: "sent" }), variant === "uncertain" ? 14000 : 8000);
    },
    async quoteRefund(destination) {
      const current = vault();
      if (current.step === "depositing" || !current.refundableSats) throw new Error("There's nothing to send back right now.");
      if (destination.trim() === current.depositAddress) throw new Error("That's this vault's own address. Send it back to another address.");
      return { destination, feeSats: FEE, payoutSats: current.refundableSats - FEE };
    },
    async refund(_quote, say) {
      const current = vault();
      await approve(say, "Check the address and amount on your Ledger, then approve.");
      // Everything at the deposit address leaves; a vault that wasn't funded waits for bitcoin again.
      Object.assign(current, {
        refundableSats: undefined,
        refundTxid: REFUND_TXID,
        waitingSats: 0n,
        leftoverSats: undefined,
        ...(current.step === "ready-to-deposit" || current.step === "awaiting-bitcoin" ? { step: "awaiting-bitcoin", minimumSats: 41_000n, detail: undefined } : {}),
      });
      return { txid: REFUND_TXID };
    },
  };
}
