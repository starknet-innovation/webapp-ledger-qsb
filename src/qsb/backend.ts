// What the vault screens need, in the user's terms. Two implementations:
// - src/qsb/ledgerBackend.ts: the PQB Ledger app (device-held vault) and the QSB SDK/service;
// - src/qsb/demo.ts: a simulation for `?demo`.
//
// The user can choose among the Ledger's vaults. The newest opens by default.
// A vault takes one deposit (everything at its deposit address, swept in one transaction) and
// one withdrawal (everything, to one address, after a search that takes hours).
import type { Say } from "../ledger/session";

export type VaultStep =
  /** The deposit address is empty or has too little confirmed bitcoin to move into the vault. */
  | "awaiting-bitcoin"
  /** Enough confirmed bitcoin at the deposit address (at least `minimumSats`), ready to be moved in. */
  | "ready-to-deposit"
  /** The deposit (sweep) was sent; waiting for confirmation. */
  | "depositing"
  /** A signed deposit is available to resend, but submission is unconfirmed. */
  | "deposit-retry"
  /** The vault's one deposit was signed but the miner refused it: it can't take another. `detail` may say why. */
  | "deposit-closed"
  /** A recovered vault has no confirmed sweep and cannot be funded again. */
  | "recovery-unfunded"
  /** The vault holds the bitcoin. A withdrawal can start. */
  | "in-vault"
  /**
   * This browser saved a withdrawal to `destination`, but QSB never received it (cut off): start
   * that same one (the SDK only resumes a saved withdrawal unchanged), or cancel it.
   */
  | "withdrawal-not-started"
  /** A withdrawal's search is running (hours). */
  | "searching"
  /** The search is paused; `detail` says why, `canResume` whether the user can continue it. */
  | "paused"
  /** The search is done, but its fee is below the miner's minimum now: wait for fees to drop. */
  | "waiting-for-fees"
  /** The search is done: approve the withdrawal on the Ledger. */
  | "ready-to-approve"
  /** The withdrawal was sent and the miner has it; waiting for confirmation. Keep the vault. */
  | "sending"
  /** The withdrawal may have been sent; QSB is checking. Keep the vault. */
  | "checking-send"
  /** The withdrawal is confirmed. The vault is finished. */
  | "sent"
  /** Something needs QSB's operator; `detail` says what. Nothing more can be done from the page. */
  | "failed";

export type VaultView = {
  /** The vault's index on the Ledger. */
  v: number;
  /** First 8 bytes of the vault's commitment root, as the Ledger shows it, e.g. "6c37 5dd4 d49e 27a6". */
  fingerprint: string;
  step: VaultStep;
  /** The vault's own deposit address (P2WPKH, derived on the Ledger). */
  depositAddress: string;
  /** This vault uses the Ledger's emergency path after loss of its records. */
  recovered?: boolean;
  /** The Ledger has allocated this vault, but QSB has not registered it yet. */
  registrationPending?: boolean;
  /** Confirmed sats waiting at the deposit address (what a deposit would sweep, before fee). */
  waitingSats: bigint;
  /**
   * The least the deposit address must hold before it can be moved in: enough to pay the deposit's
   * fee and leave a vault that can still pay its own withdrawal fee if fees rise.
   */
  minimumSats?: bigint;
  /** Sats in the vault (the deposit's vault output), once deposited. */
  vaultSats?: bigint;
  /** The deposit's or the withdrawal's txid, for "View the transaction". */
  txid?: string;
  /** The withdrawal's destination, once one started. */
  destination?: string;
  /**
   * "ready-to-deposit": the deposit's exact network fee, and what the vault then holds.
   * "ready-to-approve": the withdrawal's exact network fee, and what `destination` receives.
   */
  feeSats?: bigint;
  payoutSats?: bigint;
  /** The signed withdrawal, if this page has it: the user can save a copy. */
  signedTxHex?: string;
  /** Why the last step failed or stopped, in plain words. */
  detail?: string;
  /** "paused": the user can continue the search (Backend.resumeWithdrawal). */
  canResume?: boolean;
  /**
   * "ready-to-approve": the withdrawal was started in another browser; ask the user to check the
   * address. This is its hash, for `finishWithdrawal`.
   */
  fromElsewhere?: string;
  /**
   * With `fromElsewhere`: another withdrawal this browser saved, which approving would give up.
   * The user must choose explicitly; `id` is then `finishWithdrawal`'s `replaces`.
   */
  savedWithdrawal?: { id: string; destination: string; payoutSats: bigint };
  /**
   * Confirmed sats still at the deposit address after the deposit confirmed (arrived later, or
   * beyond what one sweep takes). Not in the vault, and this page can't move them yet.
   */
  leftoverSats?: bigint;
  /**
   * Confirmed sats at the deposit address that can be sent back now with `refund`: everything there
   * (at most the 8 largest outputs) unless a deposit is pending, which keeps its inputs. Set only when
   * a refund would leave more than dust after its fee; absent otherwise.
   */
  refundableSats?: bigint;
  /** The service can resend a submitted deposit using the same signed bytes. */
  canRetryDeposit?: boolean;
  /** The last refund this page sent, until the deposit address no longer holds its inputs. */
  refundTxid?: string;
  /** An identifier to give QSB's operator (the withdrawal's, else the vault's). */
  reference?: string;
};

export type WithdrawalQuote = Readonly<{
  destination: string;
  feeSats: bigint;
  payoutSats: bigint;
}>;

/** A refund's exact fee, and what the destination receives. */
export type RefundQuote = WithdrawalQuote;

export type Snapshot = {
  /** Vault indices on this Ledger, newest first. */
  vaultIndices: number[];
  /** This Ledger can look up a vault whose records were lost. */
  canRecover?: boolean;
  /** The current vault, or null when the user has none in progress. */
  vault: VaultView | null;
};

export interface Backend {
  /** Reads the Ledger and the QSB service. May ask the Ledger to approve a sign-in (`say` tells the user). */
  snapshot(say: Say): Promise<Snapshot>;
  /** Opens a QSB-registered vault by index after confirming the user's recovery attestation. */
  recoverVault?(index: number, attestation: string, say: Say): Promise<void>;
  /** Selects which Ledger vault subsequent reads and actions address. */
  selectVault(index: number): void;
  /**
   * Creates a vault on the Ledger and registers it with QSB. Three approvals on the device: create
   * the vault, export its menu points to the solver, sign in. Resolves once it's registered.
   */
  createVault(say: Say, options?: { newVault: true }): Promise<void>;
  /** Shows the current vault's deposit address on the Ledger so the user can compare it. */
  showDepositAddress(say: Say): Promise<void>;
  /**
   * Sweeps everything at the deposit address into the vault (approve on the Ledger), then sends it.
   * Refused before the Ledger is asked if the fee is now above `maxFeeSats`, the one the user saw.
   */
  deposit(maxFeeSats: bigint, say: Say): Promise<void>;
  /** Resends only a previously signed deposit for the selected vault. */
  retryDeposit(say: Say): Promise<void>;
  /** Previews the exact fee and payout without creating a search or saving a new intent. */
  quoteWithdrawal(destination: string, say: Say): Promise<WithdrawalQuote>;
  /** Starts the search for the quote the user reviewed. */
  withdraw(quote: WithdrawalQuote, say: Say): Promise<void>;
  /**
   * "withdrawal-not-started": drops the saved withdrawal, so another can start with a new address
   * and fee. Refused when QSB has the withdrawal after all; the next snapshot then shows it.
   */
  cancelWithdrawal(say: Say): Promise<void>;
  /** Continues a paused search, when `canResume`. */
  resumeWithdrawal(say: Say): Promise<void>;
  /**
   * Once the search is done: approve on the Ledger, then send. `fromElsewhere` is the one of the
   * view the user approved from: a withdrawal started in another browser goes on only if it is that one. `replaces` is the
   * `savedWithdrawal` the user chose to give up for it.
   */
  finishWithdrawal(say: Say, fromElsewhere?: string, replaces?: string): Promise<void>;
  /** Previews the exact fee and payout of a refund to `destination`. Signs nothing. */
  quoteRefund(destination: string, say: Say): Promise<RefundQuote>;
  /**
   * Sends everything refundable at the deposit address (see `refundableSats`), exactly as in the
   * quote the user reviewed, after the user approves it on the Ledger. The bitcoin never enters the
   * vault. Returns the refund's txid once it's broadcast.
   */
  refund(quote: RefundQuote, say: Say): Promise<{ txid: string }>;
}

export const RECOVERY_ATTESTATION = "I have never approved a withdrawal for this vault outside this QSB service";

export const SATS = 100_000_000n;
export const btc = (sats: bigint) => {
  const whole = sats / SATS;
  const frac = (sats % SATS).toString().padStart(8, "0").replace(/0+$/, "");
  return `${whole}${frac ? `.${frac}` : ""} BTC`;
};
