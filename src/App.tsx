import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { config } from "./env";
import { connectLedger, ledgerSupported, type Device } from "./ledger/device";
import type { AppStatus } from "./ledger/session";
import { btc, RECOVERY_ATTESTATION, type Backend, type RefundQuote, type Snapshot, type VaultView, type WithdrawalQuote } from "./qsb/backend";
import { demoBackend, demoDevice } from "./qsb/demo";

// The real backend, loaded only when the vault flow is on, so the demo bundle doesn't carry it.
// A glob rather than import(): the app still builds while the file doesn't exist.
const ledgerBackendModule = import.meta.glob<typeof import("./qsb/ledgerBackend")>("./qsb/ledgerBackend.ts");

type Step = "connect" | "install" | "vault";
const STEPS: { id: Step; label: string }[] = [
  { id: "connect", label: "Connect" },
  { id: "install", label: "Install" },
  { id: "vault", label: "Your vault" },
];

const message = (error: unknown) => (error instanceof Error && error.message ? error.message : "Something went wrong. Try again.");

/** Runs one action at a time and keeps its busy state, Ledger hint and error for the screen. */
function useAction() {
  const [busy, setBusy] = useState(false);
  const [hint, setHint] = useState("");
  const [error, setError] = useState("");
  const run = useCallback(async (action: (say: (hint: string) => void) => Promise<void>) => {
    setBusy(true);
    setError("");
    try {
      await action(setHint);
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
      setHint("");
    }
  }, []);
  return { busy, hint, error, run };
}

function Feedback({ hint, error }: { hint: string; error: string }) {
  return (
    <>
      {hint && (
        <p className="hint" role="status">
          <span className="pulse" aria-hidden /> {hint}
        </p>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </>
  );
}

export function App() {
  const [step, setStep] = useState<Step>("connect");
  const [device, setDevice] = useState<Device>();
  const [backend, setBackend] = useState<Backend>();
  const [status, setStatus] = useState<AppStatus>();
  const action = useAction();
  const [progress, setProgress] = useState<number>();

  const showVault = async (d: Device) => {
    if (config.demo) setBackend(demoBackend());
    else {
      const current = await d.status();
      setStatus(current);
      if (config.vaultFlow) {
        if (!current.signIn)
          throw new Error("This QSB app version can't sign in. Contact QSB support before updating. An update erases the app's vault records.");
        const load = ledgerBackendModule["./qsb/ledgerBackend.ts"];
        if (!load) throw new Error("This build can't open vaults yet.");
        const { ledgerBackend } = await load();
        setBackend(ledgerBackend(d));
      }
    }
    setStep("vault");
  };

  const connect = () =>
    action.run(async (say) => {
      const d = config.demo ? demoDevice : await connectLedger();
      setDevice(d);
      if (await d.openApp(say)) await showVault(d);
      else setStep("install");
    });

  const install = () =>
    action.run(async (say) => {
      if (!device) return;
      try {
        // Check again before installing in case the device changed after the first check.
        if (!(await device.openApp(say))) {
          setProgress(0);
          await device.install(setProgress, say);
          if (!(await device.openApp(say))) throw new Error("The QSB app is still missing after installation. Reconnect your Ledger and try again.");
        }
        await showVault(device);
      } catch (error) {
        setStep("connect");
        throw error;
      } finally {
        setProgress(undefined);
      }
    });

  const current = STEPS.findIndex((s) => s.id === step);
  return (
    <main>
      <header>
        <strong className="brand">QSB Vault</strong>
        <span className="tagline">Quantum-safe bitcoin, on your Ledger</span>
      </header>
      {config.demo && <p className="demo">Demo: nothing here is real. No Ledger, no bitcoin.</p>}
      <ol className="steps">
        {STEPS.map((s, i) => (
          <li key={s.id} className={i < current ? "done" : i === current ? "now" : ""} aria-current={i === current ? "step" : undefined}>
            <span className="dot">{i < current ? "✓" : i + 1}</span> {s.label}
          </li>
        ))}
      </ol>

      <section className="card">
        {step === "connect" && (
          <>
            <h1>Connect your Ledger</h1>
            {config.demo || ledgerSupported() ? (
              <>
                <p>Plug it in with its cable and unlock it.</p>
                <button className="primary" onClick={connect} disabled={action.busy}>
                  {action.busy ? "Connecting…" : "Connect Ledger"}
                </button>
              </>
            ) : (
              <p className="error">This browser can't talk to a Ledger. Open this page in Chrome, Edge or Brave on a computer.</p>
            )}
            <Feedback {...action} />
            <p className="small">QSB Vault works only with a Ledger. Your keys never leave it.</p>
          </>
        )}

        {step === "install" && (
          <>
            <h1>Add the QSB app to your Ledger</h1>
            <p>Installation takes about a minute.</p>
            {config.install === "sideload" && (
              <p className="note">
                Your Ledger will say this app isn't verified by Ledger and ask you to allow it. That's expected: it is
                research software that Ledger hasn't reviewed. It will also show an identifier. Compare it with the one
                shown here during the installation, and decline if they differ.
              </p>
            )}
            <p className="note">
              Keep the app on your Ledger for as long as you have a vault. Removing or reinstalling it erases its vault
              records, including which withdrawal it already approved. If this Ledger held a vault before, or another
              Ledger with the same recovery phrase does, use that vault from one Ledger only.
            </p>
            {progress === undefined ? (
              <button className="primary" onClick={install} disabled={action.busy}>
                {action.busy ? "Opening the app…" : "Install QSB app"}
              </button>
            ) : (
              <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(progress * 100)}>
                <div style={{ width: `${Math.round(progress * 100)}%` }} />
                <span>{progress > 0 ? `Installing… ${Math.round(progress * 100)}%` : "Getting ready…"}</span>
              </div>
            )}
            <Feedback {...action} />
            <p className="small">Keep your Ledger plugged in until it's done.</p>
          </>
        )}

        {step === "vault" && backend && <Vault backend={backend} />}
        {step === "vault" && !backend && status && (
          <>
            <h1>Your Ledger is ready</h1>
            <p>
              The app is installed and working (version {status.version}).{" "}
              {status.vaults === 0
                ? "This Ledger has no vault yet."
                : `This Ledger holds ${status.vaults} vault${status.vaults === 1 ? "" : "s"}.`}
            </p>
            <p className="note">Vault creation, deposits and withdrawals are disabled in this build.</p>
            <p className="small">Nothing on your Ledger changed apart from the new app.</p>
          </>
        )}
      </section>

      <footer>
        Research software, not audited. Only use amounts you can afford to lose.
        {device && step !== "connect" && <> · Connected: {device.name}</>}
      </footer>
    </main>
  );
}

type Say = (hint: string) => void;

function Vault({ backend }: { backend: Backend }) {
  const [snap, setSnap] = useState<Snapshot>();
  const [vaultIndices, setVaultIndices] = useState<number[]>([]);
  const [loadError, setLoadError] = useState("");
  const [recovering, setRecovering] = useState(false);
  const [loadHint, setLoadHint] = useState("");
  const action = useAction();
  // No polling while an action or another read is running: both may need the Ledger.
  const working = useRef(false);
  const reading = useRef<Promise<void> | undefined>(undefined);

  const refresh = useCallback(() => {
    if (reading.current) return reading.current;
    const pending = backend.snapshot(setLoadHint)
      .then((next) => {
        setSnap(next);
        setVaultIndices(next.vaultIndices);
        setLoadError("");
      })
      .catch((e: unknown) => setLoadError(message(e)))
      .finally(() => {
        reading.current = undefined;
        setLoadHint("");
      });
    reading.current = pending;
    return pending;
  }, [backend]);

  useEffect(() => {
    void refresh();
    // Each read makes QSB ask its Bitcoin data provider, which limits how often it answers. A hidden
    // tab doesn't read; it catches up when shown again.
    const check = () => !working.current && !document.hidden && void refresh();
    const timer = setInterval(check, config.demo ? 2000 : 60000);
    document.addEventListener("visibilitychange", check);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", check);
    };
  }, [refresh]);

  const act = async (work: (say: Say) => Promise<void>, changesVault = false) => {
    if (working.current) return;
    working.current = true;
    await action.run(async (say) => {
      try {
        await reading.current;
        await work(say);
      } finally {
        if (changesVault) {
          // A vault can be allocated before its registration fails. Reload the selected vault
          // before letting the user sign against any vault shown on the previous screen.
          setSnap(undefined);
        }
        await refresh();
        working.current = false;
      }
    });
  };

  const createVault = (newVault = false) =>
    act((say) => backend.createVault(say, newVault ? { newVault: true } : undefined), true);
  const busy = action.busy;
  const vault = snap?.vault;
  const vaultPicker = (vaultIndices.length > 1 || (!snap && vaultIndices.length > 0)) && (
    <div className="vault-picker">
      <label htmlFor="active-vault">Ledger vault</label>
      <select
        id="active-vault"
        value={vault?.v ?? ""}
        disabled={busy}
        onChange={(event) => {
          const index = Number(event.currentTarget.value);
          void act(async () => backend.selectVault(index), true);
        }}
      >
        {!vault && <option value="" disabled>Choose a vault</option>}
        {vaultIndices.map((index) => (
          <option key={index} value={index}>Vault #{index}</option>
        ))}
      </select>
    </div>
  );

  // A Ledger prompt from a background check, or a failed check, shows under the screen.
  const feedback = (
    <>
      <Feedback hint={action.hint || loadHint} error={action.error} />
      {loadError && <p className="error" role="alert">Couldn't check for updates: {loadError}</p>}
    </>
  );
  if (!snap)
    return (
      <>
        {vaultPicker}
        <h1>{loadError ? "Couldn't open your vault" : "Opening your vault…"}</h1>
        {feedback}
        {loadError ? (
          <button className="secondary" disabled={busy} onClick={refresh}>Try again</button>
        ) : !action.hint && !loadHint && (
          <Feedback hint="Checking your Ledger…" error="" />
        )}
      </>
    );

  const recover = backend.recoverVault;
  const recoveryButton = recover && snap.canRecover && (
    <button className="secondary" disabled={busy} onClick={() => setRecovering(true)}>
      Recover an existing vault
    </button>
  );
  if (recover && recovering)
    return (
      <RecoverVault
        busy={busy}
        onCancel={() => setRecovering(false)}
        onRecover={(index, attestation) => act(async (say) => {
          await recover(index, attestation, say);
          setRecovering(false);
        }, true)}
      >
        {feedback}
      </RecoverVault>
    );

  if (!vault)
    return (
      <>
        <h1>Create your vault</h1>
        <p>Your vault keeps your bitcoin safe, even from future quantum computers. Only your Ledger can open it.</p>
        <div className="vault-actions">
          <button className="primary" disabled={busy} onClick={() => createVault()}>
            {busy ? "Waiting for your Ledger…" : "Create my vault"}
          </button>
          {recoveryButton}
        </div>
        {feedback}
        <p className="small">Your Ledger will ask you to approve three times.</p>
      </>
    );

  return (
    <>
      {vaultPicker}
      {vault.recovered && <p className="note">Recovered vault #{vault.v}. Use this vault to withdraw or refund existing bitcoin.</p>}
      <VaultStepScreen key={vault.v} vault={vault} backend={backend} busy={busy} act={act} createVault={createVault} feedback={feedback} />
      {recoveryButton}
    </>
  );
}

function RecoverVault({ busy, onCancel, onRecover, children }: {
  busy: boolean;
  onCancel: () => void;
  onRecover: (index: number, attestation: string) => void;
  children: ReactNode;
}) {
  const [index, setIndex] = useState("");
  const [attestation, setAttestation] = useState("");
  const validIndex = /^\d+$/.test(index) && Number(index) < 2 ** 31;
  return (
    <form onSubmit={(event) => {
      event.preventDefault();
      if (validIndex && attestation.trim() === RECOVERY_ATTESTATION) onRecover(Number(index), attestation);
    }}>
      <h1>Recover an existing vault</h1>
      <p>Use a Ledger restored with the original wallet backup. Enter the vault number from your records.</p>
      <p>Use only this copy of the vault from now on. A previous withdrawal approved outside QSB might still be at a miner. Approving a different withdrawal could expose the vault's bitcoin.</p>
      <label htmlFor="recovery-index">Vault number</label>
      <input id="recovery-index" inputMode="numeric" value={index} onChange={(event) => setIndex(event.target.value)} disabled={busy} />
      <label htmlFor="recovery-attestation">Type this statement to continue</label>
      <p><strong>{RECOVERY_ATTESTATION}</strong></p>
      <input id="recovery-attestation" value={attestation} onChange={(event) => setAttestation(event.target.value)} disabled={busy} autoComplete="off" spellCheck={false} />
      <div className="vault-actions">
        <button className="primary" disabled={busy || !validIndex || attestation.trim() !== RECOVERY_ATTESTATION}>
          {busy ? "Checking vault…" : "Recover vault"}
        </button>
        <button type="button" className="secondary" disabled={busy} onClick={onCancel}>Cancel</button>
      </div>
      {children}
    </form>
  );
}

type VaultScreenProps = {
  vault: VaultView;
  backend: Backend;
  busy: boolean;
  act: (work: (say: Say) => Promise<void>) => Promise<void>;
  createVault: (newVault?: boolean) => Promise<void>;
  feedback: ReactNode;
};

function VaultStepScreen(props: VaultScreenProps) {
  const { vault, backend, busy, act, feedback } = props;
  const [refunding, setRefunding] = useState(false);
  // Never while a deposit is on its way: sending its inputs back would cancel it.
  const refundable = vault.step !== "depositing" && vault.step !== "deposit-retry" && vault.refundableSats !== undefined ? vault.refundableSats : undefined;
  if (refunding && refundable !== undefined)
    return (
      <Refund
        sats={refundable}
        busy={busy}
        onCancel={() => setRefunding(false)}
        onQuote={(destination, onReady) => act(async (say) => onReady(await backend.quoteRefund(destination, say)))}
        onSubmit={(quote) =>
          act(async (say) => {
            await backend.refund(quote, say);
            setRefunding(false);
          })
        }
      >
        {feedback}
      </Refund>
    );
  const leftover = vault.leftoverSats !== undefined && vault.leftoverSats > 0n;
  const offer = refundable !== undefined && (
    <button className="secondary" disabled={busy} onClick={() => setRefunding(true)}>
      Send it back to another address
    </button>
  );
  // Bitcoin that reached the deposit address after the deposit, or didn't fit in it, isn't in the vault.
  return (
    <>
      <StepScreen {...props} />
      {leftover ? (
        <div className="aside">
          <p className="note">{btc(vault.leftoverSats!)} is still at your deposit address. It isn't in your vault.</p>
          {offer}
        </div>
      ) : (
        offer && <div className="aside">{offer}</div>
      )}
      {vault.refundTxid && (
        <div className="aside">
          <p className="note">
            Sent back.{" "}
            <a href={`https://mempool.space/tx/${vault.refundTxid}`} target="_blank" rel="noreferrer">
              View the transaction
            </a>
          </p>
        </div>
      )}
    </>
  );
}

function Refund(props: {
  sats: bigint;
  busy: boolean;
  onQuote: (destination: string, onReady: (quote: RefundQuote) => void) => void;
  onSubmit: (quote: RefundQuote) => void;
  onCancel: () => void;
  children: ReactNode;
}) {
  const [quote, setQuote] = useState<RefundQuote>();
  const [destination, setDestination] = useState("");
  const [problem, setProblem] = useState("");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const address = bitcoinAddress(destination.trim());
    if (!address) return setProblem("That doesn't look like a Bitcoin address. It should start with bc1, 1 or 3.");
    setProblem("");
    props.onQuote(address, setQuote);
  };
  if (quote)
    return (
      <>
        <h1>Review before sending it back</h1>
        <p>Destination</p>
        <Mono>{quote.destination}</Mono>
        <p>Network fee <strong>{btc(quote.feeSats)}</strong></p>
        <p>You receive <strong>{btc(quote.payoutSats)}</strong></p>
        <div className="vault-actions">
          <button className="primary" disabled={props.busy} onClick={() => props.onSubmit(quote)}>
            {props.busy ? "Waiting for your Ledger…" : "Send it back"}
          </button>
          <button className="secondary" disabled={props.busy} onClick={() => setQuote(undefined)}>Back</button>
        </div>
        {props.children}
        <p className="small">Check that your Ledger shows the same address and amounts. The bitcoin won't go into your vault.</p>
      </>
    );
  return (
    <form onSubmit={submit} noValidate>
      <h1>Send it back</h1>
      <p>
        {btc(props.sats)} is at your deposit address. It will be sent, minus the network fee, to the
        address you enter.
      </p>
      <label htmlFor="refund-destination">Send to this Bitcoin address</label>
      <input
        id="refund-destination"
        autoComplete="off"
        autoCapitalize="off"
        spellCheck={false}
        placeholder="bc1…"
        value={destination}
        onChange={(e) => setDestination(e.target.value)}
        disabled={props.busy}
        aria-invalid={problem ? true : undefined}
        autoFocus
      />
      {problem && <p className="error">{problem}</p>}
      <button className="primary" disabled={props.busy}>
        {props.busy ? "Checking…" : "Review"}
      </button>
      {props.children}
      <p className="small">You'll see the exact fee before you approve anything.</p>
      <button type="button" className="link" disabled={props.busy} onClick={props.onCancel}>
        Cancel
      </button>
    </form>
  );
}

function StepScreen(props: VaultScreenProps) {
  const { vault, backend, busy, act, createVault, feedback } = props;
  const amount = vault.vaultSats ?? vault.waitingSats;
  const reference = vault.reference && <p className="small meta">Reference: {vault.reference}</p>;
  switch (vault.step) {
    case "awaiting-bitcoin":
      if (vault.waitingSats > 0n || vault.refundTxid)
        return (
          <>
            {vault.waitingSats > 0n ? (
              <>
                <h1>Bitcoin is waiting at your deposit address</h1>
                <p className="amount">{btc(vault.waitingSats)}</p>
                <p id="sweep-minimum">
                  {vault.minimumSats !== undefined
                    ? <>Moving bitcoin into this vault currently requires at least <strong>{btc(vault.minimumSats)}</strong>.</>
                    : "This balance is below the current sweep minimum."}{" "}
                  The minimum covers the sweep fee and leaves enough in the vault for a later withdrawal. This page checks fees automatically.
                </p>
              </>
            ) : (
              <>
                <h1>Your refund is on its way</h1>
                <p>Track the refund below or create a fresh vault for your next deposit.</p>
              </>
            )}
            <div className="vault-actions">
              {vault.waitingSats > 0n && (
                <button className="primary" disabled aria-describedby="sweep-minimum">
                  Move it into your vault
                </button>
              )}
              <button className={vault.waitingSats > 0n ? "secondary" : "primary"} disabled={busy} onClick={() => createVault(true)}>
                Create a new vault
              </button>
            </div>
            {feedback}
            <p className="small meta">Vault #{vault.v} · fingerprint {vault.fingerprint}</p>
          </>
        );
      if (vault.registrationPending)
        return (
          <>
            <h1>Finish setting up vault #{vault.v}</h1>
            <p>Register this vault with QSB before funding it.</p>
            <button className="primary" disabled={busy} onClick={() => createVault()}>
              Finish vault setup
            </button>
            {feedback}
          </>
        );
      return (
        <>
          <h1>Send bitcoin to your vault's deposit address</h1>
          <p>
            Send the amount you want to protect, from any wallet, to this address
            {vault.minimumSats !== undefined ? <> (at least {btc(vault.minimumSats)})</> : null}:
          </p>
          <Mono copy>{vault.depositAddress}</Mono>
          <button className="secondary" disabled={busy} onClick={() => act((say) => backend.showDepositAddress(say))}>
            {busy ? "Compare it with your Ledger's screen…" : "Check this address on my Ledger"}
          </button>
          {feedback}
          <p className="small">This page updates by itself once the bitcoin is confirmed.</p>
          <p className="small meta">
            Vault #{vault.v} · fingerprint {vault.fingerprint}
          </p>
        </>
      );

    case "ready-to-deposit":
      return (
        <>
          <h1>Your bitcoin has arrived</h1>
          <p className="amount">{btc(vault.waitingSats)}</p>
          <p>It's waiting at your deposit address. Move it into your vault to protect it.</p>
          <Fees feeSats={vault.feeSats} payoutSats={vault.payoutSats} payout="Your vault will hold" />
          <div className="vault-actions">
            <button className="primary" disabled={busy || vault.feeSats === undefined} onClick={() => act((say) => backend.deposit(vault.feeSats!, say))}>
              Move it into your vault
            </button>
            <button className="secondary" disabled={busy} onClick={() => createVault(true)}>
              Create a new vault
            </button>
          </div>
          {feedback}
          <p className="small">You'll confirm the amount on your Ledger. A vault takes one deposit.</p>
        </>
      );

    case "deposit-closed":
      return (
        <>
          <h1>This vault can't take another deposit</h1>
          {vault.detail && <p>{vault.detail}</p>}
          <p>A vault's deposit is signed only once, and this one didn't go through. Create a new vault for your bitcoin.</p>
          {vault.waitingSats > 0n && <p>{btc(vault.waitingSats)} is still at this vault's deposit address. You can send it to the new vault's address.</p>}
          <button className="primary" disabled={busy} onClick={() => createVault(true)}>
            Create a new vault
          </button>
          {feedback}
        </>
      );

    case "recovery-unfunded":
      return (
        <>
          <h1>This vault has no confirmed deposit</h1>
          {vault.waitingSats > 0n && <p>{btc(vault.waitingSats)} is at its deposit address.</p>}
          <p>Recovered vaults can't take new deposits.</p>
          {feedback}
        </>
      );

    case "deposit-retry":
      return (
        <>
          <h1>Deposit submission is unconfirmed</h1>
          <p>Retry sending the transaction you already approved on your Ledger.</p>
          <button className="primary" disabled={busy} onClick={() => act((say) => backend.retryDeposit(say))}>
            {busy ? "Sending…" : "Retry sending deposit"}
          </button>
          {feedback}
        </>
      );

    case "depositing":
      return (
        <>
          <h1>Your deposit is on its way</h1>
          <p className="amount">{btc(amount)}</p>
          <p>Waiting for the Bitcoin network to confirm it. Only one mining pool, MARA, takes vault transactions, so this usually takes a few hours and can take longer. You can close this page.</p>
          {vault.txid && <TxLink txid={vault.txid} />}
          {vault.canRetryDeposit && (
            <button className="secondary" disabled={busy} onClick={() => act((say) => backend.retryDeposit(say))}>
              {busy ? "Sending…" : "Resend signed deposit"}
            </button>
          )}
          {feedback}
          <p className="small">This page updates by itself.</p>
        </>
      );

    case "in-vault":
    case "withdrawal-not-started":
      return (
        <Withdraw
          sats={vault.vaultSats}
          busy={busy}
          fixedDestination={vault.step === "withdrawal-not-started" ? vault.destination : undefined}
          onQuote={(destination, onReady) => act(async (say) => onReady(await backend.quoteWithdrawal(destination, say)))}
          onConfirm={(quote) => act((say) => backend.withdraw(quote, say))}
          onCancel={() => act((say) => backend.cancelWithdrawal(say))}
        >
          {feedback}
        </Withdraw>
      );

    case "searching":
      return (
        <>
          <h1>Your withdrawal is being prepared</h1>
          <p>This takes several hours. You can close this page. Come back with your Ledger to approve the last step.</p>
          {vault.destination && (
            <>
              <p>Going to:</p>
              <Mono>{vault.destination}</Mono>
            </>
          )}
          {feedback}
          <p className="small">This page checks by itself.</p>
        </>
      );

    case "paused":
      return (
        <>
          <h1>Your withdrawal is paused</h1>
          <p>{vault.detail || "The search is paused. Your bitcoin is safe in the vault."}</p>
          {vault.destination && (
            <>
              <p>Going to:</p>
              <Mono>{vault.destination}</Mono>
            </>
          )}
          {vault.canResume && (
            <button className="primary" disabled={busy} onClick={() => act((say) => backend.resumeWithdrawal(say))}>
              {busy ? "Continuing…" : "Continue the search"}
            </button>
          )}
          {feedback}
          {!vault.canResume && reference}
          <p className="small">This page checks by itself.</p>
        </>
      );

    case "waiting-for-fees":
      return (
        <>
          <h1>Waiting for network fees to drop</h1>
          <p>
            Your withdrawal is ready, but network fees are higher right now than it pays. It can be sent once they drop.
            Your bitcoin is safe in the vault.
          </p>
          {vault.destination && (
            <>
              <p>Going to:</p>
              <Mono>{vault.destination}</Mono>
            </>
          )}
          {feedback}
          <p className="small">This page checks by itself. You'll approve on your Ledger once it can be sent.</p>
        </>
      );

    case "ready-to-approve":
      if (vault.savedWithdrawal) return <ChooseWithdrawal key={vault.fromElsewhere} {...props} saved={vault.savedWithdrawal} />;
      return (
        <>
          <h1>Your withdrawal is ready</h1>
          {vault.fromElsewhere && (
            <p className="note">This withdrawal was started from another browser. Make sure this address is yours before you approve.</p>
          )}
          <p>Approve it on your Ledger to send your bitcoin to:</p>
          {vault.destination && <Mono>{vault.destination}</Mono>}
          <Fees feeSats={vault.feeSats} payoutSats={vault.payoutSats} payout="You receive" />
          <button className="primary" disabled={busy} onClick={() => act((say) => backend.finishWithdrawal(say, vault.fromElsewhere))}>
            {busy ? "Waiting for your Ledger…" : "Approve on Ledger"}
          </button>
          {feedback}
          <SaveSigned vault={vault} />
          <p className="small">Check that the address and amounts on your Ledger match these.</p>
        </>
      );

    case "sending":
      return (
        <>
          <h1>Your withdrawal is on its way</h1>
          <p>It was sent. Waiting for the Bitcoin network to confirm it. Only one mining pool, MARA, takes vault transactions, so this usually takes a few hours and can take longer. You can close this page.</p>
          {vault.destination && (
            <>
              <p>Going to:</p>
              <Mono>{vault.destination}</Mono>
            </>
          )}
          {vault.txid && <TxLink txid={vault.txid} />}
          {feedback}
          <SaveSigned vault={vault} />
          <p className="small">This page updates by itself.</p>
        </>
      );

    case "checking-send":
      return (
        <>
          <h1>Checking your withdrawal</h1>
          <p>
            It may have been sent, but that isn't confirmed yet. QSB is checking, and this page will update by itself.
            Nothing is needed from you now.
          </p>
          {vault.destination && (
            <>
              <p>Going to:</p>
              <Mono>{vault.destination}</Mono>
            </>
          )}
          {vault.txid && <TxLink txid={vault.txid} />}
          {feedback}
          <SaveSigned vault={vault} />
          {reference}
        </>
      );

    case "sent":
      return (
        <>
          <h1>Withdrawal complete</h1>
          <p>Your bitcoin was sent to:</p>
          {vault.destination && <Mono>{vault.destination}</Mono>}
          {vault.txid && <TxLink txid={vault.txid} />}
          {!vault.recovered && (
            <>
              <p>This vault is finished. To protect more bitcoin, create a new one.</p>
              <button className="primary" disabled={busy} onClick={() => createVault()}>
                {busy ? "Waiting for your Ledger…" : "Create a new vault"}
              </button>
              <p className="small">Your Ledger will ask you to approve three times.</p>
            </>
          )}
          {feedback}
        </>
      );

    case "failed":
      return (
        <>
          <h1>Your vault needs help from QSB</h1>
          <p className="error">{vault.detail || "Something stopped this vault. Your bitcoin is still in it."}</p>
          {vault.vaultSats !== undefined && <p>{btc(vault.vaultSats)} is in your vault.</p>}
          {feedback}
          {reference}
        </>
      );
  }
}

/** QSB's finished withdrawal isn't the one this browser saved: the user picks it explicitly, or stops. */
function ChooseWithdrawal({ vault, backend, busy, act, feedback, saved }: VaultScreenProps & { saved: NonNullable<VaultView["savedWithdrawal"]> }) {
  const [chosen, setChosen] = useState(false);
  return (
    <>
      <h1>This isn't the withdrawal you saved here</h1>
      <p>This browser saved a withdrawal of {btc(saved.payoutSats)} to:</p>
      <Mono>{saved.destination}</Mono>
      <p>QSB has a different one ready, which pays:</p>
      {vault.destination && <Mono>{vault.destination}</Mono>}
      <Fees feeSats={vault.feeSats} payoutSats={vault.payoutSats} payout="It receives" />
      <p className="note">Go on only if you started this one yourself, for example in another browser, and the address is yours. If you didn't, don't approve it on your Ledger and contact QSB's operator with the reference below.</p>
      <label className="check">
        <input type="checkbox" checked={chosen} disabled={busy} onChange={(event) => setChosen(event.target.checked)} />
        I started QSB's withdrawal. Drop the one saved here.
      </label>
      <button className="primary" disabled={busy || !chosen} onClick={() => act((say) => backend.finishWithdrawal(say, vault.fromElsewhere, saved.id))}>
        {busy ? "Waiting for your Ledger…" : "Approve QSB's withdrawal on Ledger"}
      </button>
      {feedback}
      {vault.reference && <p className="small meta">Reference: {vault.reference}</p>}
    </>
  );
}

function Fees({ feeSats, payoutSats, payout }: { feeSats?: bigint; payoutSats?: bigint; payout: string }) {
  if (feeSats === undefined || payoutSats === undefined) return null;
  return <p>Network fee <strong>{btc(feeSats)}</strong>. {payout} <strong>{btc(payoutSats)}</strong>.</p>;
}

/** The signed withdrawal as a file: once approved, it is the same transaction whoever sends it. */
function SaveSigned({ vault }: { vault: VaultView }) {
  const { signedTxHex: hex } = vault;
  if (!hex) return null;
  const save = () => {
    const url = URL.createObjectURL(new Blob([hex], { type: "text/plain" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `qsb-vault-${vault.v}-signed-withdrawal.txt`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  return (
    <div className="aside">
      <button className="secondary" onClick={save}>Save the signed withdrawal</button>
      <p className="small">Keep the file private until the withdrawal confirms. It can only pay the address you approved.</p>
    </div>
  );
}

/** A Bitcoin mainnet address, roughly: bech32 (bc1…) or legacy (1… / 3…). Bech32 may be all caps. */
const bitcoinAddress = (input: string) => {
  const address = /^BC1[A-Z0-9]+$/.test(input) ? input.toLowerCase() : input;
  return /^(bc1[02-9ac-hj-np-z]{11,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(address) ? address : undefined;
};

function Withdraw(props: {
  sats?: bigint;
  busy: boolean;
  fixedDestination?: string;
  onQuote: (destination: string, onReady: (quote: WithdrawalQuote) => void) => void;
  onConfirm: (quote: WithdrawalQuote) => void;
  /** Drops the saved withdrawal (`fixedDestination`). */
  onCancel: () => void;
  children: ReactNode;
}) {
  const [destination, setDestination] = useState("");
  const [problem, setProblem] = useState("");
  const [quote, setQuote] = useState<WithdrawalQuote>();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const address = bitcoinAddress((props.fixedDestination ?? destination).trim());
    if (!address) return setProblem("That doesn't look like a Bitcoin address. It should start with bc1, 1 or 3.");
    setProblem("");
    props.onQuote(address, setQuote);
  };
  if (quote)
    return (
      <>
        <h1>Review your withdrawal</h1>
        <p>Destination</p>
        <Mono>{quote.destination}</Mono>
        <p>Miner fee <strong>{btc(quote.feeSats)}</strong></p>
        <p>You receive <strong>{btc(quote.payoutSats)}</strong></p>
        <p>Starting the search fixes the destination and fee. You'll approve the transaction on your Ledger when the search is ready.</p>
        <div className="vault-actions">
          <button
            className="primary"
            disabled={props.busy}
            onClick={() => {
              props.onConfirm(quote);
              setQuote(undefined);
            }}
          >
            Start withdrawal
          </button>
          <button className="secondary" disabled={props.busy} onClick={() => setQuote(undefined)}>Back</button>
        </div>
        {props.children}
      </>
    );
  return (
    <form onSubmit={submit} noValidate>
      <h1>{props.sats !== undefined ? `${btc(props.sats)} is in your vault` : "Your bitcoin is in your vault"}</h1>
      {props.fixedDestination ? (
        <>
          <p>You have a saved withdrawal that hasn't started, to this address:</p>
          <Mono>{props.fixedDestination}</Mono>
        </>
      ) : (
        <>
          <label htmlFor="destination">Withdraw everything to this Bitcoin address</label>
          <input
            id="destination"
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            placeholder="bc1…"
            value={destination}
            onChange={(e) => setDestination(e.target.value)}
            disabled={props.busy}
            aria-invalid={problem ? true : undefined}
          />
        </>
      )}
      {problem && <p className="error">{problem}</p>}
      <div className="vault-actions">
        <button className="primary" disabled={props.busy}>
          {props.busy ? "Checking…" : "Review withdrawal"}
        </button>
        {props.fixedDestination && (
          <button type="button" className="secondary" disabled={props.busy} onClick={props.onCancel}>
            Cancel this withdrawal
          </button>
        )}
      </div>
      {props.children}
      {props.fixedDestination && (
        <p className="small">Cancel it to choose another address or get a new fee. Your bitcoin stays in the vault.</p>
      )}
    </form>
  );
}

function Mono({ children, copy }: { children: string; copy?: boolean }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="mono">
      <code>{children}</code>
      {copy && (
        <button
          type="button"
          className="secondary"
          onClick={async () => {
            await navigator.clipboard.writeText(children);
            setCopied(true);
            setTimeout(() => setCopied(false), 2000);
          }}
        >
          {copied ? "Copied" : "Copy"}
        </button>
      )}
    </div>
  );
}

const TxLink = ({ txid }: { txid: string }) => (
  <p>
    <a href={`https://mempool.space/tx/${txid}`} target="_blank" rel="noreferrer">
      View the transaction
    </a>
  </p>
);
