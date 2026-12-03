// The QSB SDK reads its network from process.env when it loads. QSB runs on Bitcoin mainnet only.
const g = globalThis as { process?: { env: Record<string, string | undefined> } };
g.process ??= { env: {} };
g.process.env.QSB_NETWORK = "mainnet";

/** The QSB service. A production build talks to it directly; `npm run dev` proxies `/v1` there. */
const QSB_API = "https://qsbvault.app";

export const config = {
  /** Simulated Ledger and service, to walk through the screens without hardware. */
  demo: new URLSearchParams(location.search).has("demo"),
  /** The app's name on the Ledger (app-qsb 0.3.0 and later; 0.2.0 was called PQB). */
  appName: import.meta.env.VITE_LEDGER_APP_NAME || "QSB",
  /** Ledger Manager provider that lists the app; unset means Ledger's public catalog. */
  provider: import.meta.env.VITE_LEDGER_PROVIDER ? Number(import.meta.env.VITE_LEDGER_PROVIDER) : undefined,
  /**
   * How the QSB app gets onto the Ledger: "catalog" (Ledger's servers, once Ledger lists the app)
   * or "sideload" (this site's own build; the Ledger warns that Ledger hasn't verified it).
   */
  install: (import.meta.env.VITE_LEDGER_INSTALL || (import.meta.env.VITE_LEDGER_PROVIDER ? "catalog" : "sideload")) as
    | "catalog"
    | "sideload",
  /**
   * The real vault flow (create, deposit, withdraw) with a Ledger. Off unless VITE_VAULT_FLOW=on:
   * until a one-input PQB withdrawal has been solved and spent on mainnet, a deposit may not come back.
   */
  vaultFlow: import.meta.env.VITE_VAULT_FLOW === "on",
  /**
   * Where a refund from a deposit address is broadcast (POST, the raw transaction as hex text). The
   * QSB service relays vault deposits only. Default: mempool.space's public API.
   */
  broadcastUrl: import.meta.env.VITE_BROADCAST_URL || "https://mempool.space/api/tx",
  /**
   * Origin of the QSB service. `VITE_QSB_API` overrides it. In development, requests stay on this
   * page's origin and the dev server forwards `/v1` to the service, so the browser stays same-origin.
   */
  api: import.meta.env.VITE_QSB_API || (import.meta.env.DEV ? location.origin : QSB_API),
};
