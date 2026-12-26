# QSB Vault for Ledger

A small web front end for QSB quantum-safe Bitcoin vaults that works only with a Ledger.
Three steps, one decision per screen: connect the Ledger, install the QSB app on it, then
deposit into a vault and later withdraw.

"QSB" is the brand. Vaults use the PQB scheme (QSB v2). The Ledger app is named QSB too (app-qsb
0.3.0 and later); its device screens still say "PQB vault #n". A Ledger that had app-qsb 0.2.0, which
was named PQB, keeps that app alongside the new one: its vault records stay with it, and it can be
removed with `ledgerctl delete PQB`.

**Research software, not audited. It targets Bitcoin mainnet.**

## Run

The QSB SDK isn't on npm. `package.json` pins its
[0.1.0-rc.3 release](https://github.com/starknet-innovation/qsb-app/releases/tag/sdk-v0.1.0-rc.3) and
`package-lock.json` pins that file's hash.

```bash
npm install
```

```bash
npm run dev
```

Add `?demo` to the address to walk through every screen with a simulated Ledger and service.
Settings are in [.env.example](.env.example). WebHID needs Chrome, Edge or Brave on a computer.

## Publish

Every push to `main` builds and publishes to GitHub Pages
([workflow](.github/workflows/pages.yml)); pull requests run the unit tests and both builds
([workflow](.github/workflows/pull-request.yml)). The Pages build sets `VITE_VAULT_FLOW=on` and uses the
QSB service at [qsbvault.app](https://qsbvault.app) for Ledger vault creation, deposits and
withdrawals. Set `VITE_VAULT_FLOW=on` for the same flow in a local build. The Pages build takes
`VITE_LEDGER_PROVIDER`, `VITE_LEDGER_INSTALL` and `VITE_LEDGER_APP_NAME` from the repository's
Actions variables.

## Installing the QSB app

The site offers installation only when the Ledger reports that the requested app is missing.
If an installed version cannot access vaults here, contact QSB support before updating.
Updating erases the app's vault records.

The QSB Ledger app isn't in Ledger's catalog, so the Device Management Kit's `InstallAppDeviceAction`
can't find it. The kit has no way to load an app from a file, so the site does it itself over the
kit's raw APDU channel:

- `npm run firmware` (needs Docker) builds [app-qsb](https://github.com/starknet-innovation/app-qsb)
  at a pinned commit with Ledger's builder image, pinned by digest, for Nano S Plus, Stax, Flex and
  Apex P. It writes each device's install commands and a manifest to `public/firmware/`. The Pages
  workflow runs it on every publish. It fails unless the result is byte for byte the build recorded
  in [src/ledger/firmware.json](src/ledger/firmware.json). To adopt another app-qsb commit, change
  the script's `APP_QSB_REF`, run `npm run firmware -- --update` and review that file's change.
- The page carries `firmware.json` in its own code and installs nothing else.
- [src/ledger/sideload.ts](src/ledger/sideload.ts) is a port of the host side of Ledger's Python
  tool `ledgerblue` (secure-channel handshake and encryption). `npm test` checks it against vectors
  produced by `ledgerblue` itself ([test/make-scp-vectors.py](test/make-scp-vectors.py)) and
  against a simulated device.

What the user sees: the Ledger asks to allow an "unsafe manager", shows the app's identifier, and
afterwards marks the app as not verified by Ledger. The page shows the identifier to compare it with.
For QSB 0.3.0 it is:

| Ledger | Identifier |
| --- | --- |
| Nano S Plus | `aa85c99f340c40a5330376092fe8d7249886523c824bafaf061d0c614698d91c` |
| Stax | `1837acc1e6085427da052564ad0393fe34548785b366e8165601d967dfabe08f` |
| Flex | `573470a292758a556a38c87705f09650b814ecf96a24ea8e7c18474d2903cc12` |
| Apex P | `bb6a804229b4a1d2ecb099564752a488daac65103243995cbe8575e31575989d` |

Nano X is left
out because Ledger doesn't let it take apps from outside the catalog (not re-checked against
Ledger's current documentation; Apex P support is likewise assumed, not confirmed).

Once Ledger lists the app, set `VITE_LEDGER_INSTALL=catalog` (or `VITE_LEDGER_PROVIDER`) and the
site installs it through Ledger's servers instead, with none of those warnings.

## Speculos test

`npm run test:speculos` starts Ledger's emulator, Speculos, with the app this site installs, once
for each of Nano S Plus, Stax, Flex and Apex P. On each it runs the site's own device session
([src/ledger/session.ts](src/ledger/session.ts)) over Ledger's Speculos transport. It checks that:

- the app opens and reports the manifest's version and profile, and that it has the sign-in command;
- the app refuses to sign anything but the QSB sign-in challenge for its own deposit address;
- on Nano S Plus, a sign-in approved on the device verifies with the verifier qsb-app's server uses
  (`bip322-js` 4.0.0, strict), and a declined one is reported as declined. The test approves by
  reading the screen and pressing buttons through Speculos's API; the touch models skip these two;
- losing the Speculos session while opening another app is reported as an error. Unit tests cover
  the dashboard response that confirms an app is missing.

With `QSB_API` set it also signs in to that QSB service for real, on Nano S Plus (vault 0's deposit
address gets a session; nothing else happens). Not run on publish. It needs Docker and
`npm run firmware` first.

```bash
SPECULOS_SEED="word1 … word24" npm run test:speculos
```

It runs on every publish, with the seed from the repository secret `SPECULOS_SEED`; without that
secret, publishing stops. The runner refuses Speculos's public default seed, passes the seed to
Docker by name rather than on a command line, and masks it in any log it prints. The test itself
never sees the seed.

A second pass runs [test/speculos-vault.e2e.ts](test/speculos-vault.e2e.ts) on Nano S Plus with a
fresh seed generated for that run and never printed, never the secret one: it creates a vault,
discloses its secrets and throws the emulator away. It checks that the site rebuilds the real app's
vault script byte for byte, builds the descriptor qsb-app registers after the export is approved,
gets a deposit sweep signed, and assembles a withdrawal from a real disclosure (and that a second,
different withdrawal is refused while the same one can be retried).

What it doesn't cover: installing (Speculos runs the app binary directly, not through the Ledger's
loader), approvals on the touch models, the QSB service, and anything on chain. No puzzle is solved:
the withdrawal test uses arbitrary indices, which the app doesn't check.

**Keep the seed a test seed.** It lives in a GitHub secret and on the machines that run this test.
Anything sent on mainnet to an address or vault derived from it is exposed to everyone who can read
that secret or those machines.

## How it's built

| Path | What it does |
| --- | --- |
| [src/App.tsx](src/App.tsx) | The three steps and the vault screens. |
| [src/ledger/device.ts](src/ledger/device.ts) | Ledger Device Management Kit over WebHID, with this site's settings. |
| [src/ledger/session.ts](src/ledger/session.ts) | One connected Ledger on any transport: open the app, install it, read its status. |
| [src/ledger/sideload.ts](src/ledger/sideload.ts) | The loader that installs this site's own build of the QSB app. |
| [src/qsb/deviceVault.ts](src/qsb/deviceVault.ts) | A vault held on the Ledger: its public descriptor, and a withdrawal assembled from what the device discloses. |
| [src/qsb/ledgerBackend.ts](src/qsb/ledgerBackend.ts) | The vault flow: the QSB SDK with the Ledger as signer, custody and sign-in. |
| [src/qsb/backend.ts](src/qsb/backend.ts) | What the vault screens need, in the user's terms. |
| [src/vendor](src/vendor/README.md) | pqb (from qsb-app) and the PQB Ledger app's client (from app-qsb), with their licences. |
| [src/qsb/demo.ts](src/qsb/demo.ts) | The simulated Ledger and service behind `?demo`. |

## What works and what doesn't

Tested: typecheck, production build, the unit tests (`npm test`), the Speculos tests below, and
the whole flow in `?demo`. On a physical Nano S Plus (18 November 2026), the published
site connected, sideloaded PQB 0.2.0 (app-qsb `59538d9`), opened it and read its status. Stax,
Flex and Apex P have only run on Speculos.

### Mainnet Ledger pilot

On 4–5 December 2026, a private build of this webapp completed one PQB v1 vault round trip
through qsbvault.app using a physical Nano S Plus running QSB 0.3.0
([app-qsb `1d1fa42`](https://github.com/starknet-innovation/app-qsb/commit/1d1fa425a2e0672eb97c5f38e247fafd9eed8162)).

| Step | Bitcoin mainnet result |
| --- | --- |
| [Deposit sweep](https://mempool.space/tx/e4556b068928d0d7b590dce500fbad358711e9ddc80dacd00161d97343a9d5f4) | Block 978,800. The sweep moved 100,000 sats from the deposit address into a 61,712-sat vault output after fees. |
| [Withdrawal](https://mempool.space/tx/5bea4bf97d1d74751296852434e7f3fda441c2f7a383da9a5928f59ff5d5efc9) | Block 978,882. The one-input withdrawal spent that output and paid 54,980 sats to the Ledger-approved destination after fees. |

After confirmation, qsbvault.app recorded the vault as spent and the webapp showed **Withdrawal complete**.

## The vault flow

A vault is created and held on the Ledger; the QSB service registers it, relays its deposit and runs
the withdrawal's search. Every step that moves or reveals something is approved on the device.
Once QSB reports confirmed bitcoin at the deposit address, the page hides that address. You can
create a new vault and return to the existing one using the Ledger vault picker to move or refund
its bitcoin when eligible.

If a sweep's submission is unconfirmed, use **Retry sending deposit**. It resends the already
signed transaction from browser storage or, for a submitted deposit, the copy held by QSB.
Before starting a withdrawal search, review the destination, exact miner fee and payout. The
Ledger still shows the transaction for final approval after the search.

### Recovering a registered vault

On a Ledger restored with the original wallet backup, choose **Recover an existing vault** and
enter the vault number. The webapp derives the vault script on the Ledger, verifies it against the
QSB registration, and checks the confirmed, unspent Bitcoin output before starting a new withdrawal
or asking the Ledger to authorize one. A withdrawal already recorded by QSB can be followed or
continued with its exact intent.

Recovery uses the firmware's emergency withdrawal path. Keep one active copy and only continue
if you can attest that you have never approved a withdrawal for this vault outside this QSB service.
This flow requires a known index and an existing QSB registration. A recovered vault allows
withdrawals and eligible refunds of existing bitcoin. It does not accept a new sweep.

| Step | On the Ledger | With the QSB service (SDK) |
| --- | --- | --- |
| Create | ALLOCATE (the first time, it asks whether this seed held vaults before), then allow exporting the menu points | Sign in as the vault's deposit address (SIGN_IN), then `vaults.create` with the vault's public descriptor |
| Deposit | The user sends bitcoin to the vault's own deposit address; the device signs one sweep of all of it into the vault (SIGN_DEPOSIT) | `deposits.prepare` (no change) and `deposits.submit`, relayed to the miner |
| Withdraw | After the search, WITHDRAW: the device rebuilds the one-input transaction, shows destination, amount and fee, records the disclosure, then releases it | `withdrawals.create` without a helper (or `withdrawals.cancel` for one QSB never received), the GPU search, then `assemble` and `submit` |

[src/qsb/deviceVault.ts](src/qsb/deviceVault.ts) is the custody side. It follows app-qsb's Python
adapter: the vault's structure comes from pqb's public research lock of the same construction (`v1`)
with the device's 154 commitments swapped in, and the device's own script must come out byte for
byte. Its descriptor is the one qsb-app's server builds and validates for the same seed, and a
withdrawal assembled from the device's disclosure equals pqb's from the seed, byte for byte
([test/deviceVault.test.ts](test/deviceVault.test.ts)). The pqb code is qsb-app's vendored copy
([src/vendor](src/vendor/README.md)).

The SDK's one-time journal and pending deposits live in this browser's `localStorage` (the page
asks the browser to keep it). That isn't the durable store shared by every device that the SDK asks
for. If it's lost, the page rebuilds the withdrawal's journal entry from the service's job, but only
when its hash matches exactly, its funding is the vault's, and the Ledger's record agrees; the user
then confirms the destination. If QSB never received a saved withdrawal, **Cancel this withdrawal**
releases it once QSB confirms that it doesn't have it and never will; another can then start with a
new address and fee. A saved withdrawal QSB never received is released the same way before the page
takes up one started in another browser. The Ledger itself refuses a second, different disclosure for
a vault.

Other safeguards:

- **Vault data:** before a deposit, a search or a withdrawal's approval, QSB's whole public
  description of the vault must equal the one rebuilt from the Ledger, not only its script. The
  Ledger asks to allow that export once per browser and vault; the page keeps the result's hash.
- **Saved withdrawal:** if QSB's finished withdrawal isn't the one this browser saved, the page shows
  both and goes on only once the user chooses QSB's.
- **Exact fees:** a deposit, a withdrawal and a refund each show their exact network fee before the
  Ledger is asked. A deposit or refund whose terms changed since isn't signed, and no rate above
  1,000 sat/vB is.
- **Stored records:** a refund or deposit kept in this browser counts only if it checks out: a refund
  must carry the deposit key's signatures.
- **Content-Security-Policy:** the built page runs only its own scripts and connects only to the QSB
  service, mempool.space and Ledger. It shares its web origin, and so its browser storage, with the
  organisation's other GitHub Pages sites.
- **Signed copy:** once approved, the signed withdrawal can be saved as a file while the page is open.
- **Minimum deposit:** a vault must be able to pay its own withdrawal fee later, at five times
  today's rate and at least 20 sat/vB.
- **Fees:** MARA's minimum is the higher of the Slipstream rate and the floor it quotes, as in the SDK.
  Vault transactions go to MARA alone, and each pays at least twice that minimum rate,
  since MARA skips a transaction at its bare minimum whenever its block fills with better-paying
  ones. A deposit pays exactly twice; a withdrawal pays twice, or the minimum plus 2 sat/vB when
  that's more (it waits hours for its search and can't be bumped). Only a vault too small for that
  fee withdraws at the minimum. If fees rise above a finished search's fee anyway, the page waits
  and doesn't ask the Ledger to approve something the miner would refuse.
- **One deposit:** the SDK records a signed deposit in this browser before it is sent, and never signs
  another for the same vault there. If the miner refuses it, the page offers a new vault and sending the
  bitcoin back.
- **Funding check:** before a paid search and before the Ledger approves, the Ledger's recorded
  funding must match the service's. The page also gives the Ledger's record to the SDK, which only
  withdraws that output.
- **Sending:** "Withdrawal complete" shows only once the withdrawal confirms. An uncertain send is
  shown as being checked.
- **Pauses and failures:** a paused search can be continued when the user may continue it, and
  otherwise points to the QSB operator, as does a failed one.

- **Refund:** bitcoin at a vault's deposit address that isn't going into the vault (left over after
  the deposit, sent late, or the user changed their mind before depositing) can be sent to another
  address. The Ledger signs it with the refund kind of SIGN_DEPOSIT and shows the address and amount.
  The QSB service relays vault deposits only, so a refund is broadcast through mempool.space's public
  API (`VITE_BROADCAST_URL` to change it) and pays the market rate. No refund is offered while a deposit is pending, because it
  would spend that deposit's inputs.

Not handled yet: approvals on the touch Ledgers in tests.

Also open:

- **Installing is tested on one Nano S Plus only** (see [Installing the QSB app](#installing-the-qsb-app)).
  Stax, Flex and Apex P, and other OS versions, haven't been tried on hardware.
- **Removing or updating the app erases its records on the Ledger**, including which withdrawal it
  already approved. After that the device has no history
  for the seed and only its emergency withdrawal path remains. Reinstalling from this page is an
  app update.
- **The emergency path is outside the BIP's custody conformance.** It uses the attestation
  and QSB's saved job history. The site does not implement a portable BIP vault directory or
  discover vault indices automatically.
- **The QSB service's CORS** at https://qsbvault.app allows the Pages origin
  (`https://starknet-innovation.github.io`), checked 3 December 2026. Sign-in sends `content-type`
  and, once signed in, `X-Qsb-Authorization`, which that host's preflight allows.
