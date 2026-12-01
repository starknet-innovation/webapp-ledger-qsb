# Vendored code

Copied from other repositories so the browser can build and verify device-held PQB vaults.
Each directory keeps its upstream licence.

## pqb-core

From [qsb-app](https://github.com/starknet-innovation/qsb-app) `src/pqb-core` at
`29fd868`, which vendors [fireblocks-labs/pqb](https://github.com/fireblocks-labs/pqb) at
`82c7cba` (MIT; see `LICENSE`, `THIRD_PARTY_NOTICES.md` and `provenance.json`, which lists
qsb-app's own adaptations).

One more adaptation here, in `spend.ts`: `assemble` takes an optional `cosign(z)` that returns
the co-signature instead of signing with the lock's private key. A device-held vault has no key
in the browser; the Ledger signs, and the caller checks that signature before using it.

## pqb-ledger

From [app-qsb](https://github.com/starknet-innovation/app-qsb) `clients/js/src` at `1d1fa42` (release 0.3.0)
(Apache-2.0; see `LICENSE`): the PQB Ledger app's client. Adapted in `app.ts` only: the transport
takes and returns `Uint8Array` instead of Node's `Buffer`, and the BIP-322 signature is
base64-encoded with `btoa`, so it runs in a browser. (The 251-byte record length this repository
used to patch in `pqb.ts` is fixed upstream: app-qsb#3, merged in `8c4fbf6`.)
