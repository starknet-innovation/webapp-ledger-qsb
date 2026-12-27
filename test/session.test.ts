import assert from "node:assert/strict";
import { test } from "node:test";
import { ApduResponse, DeviceActionStatus, OpenAppCommand, type DeviceManagementKit } from "@ledgerhq/device-management-kit";
import { of } from "rxjs";
import { firmwareFor, openSession, Plain } from "../src/ledger/session.ts";

function openWithError(error: unknown) {
  const sdk = {
    getConnectedDevice: () => ({ name: "Ledger", modelId: "nanosplus" }),
    executeDeviceAction: () => ({ observable: of({ status: DeviceActionStatus.Error, error }) }),
  } as unknown as DeviceManagementKit;
  const device = openSession(sdk, "test", { appName: "QSB", install: "sideload", firmwareBase: "" });
  return device.openApp(() => {});
}

function dashboardError(statusWord: number) {
  const result = new OpenAppCommand({ appName: "QSB" }).parseResponse(new ApduResponse({
    statusCode: Uint8Array.of(statusWord >>> 8, statusWord & 0xff),
    data: new Uint8Array(),
  }));
  assert.ok("error" in result);
  return result.error;
}

test("only the dashboard's unknown-app response offers installation", async () => {
  assert.equal(await openWithError(dashboardError(0x6807)), false);
  for (const error of [
    dashboardError(0x670a),
    { _tag: "OtherCommandError", errorCode: "6807" },
    { _tag: "GeneralDmkError", originalError: new Error("fetch failed") },
  ]) {
    await assert.rejects(openWithError(error), (failure) =>
      failure instanceof Plain && failure.cause === error && /Couldn't open/.test(failure.message));
  }
});

test("opening a locked Ledger or declining the prompt reports an error", async () => {
  await assert.rejects(openWithError({ _tag: "DeviceLockedError" }), /Unlock it and try again/);
  await assert.rejects(openWithError(dashboardError(0x5501)), /declined/);
});

test("only the build recorded in this page's code is installed", async (t) => {
  const apdu = "e0000000020102\n";
  const hash = async (text: string) => Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from(text))).toString("hex");
  const asked: string[] = [];
  let served = apdu;
  t.mock.method(globalThis, "fetch", async (url: string) => {
    asked.push(url);
    return new Response(served);
  });
  const expected = { devices: { "0x33100004": { file: "nanosplus.apdu", sha256: await hash(apdu), appHash: "ab".repeat(32) } } };
  const found = await firmwareFor("firmware/", 0x33100004, expected);
  assert.equal(found.appHash, "ab".repeat(32));
  assert.deepEqual(found.script, [Uint8Array.of(1, 2)]);
  served = "e0000000020103\n";
  await assert.rejects(firmwareFor("firmware/", 0x33100004, expected), /isn't the build this page expects/);
  await assert.rejects(firmwareFor("firmware/", 0x33100004), /isn't the build this page expects/, "the recorded build by default");
  await assert.rejects(firmwareFor("firmware/", 1, expected), /isn't available for this Ledger/);
  assert.ok(asked.every((url) => url === "firmware/nanosplus.apdu"), "no served manifest is consulted");
});
