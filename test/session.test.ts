import assert from "node:assert/strict";
import { test } from "node:test";
import { ApduResponse, DeviceActionStatus, OpenAppCommand, type DeviceManagementKit } from "@ledgerhq/device-management-kit";
import { of } from "rxjs";
import { openSession, Plain } from "../src/ledger/session.ts";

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
