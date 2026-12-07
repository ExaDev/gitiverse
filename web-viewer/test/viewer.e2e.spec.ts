import { resolve } from "node:path";
import { expect, test } from "@playwright/test";
import {
  loadGoldenFixture,
  startGoldenWireMeshEnv,
  startStaticViewerServer,
} from "./wire-harness.js";

test.describe("Gitiverse browser viewer E2E", () => {
  test("passive invite preview makes zero connections, then inspects live peer over wire-mesh and resumes from IndexedDB", async ({
    page,
  }) => {
    const fixture = loadGoldenFixture();
    const distDir = resolve(import.meta.dirname, "../dist");
    const staticServer = await startStaticViewerServer(distDir);
    const env = await startGoldenWireMeshEnv({
      fixture,
      hubUrl: "ws://127.0.0.1:0/",
      useRealWebSocket: true,
      peerOnline: true,
    });

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const cspViolations: string[] = [];
    const webSocketsOpened: string[] = [];

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });
    page.on("websocket", (ws) => {
      webSocketsOpened.push(ws.url());
    });
    await page.addInitScript(() => {
      window.addEventListener("securitypolicyviolation", (event) => {
        const list = (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [];
        list.push(`${event.violatedDirective}:${event.blockedURI}`);
        (window as unknown as { __cspViolations?: string[] }).__cspViolations = list;
      });
    });

    try {
      await page.goto(`${staticServer.baseUrl}#${env.onlineInvite.fragment}`);

      // Passive preview must not touch the network or redeem the invite automatically.
      await expect(page.getByRole("heading", { name: "beacon-core" })).toBeVisible();
      await expect(page.getByText("Passive invite preview")).toBeVisible();
      const inspectBtn = page.getByRole("button", { name: "Inspect in browser" });
      await expect(inspectBtn).toBeVisible();
      expect(webSocketsOpened).toEqual([]);
      expect(env.stats.redeemCount).toBe(0);

      // Connect and fetch repository via core/bulk + wire-mesh.
      await inspectBtn.click();
      await expect(page.getByText("Live peer")).toBeVisible({ timeout: 15_000 });
      await expect(page.getByText(/Signed refs verified/)).toBeVisible();
      expect(webSocketsOpened.length).toBeGreaterThanOrEqual(1);
      expect(env.stats.redeemCount).toBe(1);
      expect(env.stats.bulkFetchCount).toBe(1);
      expect(env.stats.syncAckCount).toBe(1);

      // Explore Code tree, nested file, binary guard, and commit history.
      await page.getByRole("button", { name: /dir\s+src/ }).click();
      await page.getByRole("button", { name: /dir\s+nested/ }).click();
      await page.getByRole("button", { name: /file\s+config\.rs/ }).click();
      await expect(page.getByText(/DEFAULT_PORT: u16 = 9420/)).toBeVisible();

      await page.getByRole("button", { name: "beacon-core" }).click();
      await page.getByRole("button", { name: /dir\s+assets/ }).click();
      await page.getByRole("button", { name: /file\s+logo\.png/ }).click();
      await expect(page.getByText("Binary file preview omitted for safety.")).toBeVisible();

      await page.getByRole("button", { name: "Commit history" }).click();
      await expect(page.getByText("chore: add nested config and binary logo")).toBeVisible();

      // Explore Issues tab.
      await page.getByRole("tab", { name: /Issues \(2\)/ }).click();
      await page.getByRole("button", { name: /Support offline mailbox viewer/ }).click();
      await expect(page.getByText("Tested on macOS and Linux.")).toBeVisible();

      // Explore Pull Requests tab & unified diff.
      await page.getByRole("tab", { name: /Pull Requests \(1\)/ }).click();
      await page.getByRole("button", { name: /Add structured telemetry exporter/ }).click();
      await expect(page.getByText("Quorum met (1/1)")).toBeVisible();
      await expect(page.getByText(/\+pub mod telemetry;/)).toBeVisible();

      // Explore Checks and Governance tabs.
      await page.getByRole("tab", { name: /Checks \(2\)/ }).click();
      await expect(page.getByText("ci/test")).toHaveCount(2);
      await expect(page.getByText("ci/test").first()).toBeVisible();

      await page.getByRole("tab", { name: "Governance" }).click();
      await expect(page.getByText("Maintainers (2)")).toBeVisible();

      // Reload resumes cached IndexedDB session without calling invite.redeem again.
      await page.reload();
      const resumeBtn = page.getByRole("button", { name: "Resume saved session" });
      await expect(resumeBtn).toBeVisible();
      await resumeBtn.click();
      await expect(page.getByText("Live peer")).toBeVisible({ timeout: 15_000 });
      expect(env.stats.redeemCount).toBe(1);
      expect(env.stats.syncAckCount).toBe(2);

      const collectedCsp = await page.evaluate(
        () => (window as unknown as { __cspViolations?: string[] }).__cspViolations ?? [],
      );
      cspViolations.push(...collectedCsp);
      expect(consoleErrors).toEqual([]);
      expect(pageErrors).toEqual([]);
      expect(cspViolations).toEqual([]);
    } finally {
      await env.close();
      await staticServer.close();
    }
  });

  test("falls back to HubMailbox encrypted bundle when host peer is offline", async ({ page }) => {
    const fixture = loadGoldenFixture();
    const distDir = resolve(import.meta.dirname, "../dist");
    const staticServer = await startStaticViewerServer(distDir);
    const env = await startGoldenWireMeshEnv({
      fixture,
      hubUrl: "ws://127.0.0.1:0/",
      useRealWebSocket: true,
      peerOnline: false,
    });

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    try {
      await page.goto(`${staticServer.baseUrl}#${env.offlineInvite.fragment}`);
      await page.getByRole("button", { name: "Inspect in browser" }).click();
      await expect(page.getByText("Offline mailbox snapshot")).toBeVisible({ timeout: 20_000 });
      await expect(page.getByText("Manifest verified")).toBeVisible();
      await expect(page.getByText(/Signed refs verified/)).toBeVisible();
      await expect(page.getByRole("tab", { name: /Issues \(2\)/ })).toBeVisible();
      await expect(page.getByRole("tab", { name: /Pull Requests \(1\)/ })).toBeVisible();

      expect(consoleErrors).toEqual([]);
      expect(pageErrors).toEqual([]);
    } finally {
      await env.close();
      await staticServer.close();
    }
  });
});
