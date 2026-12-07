import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { checkAccess } from "../src/checks/edge.ts";
import { Cloudflare } from "../src/cloudflare.ts";
import { runRoute } from "../src/commands/route.ts";
import { runServiceTokens } from "../src/commands/service-tokens.ts";
import { saveConfig, validateConfig, type Config } from "../src/config.ts";
import type { Context, Deps } from "../src/context.ts";
import { ensureAccess, type Edge } from "../src/edge.ts";
import { clearSecretsForTests } from "../src/redact.ts";
import type { Route } from "../src/routes.ts";
import { FakeCloudflare } from "./fake-cloudflare.ts";
import { FakeHttp, noSleep } from "./fake-http.ts";
import { ScriptedIo, sampleConfig } from "./fixtures.ts";

// config.sshSessionDuration: how long a login to a box's SSH Access app lasts. frosty route plan/sync
// hold an existing app to it; without the key an existing app's session is never changed.

const NOW = Date.parse("2026-11-06T12:00:00Z");
const TOKEN_ID = "11111111-1111-4111-8111-111111111111";
const site: Route = { name: "site", hostname: "www.example.net", service: "http://127.0.0.1:9000", protected: ["/admin", "/api"], public: ["/api/public/"] };

describe("sshSessionDuration in config", () => {
  it("is optional, and takes minutes or hours only", () => {
    expect(validateConfig(sampleConfig)).toEqual([]);
    expect(validateConfig({ ...sampleConfig, sshSessionDuration: "168h" })).toEqual([]);
    expect(validateConfig({ ...sampleConfig, sshSessionDuration: "30m" })).toEqual([]);
    for (const bad of ["7d", "168", "", "1w", 168, null, "24h "]) {
      expect(validateConfig({ ...sampleConfig, sshSessionDuration: bad }), JSON.stringify(bad)).toEqual([expect.stringMatching(/^sshSessionDuration .* must look like 24h or 30m/)]);
    }
  });
});

describe("a new box's SSH app", () => {
  const create = async (extra: Partial<Config>): Promise<Record<string, unknown>> => {
    const http = new FakeHttp();
    new FakeCloudflare(http);
    const cloudflare = new Cloudflare({ token: "cf-token-0123456789", fetch: http.fetch, sleep: noSleep });
    const ctx = { cloudflare, config: { ...sampleConfig, ...extra }, io: new ScriptedIo() } as unknown as Context;
    await ensureAccess(ctx, "app1", { app: undefined, policy: undefined } as unknown as Edge);
    return http.writes().at(-1)?.body as Record<string, unknown>;
  };

  it("is created with sshSessionDuration, or accessSessionDuration when the key isn't set", async () => {
    expect(await create({ sshSessionDuration: "168h" })).toMatchObject({ name: "stayfrosty-app1", domain: "ssh-app1.example.com", session_duration: "168h" });
    expect(await create({})).toMatchObject({ name: "stayfrosty-app1", domain: "ssh-app1.example.com", session_duration: "24h" });
  });
});

describe("frosty route plan and sync with sshSessionDuration", () => {
  let home = "";
  let env: Record<string, string>;
  let http: FakeHttp;
  let fcf: FakeCloudflare;
  const PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFake me@laptop";
  const deps = (io: ScriptedIo): Deps => ({ io, env, fetch: http.fetch, sleep: noSleep, now: () => NOW, cloudflaredPath: "/usr/bin/cloudflared", isTty: false });
  const config = async (extra: Partial<Config> = {}): Promise<void> => {
    await saveConfig({ ...sampleConfig, appZones: ["example.net"], accessTeam: "team", ...extra }, env);
  };
  const writes = (from = 0): string[] => http.writes().slice(from).map((w) => `${w.method} ${w.url.pathname.replace(/^.*\/accounts\/[^/]+/, "")}`);
  const sshApp = (): Record<string, unknown> => fcf.apps.find((a) => a["id"] === "app-ssh") as Record<string, unknown>;
  const LINE = "Access application stayfrosty-app1: session 24h → 168h";

  beforeEach(async () => {
    home = mkdtempSync(join(tmpdir(), "frosty-ssh-session-"));
    mkdirSync(join(home, ".ssh"));
    writeFileSync(join(home, ".ssh", "id_ed25519"), "not a real key\n");
    writeFileSync(join(home, ".ssh", "id_ed25519.pub"), `${PUBLIC_KEY}\n`);
    env = { HOME: home, HCLOUD_TOKEN: "hz-token-0123456789", CLOUDFLARE_API_TOKEN: "cf-token-0123456789" };
    await config({ sshSessionDuration: "168h" });
    http = new FakeHttp();
    fcf = new FakeCloudflare(http);
    fcf.tunnels.push({ id: "00000000-0000-4000-8000-000000000001", name: "stayfrosty-app1", status: "healthy" });
    fcf.policies.push({ id: "pol-email", name: "stayfrosty-app1", decision: "allow", include: [{ email: { email: "me@example.com" } }] });
    // As Cloudflare returns a frosty-made app: the whitelist body plus ids and its own defaults.
    fcf.apps.push({ id: "app-ssh", aud: "a".repeat(64), name: "stayfrosty-app1", type: "self_hosted", domain: "ssh-app1.example.com", session_duration: "24h", app_launcher_visible: false, http_only_cookie_attribute: true, policies: [{ id: "pol-email", precedence: 1 }] });
    fcf.ingress.set("00000000-0000-4000-8000-000000000001", [{ hostname: "ssh-app1.example.com", service: "ssh://localhost:22" }, { service: "http_status:404" }]);
  });

  afterEach(() => {
    rmSync(home, { recursive: true, force: true });
    clearSecretsForTests();
  });

  it("plan shows the pending change and writes nothing", async () => {
    const io = new ScriptedIo();
    expect(await runRoute(deps(io), { action: "plan", box: "app1" }), io.text()).toBe(0);
    expect(io.stdout).toContain(`${LINE}; sync sets it.`);
    expect(http.writes()).toEqual([]);
    expect(sshApp()["session_duration"]).toBe("24h");
  });

  it("sync --dry-run counts it, prints it, and writes nothing", async () => {
    const io = new ScriptedIo();
    expect(await runRoute(deps(io), { action: "sync", box: "app1", dryRun: true }), io.text()).toBe(0);
    expect(io.stdout).toContain(`Would update ${LINE}.`);
    expect(io.text()).toContain("Dry run: sync would make the 1 change(s) above, in that order. Nothing was changed.");
    expect(http.writes()).toEqual([]);
    expect(sshApp()["session_duration"]).toBe("24h");
  });

  it("sync writes exactly frosty's whitelisted body with the new duration, once", async () => {
    const io = new ScriptedIo();
    expect(await runRoute(deps(io), { action: "sync", box: "app1" }), io.text()).toBe(0);
    expect(io.stdout).toContain(`Updating ${LINE}.`);
    expect(writes()).toEqual(["PUT /access/apps/app-ssh"]);
    // toEqual: no key beyond the whitelist.
    expect(http.writes()[0]?.body).toEqual({
      name: "stayfrosty-app1",
      type: "self_hosted",
      domain: "ssh-app1.example.com",
      session_duration: "168h",
      app_launcher_visible: false,
      policies: [{ id: "pol-email", precedence: 1 }],
    });
    // The plan printed after the sync has nothing left to say about it.
    expect(io.text()).not.toContain("sync sets it");

    const again = new ScriptedIo();
    expect(await runRoute(deps(again), { action: "sync", box: "app1" })).toBe(0);
    expect(again.text()).not.toContain("session");
    const dry = new ScriptedIo();
    expect(await runRoute(deps(dry), { action: "sync", box: "app1", dryRun: true })).toBe(0);
    expect(dry.text()).toContain("Dry run: sync would change nothing.");
    const plan = new ScriptedIo();
    expect(await runRoute(deps(plan), { action: "plan", box: "app1" })).toBe(0);
    expect(plan.text()).not.toContain("session");
    expect(writes()).toEqual(["PUT /access/apps/app-ssh"]);
  });

  it("sync keeps the box's service token policy on the app, in place", async () => {
    fcf.policies.push({ id: "pol-tok", name: "stayfrosty-app1:service-tokens", decision: "non_identity", include: [{ service_token: { token_id: TOKEN_ID } }] });
    sshApp()["policies"] = [{ id: "pol-email", precedence: 1 }, { id: "pol-tok", precedence: 2 }];
    expect(await runRoute(deps(new ScriptedIo()), { action: "sync", box: "app1" })).toBe(0);
    expect(http.writes().map((w) => w.body)).toEqual([
      { name: "stayfrosty-app1", type: "self_hosted", domain: "ssh-app1.example.com", session_duration: "168h", app_launcher_visible: false, policies: [{ id: "pol-email", precedence: 1 }, { id: "pol-tok", precedence: 2 }] },
    ]);
  });

  it("changes nothing when the live session already matches", async () => {
    sshApp()["session_duration"] = "168h";
    for (const opts of [{ action: "plan" }, { action: "sync", dryRun: true }, { action: "sync" }]) {
      const io = new ScriptedIo();
      expect(await runRoute(deps(io), { ...opts, box: "app1" }), io.text()).toBe(0);
      expect(io.text()).not.toContain("session");
    }
    expect(http.writes()).toEqual([]);
  });

  it("without sshSessionDuration, sync leaves a live 168h SSH app alone, whatever accessSessionDuration says", async () => {
    await config({ accessSessionDuration: "24h", routes: { app1: [site] } });
    sshApp()["session_duration"] = "168h";
    const plan = new ScriptedIo();
    expect(await runRoute(deps(plan), { action: "plan", box: "app1" }), plan.text()).toBe(0);
    expect(plan.text()).not.toContain("session");
    const io = new ScriptedIo();
    expect(await runRoute(deps(io), { action: "sync", box: "app1" }), io.text()).toBe(0);
    expect(io.text()).not.toContain("session");
    expect(writes().filter((w) => w.includes("app-ssh"))).toEqual([]);
    expect(sshApp()["session_duration"]).toBe("168h");
  });

  it("route apps keep accessSessionDuration: sshSessionDuration never reaches their bodies", async () => {
    await config({ sshSessionDuration: "168h", accessSessionDuration: "24h", routes: { app1: [site] } });
    const io = new ScriptedIo();
    expect(await runRoute(deps(io), { action: "sync", box: "app1" }), io.text()).toBe(0);
    const appBodies = http.writes().filter((w) => w.url.pathname.includes("/access/apps")).map((w) => w.body as Record<string, unknown>);
    expect(appBodies.map((b) => [b["name"], b["session_duration"]])).toEqual([
      ["stayfrosty-app1", "168h"],
      ["stayfrosty-app1:site", "24h"],
      ["stayfrosty-app1:site:public", "24h"],
    ]);
    // An update of an existing route app writes 24h too.
    await config({ sshSessionDuration: "168h", accessSessionDuration: "24h", routes: { app1: [{ ...site, protected: ["/admin"], public: [] }] } });
    const from = http.writes().length;
    expect(await runRoute(deps(new ScriptedIo()), { action: "sync", box: "app1" })).toBe(0);
    const updated = http.writes().slice(from).filter((w) => w.method === "PUT" && w.url.pathname.includes("/access/apps"));
    expect(updated.map((w) => (w.body as Record<string, unknown>)["session_duration"])).toEqual(["24h"]);
    expect(fcf.apps.find((a) => a["name"] === "stayfrosty-app1:site")?.["session_duration"]).toBe("24h");
  });

  it("refuses an app with settings frosty's update would reset: plan exits 1, sync and its dry run stop before any write", async () => {
    await config({ sshSessionDuration: "168h", routes: { app1: [site] } });
    sshApp()["allowed_idps"] = ["idp-1"];
    const plan = new ScriptedIo();
    expect(await runRoute(deps(plan), { action: "plan", box: "app1" })).toBe(1);
    expect(plan.text()).toContain(`${LINE}  [problem: it has allowed_idps set, and frosty's update would reset them]`);
    expect(plan.text()).toContain("sync would refuse");
    await expect(runRoute(deps(new ScriptedIo()), { action: "sync", box: "app1", dryRun: true })).rejects.toThrow(/won't change the session of Access application stayfrosty-app1: it has allowed_idps set/);
    await expect(runRoute(deps(new ScriptedIo()), { action: "sync", box: "app1" })).rejects.toThrow(/it has allowed_idps set, and frosty's update would reset them/);
    // Not even the route's apps: the refusal comes before any write.
    expect(http.writes()).toEqual([]);
    expect(sshApp()["session_duration"]).toBe("24h");
  });

  it("refuses an app whose policies aren't the box's own, or that isn't the box's SSH app", async () => {
    fcf.policies.push({ id: "pol-other", name: "someone-elses", decision: "allow", include: [{ everyone: {} }] });
    fcf.policies.push({ id: "pol-tok", name: "stayfrosty-app1:service-tokens", decision: "non_identity", include: [{ everyone: {} }] });
    const refused = async (why: RegExp): Promise<void> => {
      const plan = new ScriptedIo();
      expect(await runRoute(deps(plan), { action: "plan", box: "app1" })).toBe(1);
      expect(plan.text()).toMatch(why);
      await expect(runRoute(deps(new ScriptedIo()), { action: "sync", box: "app1" })).rejects.toThrow(why);
      await expect(runRoute(deps(new ScriptedIo()), { action: "sync", box: "app1", dryRun: true })).rejects.toThrow(why);
    };
    for (const policies of [[{ id: "pol-email", precedence: 1 }, { id: "pol-other", precedence: 2 }], [{ id: "pol-other", precedence: 1 }], [], [{ id: "pol-email", precedence: 1 }, { id: "pol-tok", precedence: 2 }]]) {
      sshApp()["policies"] = policies;
      await refused(/its policies \(.*\) are not stayfrosty-app1, then at most stayfrosty-app1:service-tokens/);
    }
    sshApp()["policies"] = [{ id: "pol-email", precedence: 1 }];
    sshApp()["domain"] = "ssh-app1.example.org";
    await refused(/not the self-hosted app for ssh-app1.example.com/);
    expect(http.writes()).toEqual([]);
  });

  it("the client's own guards still hold with a duration to set", async () => {
    const client = new Cloudflare({ token: "cf-token-0123456789", fetch: http.fetch, sleep: noSleep });
    fcf.policies.push({ id: "pol-other", name: "someone-elses", decision: "allow", include: [{ everyone: {} }] });
    await expect(client.putSshAppPolicies("acc123", "app1", "app-ssh", ["pol-other"], "24h", "168h")).rejects.toThrow(/not the box's allow-by-email policy/);
    await expect(client.putSshAppPolicies("acc123", "app2", "app-ssh", ["pol-email"], "24h", "168h")).rejects.toThrow(/not the self-hosted app for ssh-app2/);
    for (const bad of ["7d", "", "168h; x", "∞"]) {
      await expect(client.putSshAppPolicies("acc123", "app1", "app-ssh", ["pol-email"], "24h", bad), bad).rejects.toThrow(/no valid session duration/);
    }
    sshApp()["allowed_idps"] = ["idp-1"];
    await expect(client.putSshAppPolicies("acc123", "app1", "app-ssh", ["pol-email"], "24h", "168h")).rejects.toThrow(/has allowed_idps set, and frosty's update would reset them/);
    expect(http.writes()).toEqual([]);
  });

  describe("the service token path", () => {
    beforeEach(() => {
      fcf.serviceTokens.push({ id: TOKEN_ID, name: "backup-puller-app1", client_id: "abc.access", expires_at: new Date(NOW + 200 * 86_400_000).toISOString(), duration: "8760h" });
    });

    it("without sshSessionDuration, keeps a live 168h session when it rewrites the app", async () => {
      await config({ accessSessionDuration: "24h", serviceTokens: { app1: ["backup-puller-app1"] } });
      sshApp()["session_duration"] = "168h";
      const io = new ScriptedIo();
      expect(await runServiceTokens(deps(io), { action: "sync", box: "app1" }), io.text()).toBe(0);
      expect(writes()).toEqual(["POST /access/policies", "PUT /access/apps/app-ssh"]);
      expect(http.writes()[1]?.body).toMatchObject({ session_duration: "168h" });
      expect(sshApp()["session_duration"]).toBe("168h");
    });

    it("a missing or malformed live session falls back to sshSessionDuration, and to accessSessionDuration only without the key", async () => {
      for (const [live, extra, want] of [
        ["168h0m0s", { sshSessionDuration: "168h" }, "168h"],
        [undefined, { sshSessionDuration: "168h" }, "168h"],
        ["168h0m0s", {}, "24h"],
        // A valid live value is kept, key or no key.
        ["12h", { sshSessionDuration: "168h" }, "12h"],
        ["12h", {}, "12h"],
      ] as [string | undefined, Partial<Config>, string][]) {
        await config({ accessSessionDuration: "24h", serviceTokens: { app1: ["backup-puller-app1"] }, ...extra });
        fcf.policies = fcf.policies.filter((p) => p["id"] === "pol-email");
        sshApp()["policies"] = [{ id: "pol-email", precedence: 1 }];
        if (live === undefined) {
          delete sshApp()["session_duration"];
        } else {
          sshApp()["session_duration"] = live;
        }
        const from = http.writes().length;
        await runServiceTokens(deps(new ScriptedIo()), { action: "sync", box: "app1" });
        const put = http.writes().slice(from).find((w) => w.method === "PUT");
        expect((put?.body as Record<string, unknown>)["session_duration"], `${String(live)} ${JSON.stringify(extra)}`).toBe(want);
      }
    });

    it("with sshSessionDuration, still doesn't change the session as a side effect; its Access check says so", async () => {
      await config({ sshSessionDuration: "168h", serviceTokens: { app1: ["backup-puller-app1"] } });
      const io = new ScriptedIo();
      expect(await runServiceTokens(deps(io), { action: "sync", box: "app1" }), io.text()).toBe(1);
      expect(http.writes()[1]?.body).toMatchObject({ session_duration: "24h" });
      expect(io.text()).toContain("the app's session is 24h, but sshSessionDuration is 168h");
      expect(io.text()).toContain("Run: frosty route sync app1");
      // route sync is what applies it, and keeps both policies.
      expect(await runRoute(deps(new ScriptedIo()), { action: "sync", box: "app1" })).toBe(0);
      expect(sshApp()).toMatchObject({ session_duration: "168h", policies: [{ id: "pol-email", precedence: 1 }, { precedence: 2 }] });
    });
  });
});

describe("verify's Access check and sshSessionDuration", () => {
  const policy = { id: "p", name: "stayfrosty-t1", decision: "allow", include: [{ email: { email: "me@example.com" } }] };
  const app = { id: "a", name: "stayfrosty-t1", type: "self_hosted", domain: "ssh-t1.example.com", session_duration: "24h", policies: [{ ...policy, precedence: 1 }] };
  const check = (ssh?: string) => checkAccess("t1", app, policy, "ssh-t1.example.com", ["me@example.com"], undefined, undefined, ssh);

  it("fails on a mismatch, and never compares when the key isn't set", () => {
    expect(check().ok).toBe(true);
    expect(check("24h").ok).toBe(true);
    expect(check("168h")).toMatchObject({ ok: false, detail: "the app's session is 24h, but sshSessionDuration is 168h", fix: "Run: frosty route sync t1" });
  });
});
