import { BYPASS_POLICY_NAME, DNS_COMMENT_PREFIX, NAME_PREFIX, appFieldsFrostyWouldReset, isOurBypassPolicy, isOurEmailPolicy, isOurTokenPolicy, serviceTokenIds, tokenPolicyName, type CfAccessApp, type CfAccessPolicy, type CfDnsRecord, type CfIngressRule, type CfNotificationPolicy, type CfTunnel, type IngressSpec } from "./cloudflare.ts";
import { accessUri, boxIngress, bypassUris, frostyProtected, ingressKey, inZones, isRouteAppOf, isRouteEmailPolicyOf, isRouteTokenPolicyOf, protectedUris, publicAppName, routeAppName, routeEmailPolicyName, routeTokenPolicyName, sameIngressRules, type IngressRule, type Route } from "./routes.ts";
import { missingServiceTokenHint, SERVICE_TOKEN_ELSEWHERE_FIX, tokenExpiry } from "./checks/edge.ts";
import { planRouteTokens, type RouteTokenPlan } from "./servicetokens.ts";
import { runOrFail, type SshTarget } from "./box.ts";
import { sshHostname, type Context } from "./context.ts";
import { FrostyError } from "./errors.ts";

// The Cloudflare side of a box. Cloudflare has no labels, so frosty's resources are found by
// name (stayfrosty-<box>) and the DNS record by its comment.

export function edgeName(box: string): string {
  return `${NAME_PREFIX}${box}`;
}

export function dnsComment(box: string): string {
  return `${DNS_COMMENT_PREFIX}${box}`;
}

export function expectedIngress(hostname: string): CfIngressRule[] {
  return [{ hostname, service: "ssh://localhost:22" }, { service: "http_status:404" }];
}

export function boxRoutes(ctx: Context, box: string): Route[] {
  return ctx.config.routes?.[box] ?? [];
}

// The Access apps a route needs: frosty's (protected prefixes), frosty's public one (bypasses), and
// any external app named in externalAccess. Missing ones are undefined.
export interface RouteApps {
  route: Route;
  app: CfAccessApp | undefined;
  publicApp: CfAccessApp | undefined;
  external: Record<string, CfAccessApp | undefined>;
}

export function routeApps(apps: CfAccessApp[], box: string, route: Route): RouteApps {
  const byName = (name: string): CfAccessApp | undefined => apps.find((a) => a.name === name);
  return {
    route,
    app: byName(routeAppName(box, route)),
    publicApp: byName(publicAppName(box, route)),
    external: Object.fromEntries(Object.entries(route.externalAccess ?? {}).map(([p, name]) => [p, byName(name)])),
  };
}

// The Access audience cloudflared checks for each protected prefix, or undefined while any app the
// route needs is missing (then the route stays out of the ingress: its paths 404).
export function routeAuds(r: RouteApps): Record<string, string[]> | undefined {
  const auds: Record<string, string[]> = {};
  for (const prefix of r.route.protected) {
    const app = r.route.externalAccess?.[prefix] !== undefined ? r.external[prefix] : r.app;
    if (app?.aud === undefined) {
      return undefined;
    }
    auds[prefix] = [app.aud];
  }
  if (bypassUris(r.route).length > 0 && r.publicApp === undefined) {
    return undefined;
  }
  return auds;
}

export function ingressSpec(ctx: Context, box: string, apps: CfAccessApp[]): IngressSpec {
  const routes: IngressSpec["routes"] = [];
  for (const route of boxRoutes(ctx, box)) {
    const auds = routeAuds(routeApps(apps, box, route));
    if (auds !== undefined) {
      routes.push({ route, auds });
    }
  }
  return { sshHostname: sshHostname(ctx, box), teamName: ctx.config.accessTeam ?? "", appZones: ctx.config.appZones ?? [], routes };
}

export function specIngress(spec: IngressSpec): IngressRule[] {
  return boxIngress(spec.sshHostname, spec.routes.map(({ route, auds }) => ({ route, audFor: (p: string) => auds[p] ?? [] })), spec.teamName);
}

export interface Edge {
  tunnel: CfTunnel | undefined;
  dns: CfDnsRecord[];
  foreignDns: CfDnsRecord[];
  app: CfAccessApp | undefined;
  // stayfrosty-<box>:<route>[:public]: Access apps of the box's app routes.
  routeApps: CfAccessApp[];
  policy: CfAccessPolicy | undefined;
  // stayfrosty-<box>:service-tokens, only with serviceTokens (frosty service-tokens sync).
  tokenPolicy: CfAccessPolicy | undefined;
  // stayfrosty-<box>:<route>:service-tokens, only for routes with serviceTokens (frosty route sync).
  routeTokenPolicies: CfAccessPolicy[];
  // stayfrosty-<box>:<route>:emails, only for routes with their own emails (frosty route sync).
  routeEmailPolicies: CfAccessPolicy[];
  alert: CfNotificationPolicy | undefined;
}

export async function findEdge(ctx: Context, box: string): Promise<Edge> {
  const { cloudflare, config } = ctx;
  const name = edgeName(box);
  const hostname = sshHostname(ctx, box);
  const [tunnels, records, apps, policies, alerts] = await Promise.all([
    cloudflare.listTunnels(config.accountId, { name, is_deleted: false }),
    cloudflare.listDnsRecords(config.zoneId, { name: hostname }),
    cloudflare.listAccessApps(config.accountId),
    cloudflare.listAccessPolicies(config.accountId),
    cloudflare.listNotificationPolicies(config.accountId),
  ]);
  return {
    tunnel: tunnels.find((t) => t.name === name),
    dns: records.filter((r) => r.comment === dnsComment(box)),
    foreignDns: records.filter((r) => r.comment !== dnsComment(box)),
    app: apps.find((a) => a.name === name),
    routeApps: apps.filter((a) => isRouteAppOf(box, a.name)),
    policy: policies.find((p) => p.name === name),
    tokenPolicy: policies.find((p) => p.name === tokenPolicyName(box)),
    routeTokenPolicies: policies.filter((p) => isRouteTokenPolicyOf(box, p.name)),
    routeEmailPolicies: policies.filter((p) => isRouteEmailPolicyOf(box, p.name)),
    alert: alerts.find((a) => a.name === name),
  };
}

export function edgeIsEmpty(edge: Edge): boolean {
  return edge.tunnel === undefined && edge.dns.length === 0 && edge.app === undefined && edge.routeApps.length === 0 && edge.policy === undefined && edge.tokenPolicy === undefined && edge.routeTokenPolicies.length === 0 && edge.routeEmailPolicies.length === 0 && edge.alert === undefined;
}

// Step 7: the tunnel and its ingress, managed from Cloudflare.
export async function ensureTunnel(ctx: Context, box: string, existing: CfTunnel | undefined): Promise<CfTunnel> {
  const { cloudflare, config, io } = ctx;
  let tunnel = existing;
  if (tunnel === undefined) {
    io.out(`Creating tunnel ${edgeName(box)}.`);
    tunnel = await cloudflare.createTunnel(config.accountId, edgeName(box));
  }
  await ensureIngress(ctx, box, tunnel);
  return tunnel;
}

// SSH, plus every configured route whose Access apps exist, plus the 404s. Idempotent.
export async function ensureIngress(ctx: Context, box: string, tunnel: CfTunnel, run: SyncRun = realRun(ctx)): Promise<void> {
  const { cloudflare, config } = ctx;
  const spec = boxRoutes(ctx, box).length === 0 ? ingressSpec(ctx, box, []) : ingressSpec(ctx, box, [...(await cloudflare.listAccessApps(config.accountId)), ...run.planned]);
  const have = await cloudflare.getTunnelIngress(config.accountId, tunnel.id);
  // Rules frosty could have written: the SSH host, app hosts in appZones (current or removed
  // routes), and the catch-all. Anything else came from someone else, and frosty won't overwrite it.
  const foreign = have.filter((r) => r.hostname !== undefined && r.hostname !== spec.sshHostname && !inZones(r.hostname, spec.appZones));
  if (foreign.length > 0) {
    throw new FrostyError(
      `Tunnel ${tunnel.name} routes ${[...new Set(foreign.map((r) => r.hostname))].join(", ")}, which frosty didn't set up.`,
      "Remove those rules in the Cloudflare dashboard (Zero Trust, Networks, Tunnels), or add the hostname to appZones and routes, then run the command again.",
    );
  }
  const want = specIngress(spec);
  if (!sameIngressRules(have, want)) {
    const routes = spec.routes.map((r) => `${r.route.hostname} (${[...r.route.public, ...r.route.protected].length} paths)`);
    run.say("Setting", "set", `the tunnel's ingress: ${sshHostname(ctx, box)} to ssh://localhost:22${routes.length > 0 ? `, ${routes.join(", ")}` : ""}, everything else 404.`);
    if (run.dry) {
      for (const line of ingressDiff(have, want)) {
        ctx.io.out(`  ${line}`);
      }
      return;
    }
    await cloudflare.putTunnelIngress(config.accountId, tunnel, spec);
  }
}

// The rules a new ingress drops (-) and adds (+), and whether the rules it keeps change order.
export function ingressDiff(have: CfIngressRule[], want: IngressRule[]): string[] {
  const haveKeys = have.map(ingressKey);
  const wantKeys = want.map((r) => ingressKey(r));
  const out = [
    ...have.filter((_, i) => !wantKeys.includes(haveKeys[i] as string)).map((r) => `- ${showRule(r)}`),
    ...want.filter((_, i) => !haveKeys.includes(wantKeys[i] as string)).map((r) => `+ ${showRule(r)}`),
  ];
  const keptHave = haveKeys.filter((k) => wantKeys.includes(k));
  const keptWant = wantKeys.filter((k) => haveKeys.includes(k));
  if (keptHave.join("\n") !== keptWant.join("\n")) {
    out.push("and the rules it keeps change order");
  }
  return out;
}

function showRule(rule: { hostname?: string; path?: string; service: string; originRequest?: unknown }): string {
  const aud = (rule.originRequest as { access?: { audTag?: string[] } } | undefined)?.access?.audTag;
  const access = aud === undefined ? "" : `  [Access: ${aud.map((a) => (a === NEW_AUD ? "the new app's audience" : `audience ${a.slice(0, 12)}...`)).join(", ")}]`;
  return `${rule.hostname ?? "everything else"}${rule.path === undefined ? "" : ` ${rule.path}`} -> ${rule.service}${access}`;
}

// What a sync does with each write: really make it, or (dry run) print it and skip it. planned holds
// the Access apps a dry run would have created, so its ingress can route their paths.
export interface SyncRun {
  dry: boolean;
  changes: number;
  planned: CfAccessApp[];
  say(doing: string, would: string, rest: string): void;
}

// Stand-ins for what a dry run would have created: no real object has these.
const NEW_ID = "(new)";
const NEW_AUD = "(new)";

function realRun(ctx: Context): SyncRun {
  return syncRun(ctx, false);
}

export function syncRun(ctx: Context, dry: boolean): SyncRun {
  const run: SyncRun = {
    dry,
    changes: 0,
    planned: [],
    say(doing, would, rest) {
      run.changes++;
      ctx.io.out(dry ? `Would ${would} ${rest}` : `${doing} ${rest}`);
    },
  };
  return run;
}

export function sameIngress(a: CfIngressRule[], b: CfIngressRule[]): boolean {
  return sameIngressRules(a, b as IngressRule[]);
}

// frosty route sync: each route's Access apps first, then the ingress that routes their paths, then
// remove apps of routes no longer in config (their paths already left the ingress).
// With a dry run, every write is printed as "Would ..." and skipped (the caller also sets the client
// to refuse writes); the checks before any write still run, so a dry run refuses where sync would.
// The number of changes made, or that a dry run would make.
export async function syncRoutes(ctx: Context, box: string, tunnel: CfTunnel, run: SyncRun = realRun(ctx)): Promise<number> {
  const { cloudflare, config, io } = ctx;
  const routes = boxRoutes(ctx, box);
  const [apps, policies] = await Promise.all([cloudflare.listAccessApps(config.accountId), cloudflare.listAccessPolicies(config.accountId)]);
  const emailPolicy = policies.find((p) => p.name === edgeName(box));
  if (routes.length > 0 && (emailPolicy === undefined || !isOurEmailPolicy(emailPolicy) || !sameEmails(emailPolicy.include.map((r) => r.email?.email ?? ""), config.accessEmails))) {
    throw new FrostyError(`Access policy ${edgeName(box)} is missing or not an allow policy for exactly ${config.accessEmails.join(", ")}.`, `Run: frosty verify ${box}, and fix the box's own Access first.`);
  }
  let bypass = policies.find((p) => p.name === BYPASS_POLICY_NAME);
  if (bypass !== undefined && !isOurBypassPolicy(bypass)) {
    throw new FrostyError(`Access policy ${BYPASS_POLICY_NAME} is not frosty's bypass shape (decision bypass, include everyone, nothing else).`, "Delete it in the Cloudflare dashboard, then run the command again.");
  }
  const base = { box, appZones: config.appZones ?? [], domain: config.domain, sessionDuration: config.accessSessionDuration };
  // Every route's service tokens are resolved and checked before any write: a token that matches no
  // token or several, or that would also open another app, stops the whole sync.
  const tokenPolicies = policies.filter((p) => isRouteTokenPolicyOf(box, p.name));
  const plans = new Map<string, RouteTokenPlan>();
  for (const route of routes) {
    const plan = await planRouteTokens(ctx, box, route, routeApps(apps, box, route).app?.id, tokenPolicies.find((p) => p.name === routeTokenPolicyName(box, route)), false);
    if (plan === undefined) {
      continue;
    }
    if (plan.problems.length > 0) {
      throw new FrostyError(`routes.${box}/${route.name}: ${plan.problems.join("; ")}.`, missingServiceTokenHint());
    }
    if (plan.elsewhere.length > 0) {
      throw new FrostyError(`A service token opens exactly one box or route, but a token of ${box}/${route.name} also opens: ${plan.elsewhere.join("; ")}.`, SERVICE_TOKEN_ELSEWHERE_FIX);
    }
    for (const t of plan.tokens) {
      const e = tokenExpiry(t.token, plan.now);
      io.out(`Service token ${t.name} (route ${route.name}): ${e.text}${e.expired ? "  [EXPIRED: refresh or rotate it in the Cloudflare dashboard]" : e.soon ? "  [expires within 30 days]" : ""}.`);
    }
    plans.set(route.name, plan);
  }
  // A route's email policy may only ever be on that route's own app: one found anywhere else stops
  // the sync before any write (frosty would otherwise keep changing who gets into that other app).
  const emailPolicies = policies.filter((p) => isRouteEmailPolicyOf(box, p.name));
  if (emailPolicies.length > 0) {
    const full = await Promise.all(apps.map((a) => cloudflare.getAccessApp(config.accountId, a.id)));
    const misplaced = routeEmailPoliciesElsewhere(box, emailPolicies, full);
    if (misplaced.length > 0) {
      throw new FrostyError(`A route's email policy belongs on that route's own Access app only, but: ${misplaced.join("; ")}.`, "Take the policy off those apps in the Cloudflare dashboard (Zero Trust, Access, Applications), then run the command again.");
    }
  }
  // The box's SSH app is held to sshSessionDuration, when config sets it. Checked before any write, like
  // the rest; written first, through the same whitelisted update the service token flows use.
  const session = await planSshSession(ctx, box, apps, policies);
  if (session?.problem !== undefined) {
    throw new FrostyError(`frosty won't change the session of Access application ${session.app.name}: ${session.problem}.`, session.fix);
  }
  if (session !== undefined) {
    run.say("Updating", "update", `Access application ${session.app.name}: session ${session.from} → ${session.to}.`);
    if (!run.dry) {
      await cloudflare.putSshAppPolicies(config.accountId, box, session.app.id, session.policyIds, config.accessSessionDuration, session.to);
    }
  }
  for (const route of routes) {
    const have = routeApps(apps, box, route);
    for (const c of await checkExternalAccess(ctx, route, have)) {
      if (c.problem !== undefined) {
        throw new FrostyError(c.problem, c.fix);
      }
      io.out(`Access app ${c.name} (not frosty's) covers ${c.uri} and lets in ${describeIncludes(c.app!)}.`);
    }
    if (frostyProtected(route).length > 0) {
      const want = protectedUris(route);
      // The token policy is written before the app that uses it.
      const plan = plans.get(route.name);
      const tokenPolicyId = plan === undefined ? undefined : await ensureRouteTokenPolicy(ctx, box, route, plan, run);
      // A route with its own emails gets its own email policy in place of the box's, written first.
      const emailPolicyId = route.emails === undefined ? (emailPolicy as CfAccessPolicy).id : await ensureRouteEmailPolicy(ctx, box, route, emailPolicies.find((p) => p.name === routeEmailPolicyName(box, route)), run);
      const policyIds = [emailPolicyId, ...(tokenPolicyId === undefined ? [] : [tokenPolicyId])];
      if (have.app === undefined || !appMatches(await cloudflare.getAccessApp(config.accountId, have.app.id), want, policyIds)) {
        const tokens = plan === undefined ? "" : ` and ${plan.policyName}`;
        const who = route.emails === undefined ? edgeName(box) : routeEmailPolicyName(box, route);
        run.say(have.app === undefined ? "Creating" : "Updating", have.app === undefined ? "create" : "update", `Access application ${routeAppName(box, route)} for ${want.join(", ")}, with ${who}${tokens}.`);
        if (run.dry) {
          if (have.app === undefined) {
            run.planned.push({ id: NEW_ID, name: routeAppName(box, route), aud: NEW_AUD } as CfAccessApp);
          }
        } else {
          await cloudflare.putRouteAccessApp(config.accountId, { ...base, route, kind: "protected", policyIds }, have.app?.id);
        }
      }
    }
    if (bypassUris(route).length > 0) {
      if (bypass === undefined) {
        run.say("Creating", "create", `Access policy ${BYPASS_POLICY_NAME} (for public paths under a protected prefix only).`);
        bypass = run.dry ? ({ id: NEW_ID, name: BYPASS_POLICY_NAME } as CfAccessPolicy) : await cloudflare.createBypassPolicy(config.accountId);
      }
      const want = bypassUris(route);
      if (have.publicApp === undefined || !appMatches(await cloudflare.getAccessApp(config.accountId, have.publicApp.id), want, [bypass.id])) {
        run.say(have.publicApp === undefined ? "Creating" : "Updating", have.publicApp === undefined ? "create" : "update", `Access application ${publicAppName(box, route)} (bypass) for ${want.join(", ")}.`);
        if (run.dry) {
          if (have.publicApp === undefined) {
            run.planned.push({ id: NEW_ID, name: publicAppName(box, route) } as CfAccessApp);
          }
        } else {
          await cloudflare.putRouteAccessApp(config.accountId, { ...base, route, kind: "public", policyIds: [bypass.id] }, have.publicApp?.id);
        }
      }
    }
  }
  await ensureIngress(ctx, box, tunnel, run);
  const wanted = new Set(routes.flatMap((r) => [...(frostyProtected(r).length > 0 ? [routeAppName(box, r)] : []), ...(bypassUris(r).length > 0 ? [publicAppName(box, r)] : [])]));
  for (const app of apps.filter((a) => isRouteAppOf(box, a.name) && !wanted.has(a.name))) {
    run.say("Deleting", "delete", `Access application ${app.name}: its route is no longer in config.`);
    if (!run.dry) {
      await cloudflare.deleteAccessApp(config.accountId, app);
    }
  }
  // Token policies no route wants any more, now that no app of frosty's uses them.
  const wantedPolicies = new Set(routes.filter((r) => plans.has(r.name)).map((r) => routeTokenPolicyName(box, r)));
  for (const policy of tokenPolicies.filter((p) => !wantedPolicies.has(p.name))) {
    run.say("Deleting", "delete", `Access policy ${policy.name}: its route no longer lists service tokens.`);
    if (!run.dry) {
      await cloudflare.deleteAccessPolicy(config.accountId, policy);
    }
  }
  // Email policies of routes that no longer list emails: their apps went back to the box's policy above.
  const wantedEmailPolicies = new Set(routes.filter((r) => r.emails !== undefined && frostyProtected(r).length > 0).map((r) => routeEmailPolicyName(box, r)));
  for (const policy of emailPolicies.filter((p) => !wantedEmailPolicies.has(p.name))) {
    run.say("Deleting", "delete", `Access policy ${policy.name}: its route no longer lists its own emails.`);
    if (!run.dry) {
      await cloudflare.deleteAccessPolicy(config.accountId, policy);
    }
  }
  return run.changes;
}

// A pending change of the session duration of the box's SSH Access app.
export interface SshSessionPlan {
  // The app, read in full.
  app: CfAccessApp;
  from: string;
  to: string;
  // The app's own policies, in order: the PUT sends them back unchanged.
  policyIds: string[];
  // Why sync would refuse to write it, and what to do.
  problem?: string;
  fix?: string;
}

// What config.sshSessionDuration asks of the box's existing SSH app: undefined when the key isn't set
// (frosty then never changes an existing app's session), the box has no SSH app (verify reports that),
// or the live session already matches. Shared by route plan and sync, so they agree. It names every
// reason putSshAppPolicies would refuse, so a plan that looks fine never ends in a refused sync.
export async function planSshSession(ctx: Context, box: string, apps: CfAccessApp[], policies: CfAccessPolicy[]): Promise<SshSessionPlan | undefined> {
  const { cloudflare, config } = ctx;
  const to = config.sshSessionDuration;
  const listed = apps.find((a) => a.name === edgeName(box));
  if (to === undefined || listed === undefined) {
    return undefined;
  }
  const app = await cloudflare.getAccessApp(config.accountId, listed.id);
  if (app.session_duration === to) {
    return undefined;
  }
  const policyIds = (app.policies ?? []).map((p) => p.id);
  const plan: SshSessionPlan = { app, from: app.session_duration ?? "not set", to, policyIds };
  const dashboard = "Fix it in the Cloudflare dashboard (Zero Trust, Access, Applications), then run the command again. frosty only writes its own app shape.";
  if (app.type !== "self_hosted" || app.domain !== sshHostname(ctx, box)) {
    return { ...plan, problem: `it is a ${app.type} app for ${app.domain ?? "nothing"}, not the self-hosted app for ${sshHostname(ctx, box)}`, fix: dashboard };
  }
  const reset = appFieldsFrostyWouldReset(app as unknown as Record<string, unknown>);
  if (reset.length > 0) {
    return { ...plan, problem: `it has ${reset.join(", ")} set, and frosty's update would reset them`, fix: `Clear those settings in the Cloudflare dashboard (Zero Trust, Access, Applications) if you don't need them, then run the command again. frosty only writes its own app shape.` };
  }
  // Exactly the box's email policy, then optionally its service token policy: the only policies frosty puts back.
  const emailPolicy = policies.find((p) => p.name === edgeName(box));
  const tokenListed = policies.find((p) => p.name === tokenPolicyName(box));
  const emailOk = emailPolicy !== undefined && isOurEmailPolicy(emailPolicy) && policyIds[0] === emailPolicy.id;
  const tokenOk = policyIds.length === 1 || (policyIds.length === 2 && tokenListed !== undefined && policyIds[1] === tokenListed.id && isOurTokenPolicy(await cloudflare.getAccessPolicy(config.accountId, tokenListed.id), box));
  if (!emailOk || !tokenOk) {
    return { ...plan, problem: `its policies (${(app.policies ?? []).map((p) => p.name ?? p.id).join(", ") || "none"}) are not ${edgeName(box)}, then at most ${tokenPolicyName(box)}`, fix: `Run: frosty verify ${box}, and fix the box's own Access first.` };
  }
  return plan;
}

// Where the box's route email policies are attached outside their own route's app, as problems. The
// route's app is the one routeApps picks, by id: a second app with the same name counts as elsewhere.
export function routeEmailPoliciesElsewhere(box: string, emailPolicies: CfAccessPolicy[], apps: CfAccessApp[]): string[] {
  const out: string[] = [];
  for (const policy of emailPolicies) {
    const ownName = policy.name.slice(0, -":emails".length);
    const ownId = apps.find((a) => a.name === ownName)?.id;
    for (const app of apps) {
      if (app.id !== ownId && (app.policies ?? []).some((p) => p.id === policy.id)) {
        out.push(`${policy.name} is attached to ${app.name}`);
      }
    }
  }
  return out;
}

// The route's email policy, created or rewritten to let in exactly the route's emails. Its id.
async function ensureRouteEmailPolicy(ctx: Context, box: string, route: Route, listed: CfAccessPolicy | undefined, run: SyncRun): Promise<string> {
  const { cloudflare, config } = ctx;
  const name = routeEmailPolicyName(box, route);
  const emails = route.emails ?? [];
  if (listed === undefined) {
    run.say("Creating", "create", `Access policy ${name}: allow ${emails.join(", ")}.`);
    return run.dry ? NEW_ID : (await cloudflare.putRouteEmailPolicy(config.accountId, box, route)).id;
  }
  const live = await cloudflare.getAccessPolicy(config.accountId, listed.id);
  if (!isOurEmailPolicy(live) || live.name !== name || !sameEmails((live.include ?? []).map((r) => r.email?.email ?? ""), emails)) {
    run.say("Updating", "update", `Access policy ${name}: allow ${emails.join(", ")}.`);
    if (!run.dry) {
      await cloudflare.putRouteEmailPolicy(config.accountId, box, route, live.id);
    }
  }
  return live.id;
}

// The route's token policy, created or rewritten to let in exactly the configured tokens. Its id.
async function ensureRouteTokenPolicy(ctx: Context, box: string, route: Route, plan: RouteTokenPlan, run: SyncRun): Promise<string> {
  const { cloudflare, config } = ctx;
  const want = plan.tokens.map((t) => t.token.id).sort();
  const names = plan.tokens.map((t) => t.name).join(", ");
  if (plan.policy === undefined) {
    run.say("Creating", "create", `Access policy ${plan.policyName}: let in service tokens ${names}.`);
    return run.dry ? NEW_ID : (await cloudflare.putTokenPolicy(config.accountId, box, want, undefined, route.name)).id;
  }
  const have = [...new Set(serviceTokenIds(plan.policy.include))].sort();
  if (!isOurTokenPolicy(plan.policy, box, route.name) || have.join() !== want.join()) {
    run.say("Updating", "update", `Access policy ${plan.policyName}: let in service tokens ${names}.`);
    if (!run.dry) {
      await cloudflare.putTokenPolicy(config.accountId, box, want, plan.policy.id, route.name);
    }
  }
  return plan.policy.id;
}

function appUris(app: CfAccessApp): string[] {
  const uris = (app.destinations ?? []).map((d) => d.uri).filter((u): u is string => u !== undefined);
  if (uris.length > 0) {
    return uris;
  }
  // Apps made in the dashboard may list their paths here instead.
  if ((app.self_hosted_domains ?? []).length > 0) {
    return app.self_hosted_domains as string[];
  }
  return app.domain === undefined ? [] : [app.domain];
}

export interface ExternalAccessCheck {
  prefix: string;
  name: string;
  uri: string;
  app: CfAccessApp | undefined;
  problem?: string;
  fix?: string;
}

// The Access apps a route borrows (externalAccess), each fetched in full and checked: it must exist,
// cover the path, and only let identified people in. Shared by route plan and sync, so they agree.
export async function checkExternalAccess(ctx: Context, route: Route, have: RouteApps): Promise<ExternalAccessCheck[]> {
  const out: ExternalAccessCheck[] = [];
  for (const [prefix, name] of Object.entries(route.externalAccess ?? {})) {
    const uri = accessUri(route.hostname, prefix);
    const listed = have.external[prefix];
    const app = listed === undefined ? undefined : await ctx.cloudflare.getAccessApp(ctx.config.accountId, listed.id);
    if (app === undefined || !appCovers(app, uri)) {
      out.push({ prefix, name, uri, app, problem: `Access app ${name} must exist and cover ${uri} (externalAccess for ${route.name}).`, fix: "frosty doesn't change that app. Fix it in the Cloudflare dashboard, or take the path out of externalAccess." });
      continue;
    }
    const bad = externalPolicyProblems(app);
    if (bad.length > 0) {
      out.push({ prefix, name, uri, app, problem: `Access app ${name} doesn't only let identified people in: ${bad.join("; ")}.`, fix: "frosty doesn't change that app. Fix its policies in the Cloudflare dashboard, or take the path out of externalAccess." });
      continue;
    }
    out.push({ prefix, name, uri, app });
  }
  return out;
}

// What's wrong with an external app's policies for guarding a protected path: frosty doesn't own
// it, but it must still only let identified people in (allow, no everyone, IP ranges or tokens).
export function externalPolicyProblems(app: CfAccessApp): string[] {
  const problems: string[] = [];
  const policies = app.policies ?? [];
  if (policies.length === 0) {
    problems.push(`${app.name} has no policies`);
  }
  for (const p of policies) {
    if (p.decision !== "allow") {
      problems.push(`${app.name} policy ${p.name ?? p.id} decides ${p.decision ?? "?"}`);
    }
    for (const rule of p.include ?? []) {
      const kind = Object.keys(rule).join("/");
      if (!["email", "email_domain", "github-organization", "group", "gsuite", "okta", "azureAD", "saml", "oidc"].includes(kind)) {
        problems.push(`${app.name} policy ${p.name ?? p.id} includes a ${kind} rule`);
      }
    }
  }
  return problems;
}

// "email: 2, github-organization: 1": what an external app lets in, for verify and plan.
export function describeIncludes(app: CfAccessApp): string {
  const counts = new Map<string, number>();
  for (const p of app.policies ?? []) {
    for (const rule of p.include ?? []) {
      const kind = Object.keys(rule).join("/");
      counts.set(kind, (counts.get(kind) ?? 0) + 1);
    }
  }
  return [...counts].map(([k, n]) => `${k}: ${n}`).join(", ") || "nobody";
}

// An app covers a URI if one of its destinations is that URI or a path prefix of it, or ends in a
// path wildcard ("host/api*") that the URI starts with. Host wildcards ("*.example.net") never count.
export function appCovers(app: CfAccessApp, uri: string): boolean {
  return appUris(app).some((u) => {
    if (u.startsWith("*")) {
      return false;
    }
    if (u.endsWith("*") && u.includes("/")) {
      return uri.startsWith(u.slice(0, -1));
    }
    return uri === u || uri.startsWith(`${u}/`);
  });
}

export function appMatches(app: CfAccessApp, uris: string[], policyIds: string[]): boolean {
  const same = (a: string[], b: string[]): boolean => a.length === b.length && [...a].sort().every((x, i) => x === [...b].sort()[i]);
  return app.type === "self_hosted" && same(appUris(app), uris) && same((app.policies ?? []).map((p) => p.id), policyIds);
}

// Step 8: the token goes over SSH on stdin into a root-only file. systemd hands it to
// cloudflared as a credential, so it is never on a command line or in an environment.
export async function installConnector(ctx: Context, target: SshTarget, tunnelId: string): Promise<string> {
  const token = await ctx.cloudflare.getTunnelToken(ctx.config.accountId, tunnelId);
  ctx.io.out("Installing the tunnel token on the box (root-only file, sent over SSH on stdin).");
  await runOrFail(
    ctx.ssh,
    target,
    "sudo install -d -m 0700 -o root -g root /etc/cloudflared && sudo sh -c 'umask 077; cat > /etc/cloudflared/token.new && mv /etc/cloudflared/token.new /etc/cloudflared/token'",
    "Writing the tunnel token",
    { stdin: token },
  );
  await runOrFail(ctx.ssh, target, "sudo systemctl daemon-reload && sudo systemctl enable cloudflared.service && sudo systemctl restart cloudflared.service", "Starting cloudflared");
  return token;
}

// Step 9: a proxied CNAME to the tunnel. Never an A record with the box's IP.
export async function ensureDns(ctx: Context, box: string, tunnelId: string, edge: Edge): Promise<CfDnsRecord> {
  const { cloudflare, config, io } = ctx;
  const hostname = sshHostname(ctx, box);
  if (edge.foreignDns.length > 0) {
    throw new FrostyError(
      `${hostname} already has a DNS record that frosty did not create (${edge.foreignDns.map((r) => r.type).join(", ")}).`,
      "Delete it in the Cloudflare dashboard if it is not needed, or pick another box name. frosty never touches what it did not create.",
    );
  }
  const content = `${tunnelId}.cfargotunnel.com`;
  const good = edge.dns.find((r) => r.type === "CNAME" && r.content === content && r.proxied === true);
  for (const stale of edge.dns.filter((r) => r !== good)) {
    io.out(`Removing stale DNS record ${stale.type} ${stale.name}.`);
    await cloudflare.deleteDnsRecord(config.zoneId, stale);
  }
  if (good !== undefined) {
    return good;
  }
  io.out(`Creating DNS record ${hostname}: proxied CNAME to the tunnel.`);
  return cloudflare.createDnsRecord(config.zoneId, { type: "CNAME", name: hostname, content, proxied: true, comment: dnsComment(box) });
}

// Step 10: a reusable allow policy for the configured emails, and a self-hosted app for the
// SSH hostname that uses it.
export async function ensureAccess(ctx: Context, box: string, edge: Edge): Promise<{ app: CfAccessApp; policy: CfAccessPolicy }> {
  const { cloudflare, config, io } = ctx;
  let policy = edge.policy;
  // A policy with frosty's name is reused only if it is still frosty's kind: allow, emails only.
  if (policy !== undefined && (!isOurEmailPolicy(policy) || !sameEmails(policy.include.map((r) => r.email?.email ?? ""), config.accessEmails))) {
    throw new FrostyError(
      `Access policy ${policy.name} is not an allow policy for exactly ${config.accessEmails.join(", ")}, so frosty will not attach it.`,
      "Delete it in the Cloudflare dashboard (Access, Policies), then run the command again with --resume. frosty creates a fresh one.",
    );
  }
  if (policy === undefined) {
    io.out(`Creating Access policy ${edgeName(box)}: allow ${config.accessEmails.join(", ")}.`);
    policy = await cloudflare.createAccessPolicy(config.accountId, {
      name: edgeName(box),
      decision: "allow",
      include: config.accessEmails.map((email) => ({ email: { email } })),
    });
  }
  let app = edge.app;
  if (app === undefined) {
    io.out(`Creating Access application ${edgeName(box)} for ${sshHostname(ctx, box)}.`);
    app = await cloudflare.createAccessApp(config.accountId, {
      name: edgeName(box),
      type: "self_hosted",
      domain: sshHostname(ctx, box),
      session_duration: config.sshSessionDuration ?? config.accessSessionDuration,
      app_launcher_visible: false,
      policies: [{ id: policy.id, precedence: 1 }],
    });
  }
  return { app, policy };
}

// Step 11: email when the tunnel's health changes.
export async function ensureAlert(ctx: Context, box: string, tunnelId: string, edge: Edge): Promise<void> {
  if (edge.alert !== undefined) {
    return;
  }
  ctx.io.out(`Creating notification ${edgeName(box)}: email ${ctx.config.alertEmail} when the tunnel's health changes.`);
  await ctx.cloudflare.createNotificationPolicy(ctx.config.accountId, {
    name: edgeName(box),
    description: `stayfrosty: tunnel health for box ${box}`,
    alert_type: "tunnel_health_event",
    enabled: true,
    mechanisms: { email: [{ id: ctx.config.alertEmail }] },
    filters: { tunnel_id: [tunnelId] },
  });
}

// Step 12.
export async function waitForHealthyTunnel(ctx: Context, tunnelId: string, timeoutMs = 3 * 60_000): Promise<void> {
  const deadline = ctx.now() + timeoutMs;
  for (;;) {
    const tunnel = await ctx.cloudflare.getTunnel(ctx.config.accountId, tunnelId);
    if (tunnel.status === "healthy") {
      return;
    }
    if (ctx.now() >= deadline) {
      throw new FrostyError(
        `The tunnel is still ${tunnel.status} after ${Math.round(timeoutMs / 60_000)} minutes.`,
        "cloudflared on the box may not be running. The window is still open, so look with: ssh to the box's IP, then sudo journalctl -u cloudflared -n 50. Then run frosty new <box> --resume.",
      );
    }
    await ctx.sleep(5000);
  }
}

// For destroy: the alert first, so deleting the box does not email a tunnel-down alert.
export async function removeEdge(ctx: Context, edge: Edge): Promise<void> {
  const { cloudflare, config, io } = ctx;
  if (edge.alert !== undefined) {
    io.out(`Deleting notification ${edge.alert.name}.`);
    await cloudflare.deleteNotificationPolicy(config.accountId, edge.alert);
  }
  if (edge.app !== undefined) {
    io.out(`Deleting Access application ${edge.app.name}.`);
    await cloudflare.deleteAccessApp(config.accountId, edge.app);
  }
  for (const app of edge.routeApps) {
    io.out(`Deleting Access application ${app.name}.`);
    await cloudflare.deleteAccessApp(config.accountId, app);
  }
  // After the apps that use them, before the email policy.
  for (const policy of [...edge.routeTokenPolicies, ...edge.routeEmailPolicies]) {
    io.out(`Deleting Access policy ${policy.name}.`);
    await cloudflare.deleteAccessPolicy(config.accountId, policy);
  }
  if (edge.tokenPolicy !== undefined) {
    io.out(`Deleting Access policy ${edge.tokenPolicy.name}.`);
    await cloudflare.deleteAccessPolicy(config.accountId, edge.tokenPolicy);
  }
  if (edge.policy !== undefined) {
    io.out(`Deleting Access policy ${edge.policy.name}.`);
    await cloudflare.deleteAccessPolicy(config.accountId, edge.policy);
  }
  for (const record of edge.dns) {
    io.out(`Deleting DNS record ${record.type} ${record.name}.`);
    await cloudflare.deleteDnsRecord(config.zoneId, record);
  }
}

export async function removeTunnel(ctx: Context, edge: Edge): Promise<void> {
  if (edge.tunnel !== undefined) {
    ctx.io.out(`Deleting tunnel ${edge.tunnel.name}.`);
    await ctx.cloudflare.deleteTunnel(ctx.config.accountId, edge.tunnel);
  }
}

export function describeEdge(edge: Edge): string[] {
  const lines: string[] = [];
  if (edge.tunnel !== undefined) {
    lines.push(`Cloudflare tunnel ${edge.tunnel.name} (${edge.tunnel.status})`);
  }
  for (const record of edge.dns) {
    lines.push(`Cloudflare DNS record ${record.type} ${record.name}`);
  }
  if (edge.app !== undefined) {
    lines.push(`Cloudflare Access application ${edge.app.name}`);
  }
  for (const app of edge.routeApps) {
    lines.push(`Cloudflare Access application ${app.name}`);
  }
  if (edge.policy !== undefined) {
    lines.push(`Cloudflare Access policy ${edge.policy.name}`);
  }
  if (edge.tokenPolicy !== undefined) {
    lines.push(`Cloudflare Access policy ${edge.tokenPolicy.name}`);
  }
  for (const policy of [...edge.routeTokenPolicies, ...edge.routeEmailPolicies]) {
    lines.push(`Cloudflare Access policy ${policy.name}`);
  }
  if (edge.alert !== undefined) {
    lines.push(`Cloudflare notification ${edge.alert.name}`);
  }
  return lines;
}

// A lookup before the record is live gets "no such host", and resolvers (macOS's included)
// cache that for the zone's negative TTL, 30 minutes on Cloudflare. So nothing on the laptop
// looks the name up until the zone's own nameservers answer for it.
export async function waitForDns(ctx: Context, hostname: string): Promise<void> {
  const deadline = ctx.now() + 2 * 60_000;
  while (!(await ctx.authoritativeResolves(hostname, ctx.config.domain))) {
    if (ctx.now() >= deadline) {
      throw new FrostyError(`Cloudflare's nameservers still do not answer for ${hostname} after 2 minutes.`, "Run the command again with --resume.");
    }
    await ctx.sleep(3000);
  }
  const systemDeadline = ctx.now() + 60_000;
  while (!(await ctx.systemResolves(hostname))) {
    if (ctx.now() >= systemDeadline) {
      throw new FrostyError(
        `${hostname} is live, but this laptop still cannot resolve it: an earlier "no such host" answer is cached. The window is still open.`,
        "Flush the cache (macOS: sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder), or wait up to 30 minutes. Then run: frosty new <box> --resume",
      );
    }
    await ctx.sleep(5000);
  }
}

export function sameEmails(a: string[], b: string[]): boolean {
  const norm = (list: string[]): string => [...new Set(list.map((e) => e.toLowerCase()))].sort().join(",");
  return norm(a) === norm(b);
}
