import { ApiError, FrostyError } from "./errors.ts";
import { logDone, summarize, type ChangeLog } from "./changelog.ts";
import { realSleep, sendJson, withQuery, type Fetch, type Sleep } from "./http.ts";
import { redact, registerSecret } from "./redact.ts";
import { accessUri, boxIngress, bypassUris, frostyProtected, inZones, isRouteName, protectedUris, publicAppName, routeAppName, routeEmailPolicyName, routeTokenPolicyName, validateRouteHostnames, validateRoutes, type IngressRule, type Route } from "./routes.ts";

export const CLOUDFLARE_BASE_URL = "https://api.cloudflare.com/client/v4";

// Names of everything frosty creates in Cloudflare start with this.
export const NAME_PREFIX = "stayfrosty-";
// And its DNS records carry this comment.
export const DNS_COMMENT_PREFIX = "stayfrosty box ";

// The token frosty uses can change any tunnel or Access app in the account. These guards keep
// it to frosty's own: every create, change and delete checks the name on the object itself.
function ours(kind: string, name: string | undefined): void {
  if (name === undefined || !name.startsWith(NAME_PREFIX) || name.length === NAME_PREFIX.length) {
    throw new FrostyError(`frosty refused to change the ${kind} "${name ?? "?"}": it only touches names starting with ${NAME_PREFIX}.`, "This is a bug in frosty. Please report it.");
  }
}

function emailOnly(rules: CfAccessRule[] | undefined): boolean {
  return (rules ?? []).length > 0 && (rules ?? []).every((r) => Object.keys(r).length === 1 && typeof r.email?.email === "string");
}

// The one bypass policy frosty makes, for public paths under a protected prefix (routes.ts). It may
// only ever be attached to a stayfrosty-<box>:<route>:public app.
export const BYPASS_POLICY_NAME = "stayfrosty-bypass";

export function isOurBypassPolicy(policy: { name?: string; decision?: string; include?: CfAccessRule[]; require?: CfAccessRule[]; exclude?: CfAccessRule[] }): boolean {
  const include = policy.include ?? [];
  return (
    policy.name === BYPASS_POLICY_NAME &&
    policy.decision === "bypass" &&
    include.length === 1 &&
    Object.keys(include[0] ?? {}).join() === "everyone" &&
    Object.keys(include[0]?.everyone ?? {}).length === 0 &&
    (policy.require ?? []).length === 0 &&
    (policy.exclude ?? []).length === 0
  );
}

// frosty's own kind of policy: its name, allow, only email includes, no require or exclude.
export function isOurEmailPolicy(policy: { name?: string; decision?: string; include?: CfAccessRule[]; require?: CfAccessRule[]; exclude?: CfAccessRule[] }): boolean {
  return (
    policy.name !== undefined &&
    policy.name.startsWith(NAME_PREFIX) &&
    policy.name.length > NAME_PREFIX.length &&
    policy.decision === "allow" &&
    emailOnly(policy.include) &&
    (policy.require ?? []).length === 0 &&
    (policy.exclude ?? []).length === 0
  );
}

const BOX = /^[a-z]([a-z0-9-]{0,28}[a-z0-9])?$/;

// The policy that lets a box's configured Access service tokens into its SSH app, or with a route
// name, into that route's protected app (routeTokenPolicyName). Its name keeps the box first, so ls
// attributes it like a route app.
export function tokenPolicyName(box: string, route?: string): string {
  return route === undefined ? `${NAME_PREFIX}${box}:service-tokens` : routeTokenPolicyName(box, { name: route });
}

// Exactly { service_token: { token_id } }: one key, one key inside, nothing else.
function serviceTokenRule(rule: CfAccessRule): boolean {
  const inner = rule.service_token;
  return Object.keys(rule).length === 1 && inner !== null && typeof inner === "object" && !Array.isArray(inner) && Object.keys(inner).length === 1 && typeof inner.token_id === "string";
}

// frosty's service token policy for one box (or one route of it): its exact name, non_identity,
// only service_token includes (never any_valid_service_token, everyone or emails), no require or exclude.
export function isOurTokenPolicy(policy: { name?: string; decision?: string; include?: CfAccessRule[]; require?: CfAccessRule[]; exclude?: CfAccessRule[] }, box: string, route?: string): boolean {
  const include = policy.include ?? [];
  return (
    BOX.test(box) &&
    (route === undefined || isRouteName(route)) &&
    policy.name === tokenPolicyName(box, route) &&
    policy.decision === "non_identity" &&
    include.length > 0 &&
    include.every(serviceTokenRule) &&
    (policy.require ?? []).length === 0 &&
    (policy.exclude ?? []).length === 0
  );
}

// The token ids a policy's rules name.
export function serviceTokenIds(rules: CfAccessRule[] | undefined): string[] {
  return (rules ?? []).flatMap((r) => (typeof r.service_token?.token_id === "string" ? [r.service_token.token_id] : []));
}

const SERVICE_TOKEN_ID = /^[0-9a-f-]{36}$/;

// The box a frosty name belongs to, or a refusal.
function boxOf(kind: string, name: string | undefined): string {
  ours(kind, name);
  const box = (name as string).slice(NAME_PREFIX.length);
  if (!BOX.test(box)) {
    throw new FrostyError(`frosty refused to change the ${kind} "${name ?? "?"}": "${box}" is not a box name.`, "This is a bug in frosty. Please report it.");
  }
  return box;
}

// ssh-<box>.<some domain>, never a wildcard or the apex.
function isSshHostname(hostname: string | undefined, box: string): boolean {
  return hostname !== undefined && hostname.startsWith(`ssh-${box}.`) && /^ssh-[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(hostname);
}

// What a change log keeps of an object before it is changed.
function pick(o: { id: string; name: string }): { id: string; name: string } {
  return { id: o.id, name: o.name };
}

interface Envelope<T> {
  success: boolean;
  errors?: { code: number; message: string }[];
  result: T;
  result_info?: { page?: number; per_page?: number; total_pages?: number; count?: number; total_count?: number; cursor?: string };
}

export interface CfZone {
  id: string;
  name: string;
  status: string;
  account: { id: string; name: string };
}

export interface CfTunnel {
  id: string;
  name: string;
  status: string;
  created_at: string;
  deleted_at: string | null;
  config_src?: string;
  connections?: { colo_name?: string; client_version?: string; is_pending_reconnect?: boolean }[];
}

export interface CfIngressRule {
  hostname?: string;
  path?: string;
  service: string;
  originRequest?: Record<string, unknown>;
}

// What putTunnelIngress builds the ingress from. It generates the rules itself, so no caller can
// hand it a rule frosty doesn't make.
export interface IngressSpec {
  sshHostname: string;
  teamName: string;
  appZones: string[];
  routes: { route: Route; auds: Record<string, string[]> }[];
}

export interface CfAccessRule {
  email?: { email: string };
  everyone?: Record<string, never>;
  service_token?: { token_id: string };
  [other: string]: unknown;
}

export interface CfAccessPolicy {
  id: string;
  name: string;
  decision: string;
  include: CfAccessRule[];
  exclude?: CfAccessRule[];
  require?: CfAccessRule[];
}

export interface CfAccessApp {
  id: string;
  name: string;
  aud?: string;
  domain?: string;
  destinations?: { type?: string; uri?: string }[];
  self_hosted_domains?: string[];
  type: string;
  session_duration?: string;
  // Login methods (identity provider ids) the app offers; empty or missing means every one of the team.
  allowed_idps?: string[];
  policies?: { id: string; name?: string; decision?: string; precedence?: number; include?: CfAccessRule[]; require?: CfAccessRule[]; exclude?: CfAccessRule[] }[];
}

// An Access group (reusable rule set). Policies reference one as { group: { id } }.
export interface CfAccessGroup {
  id: string;
  name: string;
  include?: CfAccessRule[];
  require?: CfAccessRule[];
  exclude?: CfAccessRule[];
}

// Fields of a live Access app that a PUT doesn't carry. Anything else the app has set (an IdP
// list, cookie settings, CORS, deny pages, tags...) the PUT would reset, so putSshAppPolicies
// refuses it. Only empty values (and Cloudflare's own defaults below) count as unset.
const APP_FIELDS_KEPT = new Set(["id", "uid", "aud", "created_at", "updated_at", "name", "type", "domain", "session_duration", "policies", "app_launcher_visible", "self_hosted_domains", "destinations"]);
// Every frosty-made Access app reads back with these two set (checked on a real account, 2026-11): they
// are Cloudflare's defaults for a new app, so a PUT that leaves them out changes nothing.
const APP_DEFAULTS: Record<string, unknown[]> = { http_only_cookie_attribute: [true], eager_redirect_cookie_setting: [true] };

function isEmptyValue(value: unknown): boolean {
  if (value === undefined || value === null || value === false || value === "" || value === 0) {
    return true;
  }
  if (Array.isArray(value)) {
    return value.length === 0;
  }
  if (typeof value === "object") {
    return Object.values(value as Record<string, unknown>).every(isEmptyValue);
  }
  return false;
}

// The live app's fields that a PUT of frosty's whitelist body would reset. Empty when the app
// has only what frosty sets.
export function appFieldsFrostyWouldReset(app: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(app)) {
    if (APP_FIELDS_KEPT.has(key)) {
      continue;
    }
    if (isEmptyValue(value) || (APP_DEFAULTS[key] ?? []).includes(value)) {
      continue;
    }
    out.push(key);
  }
  const domain = app["domain"];
  if (app["app_launcher_visible"] === true) {
    out.push("app_launcher_visible");
  }
  const hosts = app["self_hosted_domains"];
  if (Array.isArray(hosts) && hosts.some((h) => h !== domain)) {
    out.push("self_hosted_domains");
  }
  const dests = app["destinations"];
  if (Array.isArray(dests) && dests.some((d: unknown) => {
    const dest = (d ?? {}) as Record<string, unknown>;
    return dest["uri"] !== domain || (dest["type"] !== undefined && dest["type"] !== "public") || Object.keys(dest).some((k) => k !== "uri" && k !== "type");
  })) {
    out.push("destinations");
  }
  return out;
}

// An Access service token, as the list returns it. frosty only ever reads these.
export interface CfServiceToken {
  id: string;
  name: string;
  client_id?: string;
  expires_at?: string;
  duration?: string;
}

export interface CfNotificationPolicy {
  id: string;
  name: string;
  alert_type: string;
  enabled: boolean;
  filters?: Record<string, string[]>;
  mechanisms?: Record<string, { id: string }[]>;
}

export interface CfDnsRecord {
  id: string;
  type: string;
  name: string;
  content: string;
  proxied?: boolean;
  comment?: string | null;
}

export interface CfTokenStatus {
  id: string;
  status: string;
  expires_on?: string;
}

const AUTH_HINT =
  "CLOUDFLARE_API_TOKEN was rejected. Check that it is the whole token, that it is active, and that any IP filtering on it allows this network. Run: frosty init";

export class Cloudflare {
  private readonly token: string;
  private readonly fetchImpl: Fetch;
  private readonly sleep: Sleep;
  private readonly baseUrl: string;

  private readonly changeLog: ChangeLog | undefined;
  // Set for a dry run: every write throws before anything is sent.
  private writesRefused = false;

  constructor(opts: { token: string; fetch?: Fetch; sleep?: Sleep; baseUrl?: string; changeLog?: ChangeLog | undefined }) {
    this.token = opts.token;
    this.changeLog = opts.changeLog;
    this.fetchImpl = opts.fetch ?? globalThis.fetch;
    this.sleep = opts.sleep ?? realSleep;
    this.baseUrl = opts.baseUrl ?? CLOUDFLARE_BASE_URL;
  }

  // From now on this client sends no writes: a dry run's guarantee, whatever the code above it does.
  refuseWrites(): void {
    this.writesRefused = true;
  }

  // Private, so every write goes through a method below and its guard.
  private async envelope<T>(method: string, path: string, body?: unknown, before?: unknown): Promise<Envelope<T>> {
    const write = method !== "GET";
    if (write && this.writesRefused) {
      // A plain Error: reportError calls it a bug in frosty, which it is.
      throw new Error(`A dry run tried to send cloudflare ${method} ${path}. Nothing was sent.`);
    }
    if (write) {
      this.changeLog?.({ phase: "intent", action: `cloudflare ${method}`, target: path, before, request: body });
    }
    const response = await sendJson({
      api: "cloudflare",
      fetch: this.fetchImpl,
      sleep: this.sleep,
      url: `${this.baseUrl}${path}`,
      method,
      token: this.token,
      body,
    });
    const env = response.body as Envelope<T> | undefined;
    if (write) {
      logDone(this.changeLog, { phase: "done", action: `cloudflare ${method}`, target: path, before, result: summarize(response.status, env?.result) });
    }
    if (response.status >= 200 && response.status < 300 && env?.success === true) {
      return env;
    }
    const first = env?.errors?.[0];
    const message = env?.errors !== undefined && env.errors.length > 0 ? env.errors.map((e) => `${e.code} ${e.message}`).join("; ") : "no error message in the response";
    let hint: string | undefined;
    if (response.status === 401) {
      hint = AUTH_HINT;
    } else if (response.status === 403) {
      hint = "The Cloudflare token is missing a permission for this call. Compare it with the list printed by: frosty init";
    }
    throw new ApiError({
      api: "cloudflare",
      status: response.status,
      code: first === undefined ? undefined : String(first.code),
      message: redact(message),
      method,
      path,
      hint,
    });
  }

  private async request<T>(method: string, path: string, body?: unknown, before?: unknown): Promise<T> {
    const env = await this.envelope<T>(method, path, body, before);
    return env.result;
  }

  // Page-number pagination, following result_info.total_pages; also handles cursor-paginated lists.
  private async listAll<T>(path: string, query: Record<string, string | number | boolean | undefined> = {}, perPage = 50): Promise<T[]> {
    const items: T[] = [];
    let page = 1;
    let cursor: string | undefined;
    for (;;) {
      const q: Record<string, string | number | boolean | undefined> = { ...query, per_page: perPage };
      if (cursor !== undefined) {
        q["cursor"] = cursor;
      } else {
        q["page"] = page;
      }
      const env = await this.envelope<T[]>("GET", withQuery(path, q));
      const batch = Array.isArray(env.result) ? env.result : [];
      items.push(...batch);
      const info = env.result_info;
      if (info?.cursor !== undefined && info.cursor !== "" && batch.length > 0) {
        cursor = info.cursor;
        continue;
      }
      const totalPages = info?.total_pages;
      if (typeof totalPages === "number" && page < totalPages && batch.length > 0) {
        page += 1;
        continue;
      }
      return items;
    }
  }

  // User-owned and account-owned tokens are verified at different paths. Newer tokens say
  // which they are by prefix (cfut_ user, cfat_ account); older ones get the user path first.
  async verifyToken(accountId?: string): Promise<CfTokenStatus> {
    const accountPath = accountId === undefined ? undefined : `/accounts/${encodeURIComponent(accountId)}/tokens/verify`;
    if (this.token.startsWith("cfat_")) {
      if (accountPath === undefined) {
        throw new FrostyError("This is an account-owned Cloudflare token, and verifying it needs the account ID.", "Run: frosty init");
      }
      return this.request<CfTokenStatus>("GET", accountPath);
    }
    if (this.token.startsWith("cfut_")) {
      return this.request<CfTokenStatus>("GET", "/user/tokens/verify");
    }
    try {
      return await this.request<CfTokenStatus>("GET", "/user/tokens/verify");
    } catch (error) {
      if (accountPath === undefined || !(error instanceof ApiError) || (error.status !== 401 && error.status !== 403 && error.status !== 400)) {
        throw error;
      }
      return this.request<CfTokenStatus>("GET", accountPath);
    }
  }

  async findZone(domain: string): Promise<CfZone | undefined> {
    const zones = await this.listAll<CfZone>("/zones", { name: domain });
    return zones.find((zone) => zone.name === domain);
  }

  // One page is enough to tell whether the token sees more than one zone.
  async firstZones(): Promise<{ zones: CfZone[]; total: number }> {
    const env = await this.envelope<CfZone[]>("GET", withQuery("/zones", { per_page: 5 }));
    const zones = Array.isArray(env.result) ? env.result : [];
    return { zones, total: env.result_info?.total_count ?? zones.length };
  }

  listTunnels(accountId: string, query: { name?: string; is_deleted?: boolean } = {}): Promise<CfTunnel[]> {
    return this.listAll<CfTunnel>(`/accounts/${encodeURIComponent(accountId)}/cfd_tunnel`, query);
  }

  listAccessApps(accountId: string): Promise<CfAccessApp[]> {
    return this.listAll<CfAccessApp>(`/accounts/${encodeURIComponent(accountId)}/access/apps`);
  }

  async listNotificationPolicies(accountId: string): Promise<CfNotificationPolicy[]> {
    const env = await this.envelope<CfNotificationPolicy[]>("GET", `/accounts/${encodeURIComponent(accountId)}/alerting/v3/policies`);
    if ((env.result_info?.total_pages ?? 1) > 1) {
      throw new FrostyError("The account has more notification policies than one page, and frosty reads only one.", "This is a bug in frosty. Please report it.");
    }
    return Array.isArray(env.result) ? env.result : [];
  }

  listDnsRecords(zoneId: string, query: Record<string, string | number | undefined> = {}): Promise<CfDnsRecord[]> {
    return this.listAll<CfDnsRecord>(`/zones/${encodeURIComponent(zoneId)}/dns_records`, query, 100);
  }

  // Tunnels.

  async createTunnel(accountId: string, name: string): Promise<CfTunnel> {
    ours("tunnel", name);
    return this.request<CfTunnel>("POST", `${acct(accountId)}/cfd_tunnel`, { name, config_src: "cloudflare" });
  }

  getTunnel(accountId: string, tunnelId: string): Promise<CfTunnel> {
    return this.request<CfTunnel>("GET", `${acct(accountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}`);
  }

  // The token is registered for redaction before anything else can see it.
  async getTunnelToken(accountId: string, tunnelId: string): Promise<string> {
    const token = await this.request<string>("GET", `${acct(accountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}/token`);
    registerSecret(token);
    return token;
  }

  // Only frosty's own shape: its box's SSH hostname to the box's sshd, then each validated route's
  // generated rules (routes.ts), then a 404 catch-all. The rules are built here from the spec.
  async putTunnelIngress(accountId: string, tunnel: { id: string; name: string }, spec: IngressSpec): Promise<IngressRule[]> {
    const live = await this.getTunnel(accountId, tunnel.id);
    const box = boxOf("tunnel", live.name);
    const refuse = (why: string): never => {
      throw new FrostyError(`frosty refused to set ingress on tunnel ${live.name}: ${why}.`, "This is a bug in frosty. Please report it.");
    };
    if (!isSshHostname(spec.sshHostname, box)) {
      refuse(`${spec.sshHostname} is not ssh-${box}.<domain>`);
    }
    const domain = spec.sshHostname.slice(`ssh-${box}.`.length);
    const routes = spec.routes.map((r) => r.route);
    const problems = [...validateRoutes(box, routes, { domain, appZones: spec.appZones, accessTeam: spec.teamName }), ...validateRouteHostnames({ [box]: routes })];
    if (problems.length > 0 || spec.appZones.some((z) => inZones(z, [domain]))) {
      refuse(problems.join("; ") || "appZones includes the frosty domain");
    }
    for (const { route, auds } of spec.routes) {
      for (const prefix of route.protected) {
        const tags = auds[prefix] ?? [];
        if (tags.length === 0 || tags.some((t) => !/^[0-9a-f]{64}$/.test(t))) {
          refuse(`protected ${route.hostname}${prefix} has no Access audience to check`);
        }
      }
    }
    const ingress = boxIngress(spec.sshHostname, spec.routes.map(({ route, auds }) => ({ route, audFor: (p: string) => auds[p] ?? [] })), spec.teamName);
    await this.request<unknown>("PUT", `${acct(accountId)}/cfd_tunnel/${encodeURIComponent(live.id)}/configurations`, { config: { ingress } }, pick(live));
    return ingress;
  }

  async getTunnelIngress(accountId: string, tunnelId: string): Promise<CfIngressRule[]> {
    const result = await this.request<{ config?: { ingress?: CfIngressRule[] } }>("GET", `${acct(accountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}/configurations`);
    return result.config?.ingress ?? [];
  }

  async deleteTunnel(accountId: string, tunnel: { id: string; name: string }): Promise<void> {
    const live = await this.getTunnel(accountId, tunnel.id);
    ours("tunnel", live.name);
    const tunnelId = live.id;
    // A tunnel with live connections cannot be deleted; drop them first.
    await this.request<unknown>("DELETE", `${acct(accountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}/connections`, undefined, pick(live));
    await this.request<unknown>("DELETE", `${acct(accountId)}/cfd_tunnel/${encodeURIComponent(tunnelId)}`, undefined, pick(live));
  }

  // DNS.

  async createDnsRecord(zoneId: string, record: { type: string; name: string; content: string; proxied: boolean; comment: string }): Promise<CfDnsRecord> {
    const box = record.comment.startsWith(DNS_COMMENT_PREFIX) ? record.comment.slice(DNS_COMMENT_PREFIX.length) : "";
    if (
      !BOX.test(box) ||
      record.type !== "CNAME" ||
      !record.proxied ||
      !isSshHostname(record.name, box) ||
      !/^[0-9a-f-]{36}\.cfargotunnel\.com$/.test(record.content)
    ) {
      throw new FrostyError(`frosty refused to create DNS record ${record.name}: it only creates proxied CNAMEs commented "${DNS_COMMENT_PREFIX}...".`, "This is a bug in frosty. Please report it.");
    }
    return this.request<CfDnsRecord>("POST", `/zones/${encodeURIComponent(zoneId)}/dns_records`, { ...record, ttl: 1 });
  }

  async deleteDnsRecord(zoneId: string, record: { id: string; name: string; comment?: string | null }): Promise<void> {
    const live = await this.request<CfDnsRecord>("GET", `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(record.id)}`);
    if (live.comment?.startsWith(DNS_COMMENT_PREFIX) !== true) {
      throw new FrostyError(`frosty refused to delete DNS record ${live.name}: it is not commented "${DNS_COMMENT_PREFIX}...".`, "This is a bug in frosty. Please report it.");
    }
    await this.request<unknown>("DELETE", `/zones/${encodeURIComponent(zoneId)}/dns_records/${encodeURIComponent(live.id)}`, undefined, live);
  }

  // Access.

  listAccessPolicies(accountId: string): Promise<CfAccessPolicy[]> {
    return this.listAll<CfAccessPolicy>(`${acct(accountId)}/access/policies`);
  }

  // Read-only: frosty never creates, rotates or deletes service tokens. Without the token permission
  // "Access: Service Tokens Read", Cloudflare answers with an empty list, not an error.
  listServiceTokens(accountId: string): Promise<CfServiceToken[]> {
    return this.listAll<CfServiceToken>(`${acct(accountId)}/access/service_tokens`);
  }

  // Read-only, for the one-token-one-box check. Needs "Access: Organizations, Identity Providers,
  // and Groups Read".
  listAccessGroups(accountId: string): Promise<CfAccessGroup[]> {
    return this.listAll<CfAccessGroup>(`${acct(accountId)}/access/groups`);
  }

  // The box's service token policy (tokenPolicyName), or with a route name that route's:
  // non_identity, one service_token include per id, nothing else. The body is built here from the
  // ids. With policyId it replaces that policy, re-read first and checked to carry the same name.
  async putTokenPolicy(accountId: string, box: string, tokenIds: string[], policyId?: string, route?: string): Promise<CfAccessPolicy> {
    const name = tokenPolicyName(box, route);
    const refuse = (why: string): never => {
      throw new FrostyError(`frosty refused to write Access policy ${name}: ${why}.`, "This is a bug in frosty. Please report it.");
    };
    if (boxOf("Access policy", `${NAME_PREFIX}${box}`) !== box) {
      refuse("bad box name");
    }
    const ids = [...new Set(tokenIds)].sort();
    if (ids.length === 0 || ids.length !== tokenIds.length || ids.some((id) => !SERVICE_TOKEN_ID.test(id))) {
      refuse("it needs one or more distinct service token ids");
    }
    const body = { name, decision: "non_identity", include: ids.map((id) => ({ service_token: { token_id: id } })) };
    if (!isOurTokenPolicy(body, box, route)) {
      refuse("wrong shape");
    }
    if (policyId === undefined) {
      return this.request<CfAccessPolicy>("POST", `${acct(accountId)}/access/policies`, body);
    }
    const live = await this.getAccessPolicy(accountId, policyId);
    if (live.name !== name) {
      refuse(`policy ${policyId} is named ${live.name}`);
    }
    return this.request<CfAccessPolicy>("PUT", `${acct(accountId)}/access/policies/${encodeURIComponent(live.id)}`, body, live);
  }

  // A route's own email policy (routeEmailPolicyName): allow, one email include per address, nothing
  // else. The body is built here from the route's emails. With policyId it replaces that policy,
  // re-read first and checked to carry the same name.
  async putRouteEmailPolicy(accountId: string, box: string, route: Route, policyId?: string): Promise<CfAccessPolicy> {
    const name = routeEmailPolicyName(box, route);
    const refuse = (why: string): never => {
      throw new FrostyError(`frosty refused to write Access policy ${name}: ${why}.`, "This is a bug in frosty. Please report it.");
    };
    if (boxOf("Access policy", `${NAME_PREFIX}${box}`) !== box || !isRouteName(route.name)) {
      refuse("bad box or route name");
    }
    const emails = route.emails ?? [];
    const problems = validateRoutes(box, [route], { domain: "checked-elsewhere.invalid", appZones: [route.hostname], accessTeam: "checked-elsewhere" }).filter((p) => p.includes(".emails"));
    if (emails.length === 0 || problems.length > 0) {
      refuse(problems.join("; ") || "the route has no emails");
    }
    const body = { name, decision: "allow", include: emails.map((email) => ({ email: { email } })) };
    if (!isOurEmailPolicy(body)) {
      refuse("wrong shape");
    }
    if (policyId === undefined) {
      return this.request<CfAccessPolicy>("POST", `${acct(accountId)}/access/policies`, body);
    }
    const live = await this.getAccessPolicy(accountId, policyId);
    if (live.name !== name) {
      refuse(`policy ${policyId} is named ${live.name}`);
    }
    return this.request<CfAccessPolicy>("PUT", `${acct(accountId)}/access/policies/${encodeURIComponent(live.id)}`, body, live);
  }

  async createAccessPolicy(accountId: string, policy: { name: string; decision: string; include: CfAccessRule[]; session_duration?: string }): Promise<CfAccessPolicy> {
    // Only "allow these emails": never bypass, everyone, groups, IdP orgs, IP ranges or service tokens.
    if (!isOurEmailPolicy(policy) || Object.keys(policy).some((k) => !["name", "decision", "include", "session_duration"].includes(k))) {
      throw new FrostyError(`frosty refused to create Access policy ${policy.name}: it only creates allow policies of plain email rules.`, "This is a bug in frosty. Please report it.");
    }
    return this.request<CfAccessPolicy>("POST", `${acct(accountId)}/access/policies`, policy);
  }

  // The single bypass policy (BYPASS_POLICY_NAME): decision bypass, include everyone, nothing else.
  async createBypassPolicy(accountId: string): Promise<CfAccessPolicy> {
    const policy = { name: BYPASS_POLICY_NAME, decision: "bypass", include: [{ everyone: {} }] };
    if (!isOurBypassPolicy(policy)) {
      throw new FrostyError("frosty refused to create its bypass policy: wrong shape.", "This is a bug in frosty. Please report it.");
    }
    return this.request<CfAccessPolicy>("POST", `${acct(accountId)}/access/policies`, policy);
  }

  getAccessPolicy(accountId: string, policyId: string): Promise<CfAccessPolicy> {
    return this.request<CfAccessPolicy>("GET", `${acct(accountId)}/access/policies/${encodeURIComponent(policyId)}`);
  }

  async deleteAccessPolicy(accountId: string, policy: { id: string; name: string }): Promise<void> {
    const live = await this.getAccessPolicy(accountId, policy.id);
    ours("Access policy", live.name);
    await this.request<unknown>("DELETE", `${acct(accountId)}/access/policies/${encodeURIComponent(live.id)}`, undefined, live);
  }

  getAccessApp(accountId: string, appId: string): Promise<CfAccessApp> {
    return this.request<CfAccessApp>("GET", `${acct(accountId)}/access/apps/${encodeURIComponent(appId)}`);
  }

  // Only a self-hosted app for exactly its box's SSH hostname, with only frosty's own email
  // policies, each re-read and checked. Nothing else in the body: no inline policies, no
  // wildcard, no extra domains or destinations.
  async createAccessApp(
    accountId: string,
    app: { name: string; type: string; domain: string; session_duration: string; app_launcher_visible: boolean; policies: { id: string; precedence: number }[] },
  ): Promise<CfAccessApp> {
    const box = boxOf("Access application", app.name);
    const keysOk = Object.keys(app).sort().join() === "app_launcher_visible,domain,name,policies,session_duration,type";
    const policiesOk = app.policies.length > 0 && app.policies.every((p) => Object.keys(p).sort().join() === "id,precedence" && typeof p.id === "string");
    if (!keysOk || app.type !== "self_hosted" || !isSshHostname(app.domain, box) || !policiesOk || !/^\d+(m|h)$/.test(app.session_duration)) {
      throw new FrostyError(`frosty refused to create Access application ${app.name}: it only creates a self-hosted app for ssh-${box}.<domain> with frosty's policies.`, "This is a bug in frosty. Please report it.");
    }
    for (const ref of app.policies) {
      const live = await this.getAccessPolicy(accountId, ref.id);
      if (!isOurEmailPolicy(live)) {
        throw new FrostyError(`frosty refused to attach Access policy ${live.name} to ${app.name}: it is not one of frosty's allow-by-email policies.`, "Delete that policy in the Cloudflare dashboard if frosty did not make it, then run the command again.");
      }
    }
    return this.request<CfAccessApp>("POST", `${acct(accountId)}/access/apps`, app);
  }

  // Sets the policies of a box's SSH app: first its email policy, then optionally its service token
  // policy, each re-read and checked. The live app is re-read too and must be the box's own
  // self-hosted app for ssh-<box>.<domain>. The body is the same whitelist createAccessApp takes.
  // The live session duration is kept (sessionDuration only stands in when the live one is missing or
  // malformed), unless setSessionDuration is given: then that is written. Only frosty route sync gives
  // it, from config.sshSessionDuration; the service token flows never do.
  async putSshAppPolicies(accountId: string, box: string, appId: string, policyIds: string[], sessionDuration: string, setSessionDuration?: string): Promise<CfAccessApp> {
    const name = `${NAME_PREFIX}${box}`;
    const refuse = (why: string): never => {
      throw new FrostyError(`frosty refused to set the policies of Access application ${name}: ${why}.`, "This is a bug in frosty. Please report it.");
    };
    if (boxOf("Access application", name) !== box) {
      refuse("bad box name");
    }
    if (policyIds.length === 0 || policyIds.length > 2 || new Set(policyIds).size !== policyIds.length) {
      refuse("it takes the email policy and at most the service token policy");
    }
    const live = await this.getAccessApp(accountId, appId);
    if (live.name !== name || live.type !== "self_hosted" || !isSshHostname(live.domain, box)) {
      refuse(`app ${appId} is ${live.name} (${live.type}) for ${live.domain ?? "nothing"}, not the self-hosted app for ssh-${box}.<domain>`);
    }
    // The PUT replaces the whole app, so settings made outside frosty would be reset.
    const reset = appFieldsFrostyWouldReset(live as unknown as Record<string, unknown>);
    if (reset.length > 0) {
      throw new FrostyError(
        `frosty refused to set the policies of Access application ${name}: it has ${reset.join(", ")} set, and frosty's update would reset them.`,
        "Clear those settings in the Cloudflare dashboard (Zero Trust, Access, Applications) if you don't need them, then run the command again. frosty only writes its own app shape.",
      );
    }
    for (const [i, id] of policyIds.entries()) {
      const policy = await this.getAccessPolicy(accountId, id);
      if (i === 0 && (!isOurEmailPolicy(policy) || policy.name !== name)) {
        refuse(`policy ${policy.name} is not the box's allow-by-email policy ${name}`);
      }
      if (i === 1 && !isOurTokenPolicy(policy, box)) {
        refuse(`policy ${policy.name} is not the box's service token policy ${tokenPolicyName(box)}`);
      }
    }
    const duration = setSessionDuration !== undefined ? setSessionDuration : live.session_duration !== undefined && /^\d+(m|h)$/.test(live.session_duration) ? live.session_duration : sessionDuration;
    if (!/^\d+(m|h)$/.test(duration)) {
      refuse("no valid session duration");
    }
    const body = {
      name,
      type: "self_hosted",
      domain: live.domain as string,
      session_duration: duration,
      app_launcher_visible: false,
      policies: policyIds.map((id, i) => ({ id, precedence: i + 1 })),
    };
    return this.request<CfAccessApp>("PUT", `${acct(accountId)}/access/apps/${encodeURIComponent(live.id)}`, body, live);
  }

  // A route's Access app (routes.ts). "protected": stayfrosty-<box>:<route> on the route's own
  // protected prefixes, with only frosty's email policies, and last, optionally, the route's own
  // service token policy (routeTokenPolicyName). "public": stayfrosty-<box>:<route>:public
  // on the route's public paths under a protected prefix, with only the bypass policy. The body is
  // built here; with appId it replaces that app (re-read and checked to be frosty's first).
  async putRouteAccessApp(
    accountId: string,
    spec: { box: string; route: Route; kind: "protected" | "public"; appZones: string[]; domain: string; sessionDuration: string; policyIds: string[] },
    appId?: string,
  ): Promise<CfAccessApp> {
    const { box, route, kind } = spec;
    const name = kind === "protected" ? routeAppName(box, route) : publicAppName(box, route);
    const refuse = (why: string): never => {
      throw new FrostyError(`frosty refused to write Access application ${name}: ${why}.`, "This is a bug in frosty. Please report it.");
    };
    if (boxOf("Access application", `${NAME_PREFIX}${box}`) !== box) {
      refuse("bad box name");
    }
    const problems = validateRoutes(box, [route], { domain: spec.domain, appZones: spec.appZones, accessTeam: "checked-elsewhere" });
    if (problems.length > 0 || inZones(route.hostname, [spec.domain]) || route.hostname.startsWith("ssh-")) {
      refuse(problems.join("; ") || `${route.hostname} is not an app hostname`);
    }
    const uris = kind === "protected" ? protectedUris(route) : bypassUris(route);
    if (uris.length === 0 || spec.policyIds.length === 0 || spec.policyIds.length > (kind === "public" ? 1 : 2) || new Set(spec.policyIds).size !== spec.policyIds.length || !/^\d+(m|h)$/.test(spec.sessionDuration)) {
      refuse("nothing to cover, or the wrong number of policies");
    }
    // A protected app's first policy is the route's own email policy when the route lists emails, and
    // the box's otherwise; the second, only for a route that names service tokens, is its token policy.
    const emailPolicy = route.emails === undefined ? `${NAME_PREFIX}${box}` : routeEmailPolicyName(box, route);
    for (const [i, id] of spec.policyIds.entries()) {
      const live = await this.getAccessPolicy(accountId, id);
      const ok =
        kind === "public"
          ? isOurBypassPolicy(live)
          : i === 0
            ? isOurEmailPolicy(live) && live.name === emailPolicy
            : (route.serviceTokens ?? []).length > 0 && isOurTokenPolicy(live, box, route.name);
      if (!ok) {
        refuse(`policy ${live.name} is not ${kind === "public" ? "frosty's bypass policy" : i === 0 ? `the allow-by-email policy ${emailPolicy}` : tokenPolicyName(box, route.name)}`);
      }
    }
    const body = {
      name,
      type: "self_hosted",
      domain: uris[0] as string,
      destinations: uris.map((uri) => ({ type: "public", uri })),
      session_duration: spec.sessionDuration,
      app_launcher_visible: false,
      policies: spec.policyIds.map((id, i) => ({ id, precedence: i + 1 })),
    };
    if (appId === undefined) {
      return this.request<CfAccessApp>("POST", `${acct(accountId)}/access/apps`, body);
    }
    const live = await this.getAccessApp(accountId, appId);
    if (live.name !== name) {
      refuse(`app ${appId} is named ${live.name}`);
    }
    return this.request<CfAccessApp>("PUT", `${acct(accountId)}/access/apps/${encodeURIComponent(live.id)}`, body, live);
  }

  async deleteAccessApp(accountId: string, app: { id: string; name: string }): Promise<void> {
    const live = await this.getAccessApp(accountId, app.id);
    ours("Access application", live.name);
    await this.request<unknown>("DELETE", `${acct(accountId)}/access/apps/${encodeURIComponent(live.id)}`, undefined, live);
  }

  // Notifications.

  // Email only, to one address: no webhooks or other destinations.
  async createNotificationPolicy(
    accountId: string,
    policy: { name: string; description: string; alert_type: string; enabled: boolean; mechanisms: { email: { id: string }[] }; filters: Record<string, string[]> },
  ): Promise<{ id: string }> {
    ours("notification", policy.name);
    const emails = policy.mechanisms.email;
    if (Object.keys(policy.mechanisms).join() !== "email" || emails.length !== 1 || Object.keys(emails[0] ?? {}).join() !== "id" || !/^[^\s@]+@[^\s@]+$/.test(emails[0]?.id ?? "")) {
      throw new FrostyError(`frosty refused to create notification ${policy.name}: it only sends email to one address.`, "This is a bug in frosty. Please report it.");
    }
    return this.request<{ id: string }>("POST", `${acct(accountId)}/alerting/v3/policies`, policy);
  }

  async deleteNotificationPolicy(accountId: string, policy: { id: string; name: string }): Promise<void> {
    const live = await this.request<CfNotificationPolicy>("GET", `${acct(accountId)}/alerting/v3/policies/${encodeURIComponent(policy.id)}`);
    ours("notification", live.name);
    await this.request<unknown>("DELETE", `${acct(accountId)}/alerting/v3/policies/${encodeURIComponent(live.id)}`, undefined, live);
  }

  async countDnsRecords(zoneId: string): Promise<number> {
    const env = await this.envelope<CfDnsRecord[]>("GET", withQuery(`/zones/${encodeURIComponent(zoneId)}/dns_records`, { per_page: 5 }));
    return env.result_info?.total_count ?? (Array.isArray(env.result) ? env.result.length : 0);
  }
}

function acct(accountId: string): string {
  return `/accounts/${encodeURIComponent(accountId)}`;
}
