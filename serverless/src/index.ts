import { denaVerificationRoutes } from './denaVerification';
import { portalDirectoryAliases, portalDirectoryPeople } from './directoryIdentity';
import { authenticatedIdentityData, emailVerified, requireVerifiedEmail, sendVerification, consumeVerification } from './emailVerification';
import { oauthStatisticsStage,recordOauthStatistics,oauthStatistics } from './oauthStatistics';
import {browserSession,revokeBrowserSession} from './browserSessions';
import { portalLoginBrand } from './identityPage';
import { providerEnabled } from './oauthProviders';
import { identityUrl, mountedIdentityPath } from './identityUrls';
import { sharedIdentity } from './portalClients';
import {loginPortal,browserReturn} from './portalClients';
import { runRetention } from './retention';
import { Hono, type Context } from "hono";
import { accountLinkBrowserRoutes } from "./accountLinkBrowser";
import { accountIdentityRoutes, resolveAccountIdentity } from "./accountIdentity";
import { portalSso } from "./portalSso";
import { mcpAuthorization } from "./mcpAuthorization";
import { cors } from "hono/cors";
import type { Env, UserApiTokenRow, UserRow, WebsiteRow, WebsiteSchemaField, WebsiteUserRow } from "./types";
import { buildMetadata } from "./generated/buildMetadata.ts";
import { all, apiTokenById, countWhere, first, normalizeScope, nowIso, parseJson, userByEmail, userById, websiteById, websiteBySlug, websiteUserByEmail, websiteUserById } from "./db";
import { bearerToken, fail, formCredentials, jsonError, readJson } from "./http";
import { hashPassword, randomToken, sha256Hex, signJwt, verifyJwt, verifyPassword } from "./crypto";
import { DEFAULT_MAX_USERS_PER_WEBSITE, MAX_WEBSITES_PER_OWNER, PROFILE_LINK_FIELDS, SYSTEM_SCHEMA_FIELDS, normalizeBranding, normalizeHostList, normalizeOriginList, normalizeSlug, normalizeWebsiteSchema, schemaWithSystemFields, validateIdentityData } from "./normalize";
import { oauthCallback, oauthLogin, portalRequestOrigin } from "./oauth";
import { renderProfilePage, renderProfileQrSvg } from "./profilePage";
import {
  createGoogleCalendarBooking,
  createGoogleCalendarPortalEvent,
  disconnectGoogleCalendar,
  exchangeGoogleCalendarCode,
  fetchGoogleUserProfile,
  googleCalendarScopes,
  googleCalendarStatus,
  listGoogleCalendarEvents,
  publishGoogleCalendarAvailability,
  setGoogleCalendarSyncBusy,
  upsertGoogleCalendarConnection,
  googleCalendarBusy,
} from "./googleCalendar";
import {
  createMicrosoftCalendarPortalEvent,
  disconnectMicrosoftCalendar,
  exchangeMicrosoftCalendarCode,
  fetchMicrosoftUserProfile,
  listMicrosoftCalendarEvents,
  microsoftCalendarScopes,
  microsoftCalendarStatus,
  upsertMicrosoftCalendarConnection,
} from "./microsoftCalendar";

const app = new Hono<{ Bindings: Env }>();
// Retire old user-facing identity entry points; existing OAuth clients and
// registered provider callbacks continue to use their original endpoints.
app.use('*',async(c,next)=>{
 const stage=oauthStatisticsStage(c.req.path,c.req.method),started=Date.now();let completed=false;
 try{await next();completed=true}finally{if(stage){try{await recordOauthStatistics(c.env.DB,stage,completed?c.res.status:500,completed?c.res.headers.get('location'):null,Date.now()-started)}catch{console.warn(JSON.stringify({event:'pidp.oauth.statistics',outcome:'unavailable'}))}}}
});
app.use('*',async(c,next)=>{
  const url=new URL(c.req.url);
  if(c.env.PUBLIC_BASE_URL
    && ['id.codecollective.us','id.orgportal.cc'].includes(url.hostname) && !c.req.header('x-forwarded-host')
    && ['GET','HEAD'].includes(c.req.method)
    && ['/','/profile','/app/login','/app/login/','/auth/google/login','/auth/github/login','/auth/sso/authorize'].includes(url.pathname)) {
    const destination=url.searchParams.get('next');
    let returnUrl:URL|null=null;
    try{returnUrl=destination ? new URL(destination,url.origin) : null;}catch{return c.json({error:'invalid_return'},400);}
    if(returnUrl?.origin === url.origin && returnUrl.pathname.startsWith('/oauth/mcp/')) return next();
    const central=new URL(c.env.PUBLIC_BASE_URL);
    if(central.origin !== url.origin){
      if(returnUrl?.origin === url.origin){returnUrl.host=central.host;returnUrl.protocol=central.protocol;returnUrl.pathname=mountedIdentityPath(returnUrl.pathname,central.pathname.replace(/\/+$/,''));url.searchParams.set('next',returnUrl.toString());}
      url.host=central.host;url.protocol=central.protocol;url.pathname=central.pathname.replace(/\/+$/,'')+url.pathname;
      c.header('Cache-Control','no-store');c.header('Referrer-Policy','no-referrer');
      return c.redirect(url.toString(),303);
    }
  }
  await next();
});
app.use('*', async (c,next) => {
  await next();
  if(!c.env.PUBLIC_BASE_URL) return;
  const base=new URL(c.env.PUBLIC_BASE_URL), prefix=base.pathname.replace(/\/+$/,'');
  if(!prefix || new URL(c.req.url).origin!==base.origin || c.req.header('x-forwarded-host')) return;
  const location=c.res.headers.get('location');
  if(location?.startsWith('/') && !location.startsWith('//')) c.res.headers.set('location',mountedIdentityPath(location,prefix));
  if((c.res.headers.get('content-type') || '').includes('text/html')) {
    const html=await c.res.text();
    const headers=new Headers(c.res.headers);headers.delete('content-length');headers.set('cache-control','no-store');
    const body=html.replace(/((?:href|src|action)=["'])(\/[^"']*)(["'])/g,(_all,attribute,path,quote)=>attribute+mountedIdentityPath(path,prefix)+quote);
    c.res=new Response(body,{status:c.res.status,headers});
  }
});
app.route('/', mcpAuthorization);
app.route('/auth/account-links',accountLinkBrowserRoutes(currentOwner,currentWebsiteUser));
app.route('/auth/account-links',accountIdentityRoutes(currentOwner,currentWebsiteUser));
app.route('/', portalSso(async (env, subject, authTime) => {
 const [actor, websiteId, id] = subject.split(':');
 if (actor === 'owner' && websiteId && !id) {
  const owner = await userById(env.DB, websiteId);
  if (!owner?.is_active) fail(401, 'Inactive account');
  return createOwnerToken(env, owner,undefined,authTime);
 }
 if (actor !== 'website' || !websiteId || !id) fail(401, 'Invalid account namespace');
 const user = await websiteUserById(env.DB, websiteId, id);
 if (!user?.is_active) fail(401, 'Inactive account');
 return createWebsiteUserToken(env, user,undefined,authTime);
}));

const TOKEN_SCOPE_GRANTS: Record<string, string[]> = {
  service: ["service:*"],
  org_portal: ["org:profile.read", "org:profile.write", "org:events.attend", "org:chat.use"],
  org_mcp: ["org:mcp.use", "org:profile.read", "org:events.read"],
  org_admin: ["org:*", "org:admin.read", "org:admin.write", "org:mcp.use"],
};
const SESSION_COOKIE = "pidp_session";
const GOOGLE_CALENDAR_STATE_COOKIE = "pidp_google_calendar_state";
const MICROSOFT_CALENDAR_STATE_COOKIE = "pidp_microsoft_calendar_state";

type GoogleCalendarConnectState = {
  owner_user_id: string;
  next: string;
  nonce: string;
  exp: number;
};

type MicrosoftCalendarConnectState = {
  owner_user_id: string;
  next: string;
  nonce: string;
  exp: number;
};

app.use("*", async (c, next) => {
  const allowed = (c.env.ALLOWED_ORIGINS || "").split(",").map((item) => item.trim()).filter(Boolean);
  if (!allowed.length) return next();
  return cors({ origin: allowed, credentials: true, allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] })(c, next);
});

app.onError((error, c) => jsonError(c, error));

function json<T>(value: T): string {
  return JSON.stringify(value);
}

function absoluteUrl(c: { env: Env; req: { url: string } }, path: string): string {
  if(c.env.PUBLIC_BASE_URL && new URL(c.req.url).origin === new URL(c.env.PUBLIC_BASE_URL).origin) return identityUrl(c.env,path).toString();
  return new URL(path,c.req.url).toString();
}

function canonicalBase(c: { env: Env; req: { url: string } }): string {
  const configured = c.env.PUBLIC_BASE_URL?.trim().replace(/\/+$/g, "");
  if (configured) return configured;
  const url = new URL(c.req.url);
  return `${url.protocol}//${url.host}`;
}

function svgAttachment(svg: string, filename: string): Response {
  return new Response(svg, {
    headers: {
      "content-type": "image/svg+xml; charset=utf-8",
      "content-disposition": `attachment; filename="${filename.replace(/[^a-zA-Z0-9._-]/g, "-")}"`,
      "cache-control": "no-store",
    },
  });
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;",
  })[char] || char);
}

function cookieValue(c: { req: { header(name: string): string | undefined } }, name: string): string | null {
  const raw = c.req.header("Cookie") || "";
  for (const part of raw.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

async function hmacState(env: Env, value: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.SECRET_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(signature))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

async function encodeGoogleCalendarState(env: Env, state: GoogleCalendarConnectState): Promise<string> {
  const body = btoa(JSON.stringify(state)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  return `${body}.${await hmacState(env, body)}`;
}

async function decodeGoogleCalendarState(env: Env, raw: string | null): Promise<GoogleCalendarConnectState> {
  if (!raw) fail(400, "Google Calendar connection expired. Please try again.");
  const [body, signature] = raw.split(".");
  if (!body || !signature || signature !== await hmacState(env, body)) fail(400, "Google Calendar connection expired. Please try again.");
  const json = atob(body.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(body.length / 4) * 4, "="));
  const state = JSON.parse(json) as GoogleCalendarConnectState;
  if (!state.owner_user_id || !state.nonce || !state.exp || state.exp < Math.floor(Date.now() / 1000)) {
    fail(400, "Google Calendar connection expired. Please try again.");
  }
  return state;
}

async function encodeMicrosoftCalendarState(env: Env, state: MicrosoftCalendarConnectState): Promise<string> {
  const body = btoa(JSON.stringify(state)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  return `${body}.${await hmacState(env, body)}`;
}

async function decodeMicrosoftCalendarState(env: Env, raw: string | null): Promise<MicrosoftCalendarConnectState> {
  if (!raw) fail(400, "Microsoft Calendar connection expired. Please try again.");
  const [body, signature] = raw.split(".");
  if (!body || !signature || signature !== await hmacState(env, body)) fail(400, "Microsoft Calendar connection expired. Please try again.");
  const json = atob(body.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(body.length / 4) * 4, "="));
  const state = JSON.parse(json) as MicrosoftCalendarConnectState;
  if (!state.owner_user_id || !state.nonce || !state.exp || state.exp < Math.floor(Date.now() / 1000)) {
    fail(400, "Microsoft Calendar connection expired. Please try again.");
  }
  return state;
}

function sessionCookieDomain(env: Env): string {
  return String(env.SESSION_COOKIE_DOMAIN || "").trim().replace(/^Domain=/i, "").replace(/;.*$/g, "");
}

async function setSessionCookie(headers: Headers, env: Env, token: string, previous?: string) {
  const remembered=await browserSession(env,token,previous);token=remembered.token;const maxAgeSeconds=remembered.maxAge;
  const domain = sessionCookieDomain(env);
  if(domain)headers.append("set-cookie",`${SESSION_COOKIE}=; Path=/; Max-Age=0; Domain=${domain}; HttpOnly; Secure; SameSite=Lax`);
  headers.append(
    "set-cookie",
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=Lax`,
  );
}


function clearSessionCookie(headers: Headers, env: Env) {
  const domain = sessionCookieDomain(env);
  const domainPart = domain ? `; Domain=${domain}` : "";
  headers.append("set-cookie", `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
  if (domainPart) {
    headers.append("set-cookie", `${SESSION_COOKIE}=; Path=/; Max-Age=0${domainPart}; HttpOnly; Secure; SameSite=Lax`);
  }
}

function allowedNativeRedirect(env: Env, target: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(target);
  } catch {
    return false;
  }
  const scheme = parsed.protocol.replace(/:$/g, "").toLowerCase();
  if (!scheme || scheme === "http" || scheme === "https") return false;
  const allowed = (env.NATIVE_REDIRECT_SCHEMES || "")
    .split(",")
    .map((item) => item.trim().toLowerCase().replace(/:$/g, ""))
    .filter(Boolean);
  return allowed.includes(scheme);
}

function sameOrigin(rawTarget: string, rawOrigin: string | undefined): boolean {
  if (!rawOrigin) return false;
  try {
    const target = new URL(rawTarget);
    const origin = new URL(rawOrigin);
    return target.origin === origin.origin;
  } catch {
    return false;
  }
}

function originOf(value: string | undefined): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.host}`;
  } catch {
    return null;
  }
}

function portalAuthOrigins(env: Env): string[] {
  return (env.PORTAL_AUTH_ORIGINS || "").split(",").map((value) => value.trim()).filter(Boolean);
}

function redirectTarget(env: Env, next: string): string {
  return browserReturn(env,next.trim()) || browserReturn(env,env.FRONTEND_REDIRECT_URL||'/') || '/';
}

function redirectWithSession(env: Env, next: string, token: string, headers = new Headers()): Response {
  const target = redirectTarget(env, next);
  if (allowedNativeRedirect(env, target)) {
    const separator = target.includes("#") ? "&" : "#";
    headers.set("location", `${target}${separator}${new URLSearchParams({ token, token_type: "bearer" }).toString()}`);
  } else {
    headers.set("location", target);
  }
  return new Response(null, { status: 303, headers });
}

function socialLoginLinks(c: Context<{ Bindings: Env }>, appSlug: string, next: string, ownerMode: boolean) {
  const portalOrigin = portalRequestOrigin(c);
  return ([
    ["google", "Google", providerEnabled(c.env,"google")],
    ["github", "GitHub", providerEnabled(c.env,"github")],
  ] as const).filter(([, , enabled]) => enabled).map(([provider, label]) => {
    const url = portalOrigin ? new URL(`/pidp/auth/${provider}/login`, portalOrigin) : identityUrl(c.env, `/auth/${provider}/login`);
    url.searchParams.set("next", next);
    if (ownerMode) url.searchParams.set("owner", "1");
    else if (appSlug) url.searchParams.set("app", appSlug);
    return { label, href: url.toString() };
  });
}

function renderAppLoginPage(params: { appName: string; appSlug: string; next: string; error?: string; message?: string; ownerMode: boolean; socialLinks: { label: string; href: string }[]; portalName?: string; centralLogin?: boolean; registration?: boolean; shared?: boolean }) {
  if (params.ownerMode && params.centralLogin && !params.portalName) params = { ...params, portalName: 'OrgPortal', appName: 'OrgPortal' };
  if (params.portalName === 'Local OrgPortal') params = { ...params, portalName: 'OrgPortal', appName: 'OrgPortal' };
  const appField = params.appSlug ? `<input type="hidden" name="app" value="${escapeHtml(params.appSlug)}">` : "";
  const ownerField = params.ownerMode ? `<input type="hidden" name="owner" value="1">` : "";
  const error = params.error ? `<p class="error">${escapeHtml(params.error)}</p>` : "";
  const brand = portalLoginBrand(params.portalName);
  const lifeTechLabel = params.portalName === "LifeTech" ? (params.centralLogin ? "LifeTech on OrgPortal" : "LifeTech") : undefined;
  const title = lifeTechLabel ? `Sign in to ${lifeTechLabel}` : params.registration ? `Create your ${params.appName} account` : params.shared ? `Sign in to ${params.portalName || params.appName}` : params.ownerMode ? `Sign in to ${params.portalName || "PIdP"}` : params.portalName ? `Sign in to ${params.portalName}` : `Sign in to ${params.appName}`;
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    body { font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f6f7f9; color: #111827; }
    main { box-sizing: border-box; width: min(100% - 32px, 420px); background: #fff; border: 1px solid #d7dce3; border-radius: 8px; padding: 24px; box-shadow: 0 12px 32px rgba(15, 23, 42, 0.08); }
    h1 { font-size: 1.4rem; margin: 0 0 16px; }
    label { display: grid; gap: 6px; font-size: 0.92rem; margin: 12px 0; }
    input { font: inherit; padding: 10px 12px; border: 1px solid ${brand?.accent_color === "#155E59" ? brand.accent_color : "#bcc4d0"}; border-radius: 6px; }
    button { width: 100%; margin-top: 12px; padding: 10px 12px; border: 0; border-radius: 6px; background: ${brand?.accent_color || "#111827"}; color: #fff; font: inherit; cursor: pointer; }
    .social-login { display: block; margin: 12px 0; padding: 10px 12px; border: 1px solid ${brand?.accent_color === "#155E59" ? brand.accent_color : "#bcc4d0"}; border-radius: 6px; text-align: center; text-decoration: none; color: #111827; }
    .error { color: #b42318; background: #fff1f0; border: 1px solid #ffccc7; padding: 10px 12px; border-radius: 6px; }
      ${brand?.accent_color === "#155E59" ? `input:focus-visible, button:focus-visible, a:focus-visible { outline: 3px solid ${brand.accent_color}; outline-offset: 3px; }` : ""}
  </style>
</head>
<body>
  <main>
    ${brand ? `<img src="${escapeHtml(brand.logo_url)}" alt="${escapeHtml(params.portalName!)} logo" width="64" height="64"><p>${escapeHtml(brand.hero_eyebrow)}</p>` : ""}
    <h1>${escapeHtml(title)}</h1>
    ${lifeTechLabel ? `<p>${params.centralLogin ? "orgportal.cc" : "lifetech.fyi"}</p>` : params.portalName ? `<p class="provider-attribution">Powered by PIdP</p>` : ""}
    ${error}
    ${params.message ? `<p role="status">${escapeHtml(params.message)}</p>` : ""}
    ${params.socialLinks.map(link => `<a class="social-login" href="${escapeHtml(link.href)}">Continue with ${escapeHtml(link.label)}</a>`).join("\n")}
    <form method="post" action="${params.registration ? "/app/register" : "/app/login"}">
      ${appField}
      ${ownerField}
      <input type="hidden" name="next" value="${escapeHtml(params.next)}">
      <label>Email <input name="email" type="email" autocomplete="email" autocapitalize="none" spellcheck="false" required></label>
      <label>Password <input name="password" type="password" autocomplete="${params.registration ? "new-password" : "current-password"}" ${params.registration ? 'minlength="8"' : ""} required></label>
      <button type="submit">${params.registration ? "Create account" : "Sign in"}</button>
    </form>
    ${!params.registration ? `<details><summary>Resend verification email</summary><form method="post" action="/auth/resend-verification">${appField}${ownerField}<input type="hidden" name="next" value="${escapeHtml(params.next)}"><label>Email <input name="email" type="email" autocomplete="email" required></label><button type="submit">Send verification email</button></form><p>Check your spam folder. Links expire after 24 hours.</p></details>` : ""}
    ${params.appSlug && !params.ownerMode && !params.shared ? `<details><summary>Other sign-in options</summary><p>Have a separate ${lifeTechLabel ? "OrgPortal" : "PIdP"} account? Sign in to link it to your portal account.</p><p><a href="/app/login?${escapeHtml(new URLSearchParams({owner:"1",next:params.next}).toString())}">Sign in with ${lifeTechLabel ? "an OrgPortal" : "a PIdP"} account</a></p></details>` : ""}
    ${params.shared ? `<p><a href="/app/login?${escapeHtml(new URLSearchParams({next:params.next,...(params.registration ? {} : {register:"1"})}).toString())}">${params.registration ? "Already have an account? Sign in" : "Create an account"}</a></p><p>One OrgPortal account for all communities.</p>` : ""}
  </main>
</body>
</html>`;
}

function isSysadmin(env: Env, user: UserRow): boolean {
  const adminIds = (env.ADMIN_USER_IDS || "").split(",").map((item) => item.trim()).filter(Boolean);
  return adminIds.includes(user.id);
}

function userPublic(env: Env, user: UserRow) {
  return {
    id: user.id,
    email: user.email,
    full_name: user.full_name,
    provider: user.provider,
    identity_data: authenticatedIdentityData(user),
    is_sysadmin: isSysadmin(env, user),
    is_active: Boolean(user.is_active),
    created_at: user.created_at,
  };
}

function websitePublic(row: WebsiteRow) {
  return {
    id: row.id,
    owner_id: row.owner_id,
    name: row.name,
    slug: row.slug,
    description: row.description,
    login_hosts: parseJson<string[]>(row.login_hosts, []),
    allowed_redirect_origins: parseJson<string[]>(row.allowed_redirect_origins, []),
    branding: parseJson<Record<string, unknown>>(row.branding, {}),
    user_schema: schemaWithSystemFields(parseJson<Record<string, WebsiteSchemaField>>(row.user_schema, {})),
    max_users: row.max_users,
    created_at: row.created_at,
  };
}

function websiteUserPublic(row: WebsiteUserRow) {
  return {
    id: row.id,
    website_id: row.website_id,
    email: row.email,
    full_name: row.full_name,
    provider: row.provider,
    identity_data: parseJson(row.identity_data, {}),
    is_active: Boolean(row.is_active),
    created_at: row.created_at,
  };
}

const PERSONAL_PROFILE_FIELDS = ["display_name", "bio", "avatar_url", "avatar_object_key", "avatar_source",
  "first_name", "last_name", "address_line1", "address_line2", "city", "state", "zip",
  "organizations", "maslow_now", "maslow_future", "theme_mode"] as const;

// Email and editable identity_data cannot establish an account relationship.
async function linkedPersonalOwner(env: Env, member: WebsiteUserRow): Promise<UserRow | null> {
  const subject = `website:${member.website_id}:${member.id}`;
  const link = await first<{canonical_user_id: string}>(env.DB.prepare(
    'SELECT canonical_user_id FROM account_identity_links WHERE subject=?').bind(subject));
  if (!link) return null;
  const identity = await resolveAccountIdentity(env, subject);
  return userById(env.DB, identity.canonical_user_id);
}

function personalProfile(identity: Record<string, unknown>) {
  return Object.fromEntries(PERSONAL_PROFILE_FIELDS.filter(field => Object.prototype.hasOwnProperty.call(identity, field))
    .map(field => [field, identity[field]]));
}

async function memberProfilePublic(env: Env, member: WebsiteUserRow) {
  const owner = await linkedPersonalOwner(env, member);
  const identity = authenticatedIdentityData(member);
  if (owner) Object.assign(identity, personalProfile(parseJson(owner.identity_data, {})));
  return { ...userPublic(env, member), id: owner?.id || member.id, account_id:member.id,
    account_subject:`website:${member.website_id}:${member.id}`, canonical_user_id:owner?.id || member.id,

    full_name: owner?.full_name ?? member.full_name, identity_data: identity, is_sysadmin: false };
}

function apiTokenPublic(row: UserApiTokenRow) {
  return {
    id: row.id,
    name: row.name,
    scope: row.scope,
    scope_grants: TOKEN_SCOPE_GRANTS[row.scope] || [],
    is_active: Boolean(row.is_active),
    created_at: row.created_at,
    last_used_at: row.last_used_at,
  };
}

function sessionOrBearerToken(c: { env: Env; req: { header(name: string): string | undefined } }) {
  const auth = c.req.header("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(auth);
  if (match) return bearerToken(c as Context);
  const session = cookieValue(c, SESSION_COOKIE);
  if (session) return session;
  fail(401, "Authentication required");
}

async function currentOwner(env: Env, token: string): Promise<UserRow> {
  if (token.startsWith("pidp_pat_")) {
    const owner = await ownerFromPat(env, token);
    return owner.user;
  }
  const payload = await verifyJwt(env, token);
  if (payload.actor_type === "website_user") fail(403, "Website user tokens cannot manage websites");
  const user = await userById(env.DB, payload.sub);
  if (!user?.is_active) fail(401, "Inactive account");
  return user;
}

async function currentOwnerForTokenAdmin(env: Env, token: string): Promise<UserRow> {
  if (!token.startsWith("pidp_pat_")) {
    const claims=await verifyJwt(env,token);
    if(claims.sid && (!claims.auth_time || Math.floor(Date.now()/1000)-claims.auth_time>900))fail(401,'Sign in again before managing API credentials');
    return currentOwner(env,token);
  }
  const { user, tokenRow } = await ownerFromPat(env, token);
  if (tokenRow.scope !== "org_admin") fail(403, "PAT scope does not permit token administration");
  return user;
}

async function currentWebsiteUser(env: Env, token: string): Promise<WebsiteUserRow> {
  const payload = await verifyJwt(env, token);
  if (payload.actor_type !== "website_user" || !payload.website_id) fail(403, "Token is not a website user token");
  const user = await websiteUserById(env.DB, payload.website_id, payload.sub);
  if (!user?.is_active) fail(401, "Inactive account");
  return user;
}

async function ownerFromPat(env: Env, rawToken: string): Promise<{ user: UserRow; tokenRow: UserApiTokenRow }> {
  const tokenHash = await sha256Hex(rawToken);
  const tokenRow = await first<UserApiTokenRow>(
    env.DB.prepare("SELECT * FROM user_api_tokens WHERE token_hash = ? AND is_active = 1").bind(tokenHash),
  );
  if (!tokenRow) fail(401, "Invalid API token");
  await env.DB.prepare("UPDATE user_api_tokens SET last_used_at = ? WHERE id = ?").bind(nowIso(), tokenRow.id).run();
  const user = await userById(env.DB, tokenRow.owner_id);
  if (!user) fail(401, "Invalid API token");
  return { user, tokenRow };
}

async function requireServicePat(env: Env, token: string): Promise<UserRow> {
  if (!token.startsWith("pidp_pat_")) fail(403, "Service token required");
  const { user, tokenRow } = await ownerFromPat(env, token);
  if (tokenRow.scope !== "service") fail(403, "PAT scope does not permit service access");
  return user;
}

async function ownedWebsite(env: Env, ownerId: string, websiteId: string): Promise<WebsiteRow> {
  const website = await first<WebsiteRow>(env.DB.prepare("SELECT * FROM websites WHERE id = ? AND owner_id = ?").bind(websiteId, ownerId));
  if (!website) fail(404, "Website not found");
  return website;
}

async function createOwnerToken(env: Env, user: UserRow, sid?: string, authTime?: number): Promise<string> {
  return signJwt(env, { sub: user.id, email: user.email, ...(sid?{sid}:{}),auth_time:authTime??Math.floor(Date.now()/1000), is_sysadmin: isSysadmin(env, user) });
}

async function createWebsiteUserToken(env: Env, websiteUser: WebsiteUserRow, sid?: string, authTime?: number): Promise<string> {
  return signJwt(env, { sub: websiteUser.id, email: websiteUser.email, ...(sid?{sid}:{}),auth_time:authTime??Math.floor(Date.now()/1000), actor_type: "website_user", website_id: websiteUser.website_id });
}

async function issueApiToken(env: Env, ownerId: string, name: string, scopeRaw: unknown) {
  const scope = normalizeScope(scopeRaw);
  const existing = await first<UserApiTokenRow>(env.DB.prepare("SELECT * FROM user_api_tokens WHERE owner_id = ? AND name = ?").bind(ownerId, name));
  if (existing?.is_active) fail(409, "Active API token with this name already exists");
  const raw = randomToken("pidp_pat_");
  const tokenHash = await sha256Hex(raw);
  const id = crypto.randomUUID();
  if (existing) {
    await env.DB.prepare("UPDATE user_api_tokens SET token_hash = ?, scope = ?, is_active = 1, last_used_at = NULL WHERE id = ?").bind(tokenHash, scope, existing.id).run();
    return { token: raw, row: { ...existing, token_hash: tokenHash, scope, is_active: 1, last_used_at: null } };
  }
  const createdAt = nowIso();
  await env.DB.prepare(
    "INSERT INTO user_api_tokens (id, owner_id, name, token_hash, scope, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
  ).bind(id, ownerId, name, tokenHash, scope, createdAt).run();
  return { token: raw, row: { id, owner_id: ownerId, name, token_hash: tokenHash, scope, is_active: 1, last_used_at: null, created_at: createdAt } };
}

async function createWebsiteFromPayload(env: Env, owner: UserRow, payload: Record<string, unknown>, conflictStatus: number) {
  const count = await countWhere(env.DB, "SELECT count(*) AS n FROM websites WHERE owner_id = ?", owner.id);
  if (count >= MAX_WEBSITES_PER_OWNER) fail(conflictStatus, `Each account may only create ${MAX_WEBSITES_PER_OWNER} websites`);
  const name = String(payload.name || "").trim();
  if (!name) fail(422, "name is required");
  const slug = normalizeSlug(String(payload.slug || name));
  if (await websiteBySlug(env.DB, slug)) fail(409, "Website slug already exists");
  const id = crypto.randomUUID();
  const createdAt = nowIso();
  const row: WebsiteRow = {
    id,
    owner_id: owner.id,
    name,
    slug,
    description: payload.description ? String(payload.description) : null,
    login_hosts: json(normalizeHostList(payload.login_hosts)),
    allowed_redirect_origins: json(normalizeOriginList(payload.allowed_redirect_origins)),
    branding: json(normalizeBranding({})),
    user_schema: json(SYSTEM_SCHEMA_FIELDS),
    max_users: DEFAULT_MAX_USERS_PER_WEBSITE,
    created_at: createdAt,
  };
  await env.DB.prepare(
    "INSERT INTO websites (id, owner_id, name, slug, description, login_hosts, allowed_redirect_origins, branding, user_schema, max_users, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
  ).bind(row.id, row.owner_id, row.name, row.slug, row.description, row.login_hosts, row.allowed_redirect_origins, row.branding, row.user_schema, row.max_users, row.created_at).run();
  return row;
}

function healthPayload(c: { env: Env; req: { url: string } }) {
  const url = new URL(c.req.url);
  return {
    ok: true,
    service: "pidp-codecollective",
    time: new Date().toISOString(),
    ...buildMetadata,
    workerVersionId: c.env.CF_VERSION_METADATA?.id ?? null,
    hostname: url.hostname,
    environment: c.env.ENV || "production",
  };
}

app.get("/health", (c) => {
  c.header("Cache-Control", "no-store");
  return c.json(healthPayload(c));
});

app.get("/version", (c) => {
  c.header("Cache-Control", "no-store");
  return c.json(healthPayload(c));
});


app.get("/configuration", (c) => {
  const url = new URL(c.req.url);
  return c.json({
    base_addr: `${canonicalBase(c)}/`,
    google_client_id: c.env.GOOGLE_CLIENT_ID || null,
    google_redirect_uri: c.env.GOOGLE_REDIRECT_URI || `${url.protocol}//${url.host}/auth/google/callback`,
    github_client_id: c.env.GITHUB_CLIENT_ID || null,
    github_redirect_uri: c.env.GITHUB_REDIRECT_URI || `${url.protocol}//${url.host}/auth/github/callback`,
    frontend_redirect_url: c.env.FRONTEND_REDIRECT_URL || null,
    minio_endpoint: null,
    minio_bucket: null,
    minio_public_base_url: c.env.PUBLIC_R2_BASE_URL || "",
  });
});

app.on(["GET", "HEAD"], "/avatars/*", async (c) => {
  if (!c.env.AVATARS) fail(404, "Avatar storage is not configured");
  const objectKey = c.req.path.replace(/^\/+/, "");
  if (!objectKey.startsWith("avatars/")) fail(404, "Avatar not found");
  const object = c.req.method === "HEAD"
    ? await c.env.AVATARS.head(objectKey)
    : await c.env.AVATARS.get(objectKey);
  if (!object) fail(404, "Avatar not found");
  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("cache-control", "public, max-age=31536000, immutable");
  headers.set("etag", object.httpEtag);
  headers.set("last-modified", object.uploaded.toUTCString());
  headers.set("x-content-type-options", "nosniff");
  const validators = (c.req.header("if-none-match") || "").split(",").map(value => value.trim().replace(/^W\//, ""));
  if (validators.includes("*") || validators.includes(object.httpEtag)) {
    return new Response(null, { status: 304, headers });
  }
  return new Response(c.req.method === "HEAD" ? null : (object as R2ObjectBody).body, { headers });
});


async function verificationAccount(c: Context<{ Bindings: Env }>, email: string, slug: string) {
  if (slug && !sharedIdentity(c.env,slug)) {
    const website = await websiteBySlug(c.env.DB,normalizeSlug(slug));
    return website ? websiteUserByEmail(c.env.DB,website.id,email) : null;
  }
  return userByEmail(c.env.DB,email);
}
app.post('/auth/resend-verification',async c=>{
  const form=await c.req.parseBody();
  const slug=String(form.app || ''), next=String(form.next || '/profile');
  if(!browserReturn(c.env,next)) fail(400,'Invalid return destination');
  const user=await verificationAccount(c,String(form.email || '').trim().toLowerCase(),slug);
  if(user?.is_active) await sendVerification(c.env,user,slug,next);
  return c.redirect(identityUrl(c.env,'/app/login').toString()+'?'+new URLSearchParams({app:slug,next,...(form.owner ? {owner:'1'} : {}),message:'If this account needs verification, an email has been sent. Check your inbox and spam folder.'}),303);
});
app.get('/auth/verify-email',async c=>{
  c.header('Cache-Control','no-store');c.header('Referrer-Policy','no-referrer');
  const slug=c.req.query('app') || '';
  const user=await verificationAccount(c,(c.req.query('email') || '').trim().toLowerCase(),slug);
  const next=user?.is_active ? await consumeVerification(c.env,user,c.req.query('token') || '') : null;
  return c.redirect(identityUrl(c.env,'/app/login').toString()+'?'+new URLSearchParams({app:slug,...(next ? {next,message:'Email verified. You can sign in now.'} : {error:'Verification link is invalid or expired. Request another email below.'})}),303);
});

app.post("/auth/register", async (c) => {
  const payload = await readJson<Record<string, unknown>>(c);
  const email = String(payload.email || "").trim().toLowerCase();
  const password = String(payload.password || "");
  if (!email || !password) fail(422, "email and password are required");
  if (await userByEmail(c.env.DB, email)) fail(409, "Account already exists. Please log in.");
  const id = crypto.randomUUID();
  const createdAt = nowIso();
  const hashedPassword = await hashPassword(password);
  await c.env.DB.prepare(
    "INSERT INTO users (id, email, hashed_password, full_name, identity_data, is_active, created_at) VALUES (?, ?, ?, ?, '{}', 1, ?)",
  ).bind(id, email, hashedPassword, payload.full_name ? String(payload.full_name) : null, createdAt).run();
  const user = await userById(c.env.DB, id);
  await sendVerification(c.env,user!);
  return c.json(userPublic(c.env, user!));
});

app.post("/auth/token", async (c) => {
  const { username, password } = await formCredentials(c);
  const user = await userByEmail(c.env.DB, username);
  if (!user || !(await verifyPassword(password, user.hashed_password))) fail(401, "Invalid credentials");
  requireVerifiedEmail(c.env,user);
  return c.json({ access_token: await createOwnerToken(c.env, user), token_type: "bearer" });
});

// The issuer home is an owner entry point, matching the Python console.
app.get("/", (c) => {
  const next = new URL(c.req.url).searchParams.get("next") || "/profile";
  const query = new URLSearchParams({ ...(new URL(c.env.PUBLIC_BASE_URL || c.req.url).pathname.replace(/\/+$/,'') === '/pidp' ? {app:c.env.PORTAL_SSO_APP_SLUG || 'orgportal'} : c.env.PORTAL_SHARED_IDENTITY === "true" ? {} : { owner: "1" }), next });
  return c.redirect(`/app/login?${query}`, 303);
});

app.get("/profile", async (c) => {
  if (!cookieValue(c, SESSION_COOKIE) && !c.req.header("authorization")) {
    return c.redirect("/app/login?owner=1&next=%2Fprofile", 303);
  }
  const user = await currentOwner(c.env, sessionOrBearerToken(c));
  return c.redirect(`/u/${encodeURIComponent(user.id)}`, 303);
});

app.get("/app/login", async (c) => {
  const url = new URL(c.req.url);
  const appParam = url.searchParams.get("app") || (!url.searchParams.has("owner") && new URL(c.env.PUBLIC_BASE_URL || c.req.url).pathname.replace(/\/+$/, "") === "/pidp" ? c.env.PORTAL_SSO_APP_SLUG || "orgportal" : "");
  const requestedApp = appParam ? normalizeSlug(appParam) : "";
  const appSlug = sharedIdentity(c.env, requestedApp) ? "" : requestedApp;
  const appName = c.env.APP_NAME || "PIdP";
  const ownerMode = Boolean(url.searchParams.get("owner"));
  const next = url.searchParams.get("next") || c.env.FRONTEND_REDIRECT_URL || "/";
  const portalName=ownerMode?undefined:(await loginPortal(c.env,requestedApp,next,portalRequestOrigin(c)))?.name;
  if (url.searchParams.get("auto") && (providerEnabled(c.env,"google") || providerEnabled(c.env,"github"))) {
    const provider = providerEnabled(c.env,"google") ? "google" : "github";
    const portalOrigin = portalRequestOrigin(c);
    const redirect = portalOrigin
      ? new URL(`/pidp/auth/${provider}/login`, portalOrigin)
      : identityUrl(c.env, `/auth/${provider}/login`);
    redirect.searchParams.set("next", next);
    if (ownerMode) redirect.searchParams.set("owner", "1");
    else if (appSlug) redirect.searchParams.set("app", appSlug);
    return c.redirect(redirect.toString(), 303);
  }
  return c.html(renderAppLoginPage({ appName, appSlug, next, ownerMode, portalName, centralLogin: new URL(portalRequestOrigin(c) || c.req.url).hostname === "orgportal.cc", shared:c.env.PORTAL_SHARED_IDENTITY === "true", registration:c.env.PORTAL_SHARED_IDENTITY === "true" && url.searchParams.get("register") === "1", error:url.searchParams.get("error") || undefined, message:url.searchParams.get("message") || undefined, socialLinks: socialLoginLinks(c, appSlug, next, ownerMode) }));
});

app.get("/app/login/", (c) => {
  const url = new URL(c.req.url);
  url.pathname = "/app/login";
  return c.redirect(url.toString(), 301);
});

app.post("/app/login", async (c) => {
  const form = await c.req.parseBody();
  const email = String(form.email || "").trim().toLowerCase();
  const password = String(form.password || "");
  const appParam = String(form.app || "");
  const requestedApp = appParam ? normalizeSlug(appParam) : "";
  const appSlug = sharedIdentity(c.env, requestedApp) ? "" : requestedApp;
  const appName = c.env.APP_NAME || "PIdP";
  const ownerMode = Boolean(form.owner);
  const next = String(form.next || c.env.FRONTEND_REDIRECT_URL || "/");
  const portalName=ownerMode?undefined:(await loginPortal(c.env,requestedApp,next,portalRequestOrigin(c)))?.name;
  if (!email || !password) {
    return c.html(renderAppLoginPage({ appName, appSlug, next, ownerMode, portalName, centralLogin: new URL(portalRequestOrigin(c) || c.req.url).hostname === "orgportal.cc", shared:c.env.PORTAL_SHARED_IDENTITY === "true", socialLinks: socialLoginLinks(c, appSlug, next, ownerMode), error: "Email and password are required." }), 422);
  }

  if (!ownerMode && appSlug) {
    const website = await websiteBySlug(c.env.DB, appSlug);
    if (!website) fail(404,"Application not found");
    if (website) {
      const websiteUser = await websiteUserByEmail(c.env.DB, website.id, email);
      if (!websiteUser || !(await verifyPassword(password, websiteUser.hashed_password))) {
        return c.html(renderAppLoginPage({ appName, appSlug, next, ownerMode, portalName, centralLogin: new URL(portalRequestOrigin(c) || c.req.url).hostname === "orgportal.cc", shared:c.env.PORTAL_SHARED_IDENTITY === "true", socialLinks: socialLoginLinks(c, appSlug, next, ownerMode), error: "Invalid credentials." }), 401);
      }
      if (!websiteUser.is_active) {
        return c.html(renderAppLoginPage({ appName, appSlug, next, ownerMode, portalName, centralLogin: new URL(portalRequestOrigin(c) || c.req.url).hostname === "orgportal.cc", shared:c.env.PORTAL_SHARED_IDENTITY === "true", socialLinks: socialLoginLinks(c, appSlug, next, ownerMode), error: "This account is inactive." }), 403);
      }
      if (!emailVerified(c.env,websiteUser)) return c.redirect(identityUrl(c.env,'/app/login').toString() + '?' + new URLSearchParams({app:appSlug,next,...(ownerMode ? {owner:'1'} : {}),error:'Verify your email before signing in. Use Resend verification email if needed.'}),303);
      const token = await createWebsiteUserToken(c.env, websiteUser);
      const headers = new Headers();
      await setSessionCookie(headers, c.env, token);
      return redirectWithSession(c.env, next, token, headers);
    }
  }

  const user = await userByEmail(c.env.DB, email);
  if (!user?.is_active || !(await verifyPassword(password, user.hashed_password))) {
    return c.html(renderAppLoginPage({ appName, appSlug, next, ownerMode, portalName, centralLogin: new URL(portalRequestOrigin(c) || c.req.url).hostname === "orgportal.cc", shared:c.env.PORTAL_SHARED_IDENTITY === "true", socialLinks: socialLoginLinks(c, appSlug, next, ownerMode), error: "Invalid credentials." }), 401);
  }
  if (!emailVerified(c.env,user)) return c.redirect(identityUrl(c.env,'/app/login').toString() + '?' + new URLSearchParams({app:appSlug,next,...(ownerMode ? {owner:'1'} : {}),error:'Verify your email before signing in. Use Resend verification email if needed.'}),303);
  requireVerifiedEmail(c.env,user);
  const token = await createOwnerToken(c.env, user);
  const headers = new Headers();
  await setSessionCookie(headers, c.env, token);
  return redirectWithSession(c.env, next, token, headers);
});

app.post("/app/register", async c => {
  if(c.env.PORTAL_SHARED_IDENTITY !== 'true') fail(404,'Not found');
  const origin=c.req.header('origin');
  if(!origin || (origin !== new URL(c.env.PUBLIC_BASE_URL || c.req.url).origin && !portalAuthOrigins(c.env).includes(origin))) fail(403,'Untrusted registration origin');
  const form=await c.req.parseBody();
  const email=String(form.email || '').trim().toLowerCase(), password=String(form.password || '');
  const next=String(form.next || '/profile');
  const page=(error:string,status:400|409) => c.html(renderAppLoginPage({appName:c.env.APP_NAME || 'OrgPortal',appSlug:'',next,ownerMode:false,shared:true,registration:true,error,socialLinks:socialLoginLinks(c,'',next,false)}),status);
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length<8 || password.length>1024) return page('Enter a valid email and a password of at least 8 characters.',400);
  // Validate the return before creating a credential or setting a session.
  if(!browserReturn(c.env,next)) fail(400,'Invalid return destination');
  if(await userByEmail(c.env.DB,email)) return page('Account already exists. Sign in to continue.',409);
  const id=crypto.randomUUID();
  await c.env.DB.prepare("INSERT INTO users(id,email,hashed_password,identity_data,is_active,created_at) VALUES(?,?,?,'{}',1,?)")
    .bind(id,email,await hashPassword(password),nowIso()).run();
  const user=(await userById(c.env.DB,id))!;
  await sendVerification(c.env,user,'',next);
  return c.redirect(identityUrl(c.env,'/app/login').toString()+'?'+new URLSearchParams({next,message:'Check your email to verify your account before signing in.'}),303);
});

app.get('/admin/oauth-statistics',async c=>{
 c.header('Cache-Control','no-store');const owner=await currentOwner(c.env,bearerToken(c));
 if(!isSysadmin(c.env,owner))return c.json({error:'Admin access required'},403);
 const days=Number(c.req.query('days')||7);if(![1,7,30].includes(days))return c.json({error:'Choose 1, 7 or 30 days'},400);
 return c.json(await oauthStatistics(c.env.DB,days));
});
app.get("/auth/me", async (c) => {
  const token = bearerToken(c);
  const payload = await verifyJwt(c.env, token);
  if (payload.actor_type === "website_user") {
    const websiteUser = await currentWebsiteUser(c.env, token);
    return c.json(await memberProfilePublic(c.env, websiteUser));
  }
  const user = await currentOwner(c.env, token);
  return c.json({ ...userPublic(c.env, user), canonical_user_id:user.id, account_id:user.id, account_subject:`owner:${user.id}` });
});

app.put("/auth/me", async (c) => {
  const token = bearerToken(c);
  // Profile self-service must retain the namespace carried by the signed token.
  if (!token.startsWith("pidp_pat_")) {
    const claims = await verifyJwt(c.env, token);
    if (claims.actor_type === "website_user") {
      const user = await currentWebsiteUser(c.env, token);
      const payload = await readJson<Record<string, unknown>>(c);
      const owner = await linkedPersonalOwner(c.env, user);
      const target = owner || user;
      const identity = { ...personalProfile(parseJson<Record<string, unknown>>(user.identity_data, {})),
        ...parseJson<Record<string, unknown>>(target.identity_data, {}) };
      for (const field of PERSONAL_PROFILE_FIELDS) {
        if (Object.prototype.hasOwnProperty.call(payload, field)) identity[field] = payload[field];
      }
      if ('theme_mode' in payload && !['system', 'light', 'dark', null].includes(payload.theme_mode as string | null)) fail(422, 'Invalid theme mode');
      const fullName = payload.full_name != null ? String(payload.full_name) : target.full_name;
      if (owner) {
        await c.env.DB.prepare("UPDATE users SET full_name = ?, identity_data = ? WHERE id = ?")
          .bind(fullName, json(identity), owner.id).run();
      } else {
        await c.env.DB.prepare("UPDATE website_users SET full_name = ?, identity_data = ? WHERE website_id = ? AND id = ?")
          .bind(fullName, json(identity), user.website_id, user.id).run();
      }
      return c.json(await memberProfilePublic(c.env, (await websiteUserById(c.env.DB, user.website_id, user.id))!));
    }
  }
  const owner = await currentOwner(c.env, token);
  const payload = await readJson<Record<string, unknown>>(c);
  const identity = parseJson<Record<string, unknown>>(owner.identity_data, {});
  if ('theme_mode' in payload && !['system', 'light', 'dark', null].includes(payload.theme_mode as string | null)) fail(422, 'Invalid theme mode');
  const fullName = "full_name" in payload ? String(payload.full_name || "") : owner.full_name;
  delete payload.full_name;
  Object.assign(identity, payload);
  await c.env.DB.prepare("UPDATE users SET full_name = ?, identity_data = ? WHERE id = ?").bind(fullName || null, json(identity), owner.id).run();
  return c.json(userPublic(c.env, (await userById(c.env.DB, owner.id))!));
});

app.get("/auth/google-calendar", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  return c.json(await googleCalendarStatus(c.env.DB, owner.id));
});

app.patch("/auth/google-calendar", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  return c.json(await setGoogleCalendarSyncBusy(c.env.DB, owner.id, payload.sync_busy !== false));
});

app.delete("/auth/google-calendar", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  return c.json(await disconnectGoogleCalendar(c.env.DB, owner.id));
});

app.get("/auth/google-calendar/events", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  const limit = Number(c.req.query("limit") || 12);
  return c.json(await listGoogleCalendarEvents(c.env, owner.id, limit));
});

app.post("/auth/google-calendar/events", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  return c.json(await createGoogleCalendarPortalEvent(c.env, {
    owner_user_id: owner.id,
    external_event_id: String(payload.external_event_id || "").trim(),
    summary: String(payload.summary || "").trim(),
    description: String(payload.description || "").trim(),
    starts_at: String(payload.starts_at || "").trim(),
    ends_at: String(payload.ends_at || "").trim(),
    location: payload.location ? String(payload.location) : null,
    source_url: payload.source_url ? String(payload.source_url) : null,
  }));
});

app.get("/auth/microsoft-calendar", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  return c.json(await microsoftCalendarStatus(c.env.DB, owner.id));
});

app.delete("/auth/microsoft-calendar", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  return c.json(await disconnectMicrosoftCalendar(c.env.DB, owner.id));
});

app.get("/auth/microsoft-calendar/events", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  const limit = Number(c.req.query("limit") || 12);
  return c.json(await listMicrosoftCalendarEvents(c.env, owner.id, limit));
});

app.post("/auth/microsoft-calendar/events", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  return c.json(await createMicrosoftCalendarPortalEvent(c.env, {
    owner_user_id: owner.id,
    external_event_id: String(payload.external_event_id || "").trim(),
    summary: String(payload.summary || "").trim(),
    description: String(payload.description || "").trim(),
    starts_at: String(payload.starts_at || "").trim(),
    ends_at: String(payload.ends_at || "").trim(),
    location: payload.location ? String(payload.location) : null,
    source_url: payload.source_url ? String(payload.source_url) : null,
  }));
});

app.get("/auth/google-calendar/connect", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  if (!c.env.GOOGLE_CLIENT_ID || !c.env.GOOGLE_CLIENT_SECRET) fail(400, "Google OAuth is not configured");
  const next = redirectTarget(c.env, c.req.query("next") || c.env.FRONTEND_REDIRECT_URL || "/");
  const state = await encodeGoogleCalendarState(c.env, {
    owner_user_id: owner.id,
    next,
    nonce: crypto.randomUUID(),
    exp: Math.floor(Date.now() / 1000) + 10 * 60,
  });
  const callback = c.env.GOOGLE_CALENDAR_REDIRECT_URI || `${canonicalBase(c)}/auth/google-calendar/callback`;
  const authorize = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  authorize.searchParams.set("client_id", c.env.GOOGLE_CLIENT_ID || "");
  authorize.searchParams.set("redirect_uri", callback);
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("scope", googleCalendarScopes().join(" "));
  authorize.searchParams.set("access_type", "offline");
  authorize.searchParams.set("prompt", "consent");
  authorize.searchParams.set("include_granted_scopes", "true");
  authorize.searchParams.set("state", state);
  const headers = new Headers({ location: authorize.toString() });
  const domain = sessionCookieDomain(c.env);
  const domainPart = domain ? `; Domain=${domain}` : "";
  headers.append("set-cookie", `${GOOGLE_CALENDAR_STATE_COOKIE}=${encodeURIComponent(state)}; Path=/; Max-Age=600${domainPart}; HttpOnly; Secure; SameSite=Lax`);
  return new Response(null, { status: 303, headers });
});

app.get("/auth/microsoft-calendar/connect", async (c) => {
  const owner = await currentOwner(c.env, sessionOrBearerToken(c));
  if (!c.env.MICROSOFT_CLIENT_ID || !c.env.MICROSOFT_CLIENT_SECRET) fail(400, "Microsoft OAuth is not configured");
  const next = redirectTarget(c.env, c.req.query("next") || c.env.FRONTEND_REDIRECT_URL || "/");
  const state = await encodeMicrosoftCalendarState(c.env, {
    owner_user_id: owner.id,
    next,
    nonce: crypto.randomUUID(),
    exp: Math.floor(Date.now() / 1000) + 10 * 60,
  });
  const callback = c.env.MICROSOFT_CALENDAR_REDIRECT_URI || `${canonicalBase(c)}/auth/microsoft-calendar/callback`;
  const authorize = new URL("https://login.microsoftonline.com/common/oauth2/v2.0/authorize");
  authorize.searchParams.set("client_id", c.env.MICROSOFT_CLIENT_ID || "");
  authorize.searchParams.set("redirect_uri", callback);
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("scope", microsoftCalendarScopes().join(" "));
  authorize.searchParams.set("response_mode", "query");
  authorize.searchParams.set("state", state);
  const headers = new Headers({ location: authorize.toString() });
  const domain = sessionCookieDomain(c.env);
  const domainPart = domain ? `; Domain=${domain}` : "";
  headers.append("set-cookie", `${MICROSOFT_CALENDAR_STATE_COOKIE}=${encodeURIComponent(state)}; Path=/; Max-Age=600${domainPart}; HttpOnly; Secure; SameSite=Lax`);
  return new Response(null, { status: 303, headers });
});

app.get("/auth/google-calendar/callback", async (c) => {
  const queryState = c.req.query("state") || "";
  const storedStateRaw = cookieValue(c, GOOGLE_CALENDAR_STATE_COOKIE);
  const state = await decodeGoogleCalendarState(c.env, storedStateRaw);
  if (!queryState || queryState !== storedStateRaw) fail(400, "Google Calendar connection expired. Please try again.");
  const code = c.req.query("code") || "";
  if (!code) fail(400, "Google Calendar authorization code is missing");
  const callback = c.env.GOOGLE_CALENDAR_REDIRECT_URI || `${canonicalBase(c)}/auth/google-calendar/callback`;
  const token = await exchangeGoogleCalendarCode(c.env, code, callback);
  const profile = await fetchGoogleUserProfile(String(token.access_token || ""));
  const refreshToken = String(token.refresh_token || "").trim();
  if (!refreshToken) fail(400, "Google did not return a refresh token. Disconnect the app in Google and try again.");
  await upsertGoogleCalendarConnection(c.env, state.owner_user_id, profile, refreshToken, String(token.scope || ""));
  const headers = new Headers({ location: state.next });
  const domain = sessionCookieDomain(c.env);
  const domainPart = domain ? `; Domain=${domain}` : "";
  headers.append("set-cookie", `${GOOGLE_CALENDAR_STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
  if (domainPart) headers.append("set-cookie", `${GOOGLE_CALENDAR_STATE_COOKIE}=; Path=/; Max-Age=0${domainPart}; HttpOnly; Secure; SameSite=Lax`);
  return new Response(null, { status: 303, headers });
});

app.get("/auth/microsoft-calendar/callback", async (c) => {
  const queryState = c.req.query("state") || "";
  const storedStateRaw = cookieValue(c, MICROSOFT_CALENDAR_STATE_COOKIE);
  const state = await decodeMicrosoftCalendarState(c.env, storedStateRaw);
  if (!queryState || queryState !== storedStateRaw) fail(400, "Microsoft Calendar connection expired. Please try again.");
  const code = c.req.query("code") || "";
  if (!code) fail(400, "Microsoft Calendar authorization code is missing");
  const callback = c.env.MICROSOFT_CALENDAR_REDIRECT_URI || `${canonicalBase(c)}/auth/microsoft-calendar/callback`;
  const token = await exchangeMicrosoftCalendarCode(c.env, code, callback);
  const profile = await fetchMicrosoftUserProfile(String(token.access_token || ""));
  const refreshToken = String(token.refresh_token || "").trim();
  if (!refreshToken) fail(400, "Microsoft did not return a refresh token. Revoke the app grant and try again.");
  await upsertMicrosoftCalendarConnection(c.env, state.owner_user_id, profile, refreshToken, String(token.scope || ""));
  const headers = new Headers({ location: state.next });
  const domain = sessionCookieDomain(c.env);
  const domainPart = domain ? `; Domain=${domain}` : "";
  headers.append("set-cookie", `${MICROSOFT_CALENDAR_STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
  if (domainPart) headers.append("set-cookie", `${MICROSOFT_CALENDAR_STATE_COOKIE}=; Path=/; Max-Age=0${domainPart}; HttpOnly; Secure; SameSite=Lax`);
  return new Response(null, { status: 303, headers });
});

app.post("/auth/session/exchange", async (c) => {
  const token = bearerToken(c);
  const payload = await verifyJwt(c.env, token);
  const rotated = payload.actor_type === "website_user"
    ? await createWebsiteUserToken(c.env, await currentWebsiteUser(c.env, token),payload.sid,payload.auth_time)
    : await createOwnerToken(c.env, await currentOwner(c.env, token),payload.sid,payload.auth_time);
  const headers = new Headers({ "content-type": "application/json; charset=utf-8" });
  await setSessionCookie(headers, c.env, rotated);
  return new Response(null, {status:204,headers});
});

app.post("/auth/session/login", async (c) => {
  const { username, password } = await formCredentials(c);
  const user = await userByEmail(c.env.DB, username);
  if (!user || !(await verifyPassword(password, user.hashed_password))) fail(401, "Invalid credentials");
  requireVerifiedEmail(c.env,user);
  const token = await createOwnerToken(c.env, user);
  const headers = new Headers({ "content-type": "application/json; charset=utf-8" });
  await setSessionCookie(headers, c.env, token);
  return new Response(null, {status:204,headers});
});

app.post("/auth/session/logout", async (c) => {
  const origin=c.req.header('origin');
  const expected=portalRequestOrigin(c) || new URL(c.env.PUBLIC_BASE_URL || c.req.url).origin;
  if(origin && origin !== expected) fail(403,'Untrusted logout origin');
  await revokeBrowserSession(c.env,cookieValue(c,SESSION_COOKIE)||'');
  const headers = new Headers({ "content-type": "application/json; charset=utf-8" });
  clearSessionCookie(headers, c.env);
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
});

// Read-only session validation for server-side page access. Never returns a token.
app.get('/auth/session', async c => {
  const token=sessionOrBearerToken(c);
  const claims=await verifyJwt(c.env,token);
  if(claims.actor_type==='website_user') await currentWebsiteUser(c.env,token);
  else await currentOwner(c.env,token);
  c.header('Cache-Control','private, no-store');
  return c.json({authenticated:true});
});

app.get("/auth/session-token", async (c) => {
  const token = cookieValue(c, SESSION_COOKIE);
  if (!token) fail(401, "No active session");
  const payload = await verifyJwt(c.env, token);
  const rotated = payload.actor_type === "website_user"
    ? await createWebsiteUserToken(c.env, await currentWebsiteUser(c.env, token),payload.sid,payload.auth_time)
    : await createOwnerToken(c.env, await currentOwner(c.env, token),payload.sid,payload.auth_time);
  const headers = new Headers({ "content-type": "application/json; charset=utf-8", "cache-control":"private, no-store" });
  await setSessionCookie(headers, c.env, rotated,token);
  return new Response(JSON.stringify({ access_token: rotated, token_type: "bearer" }), { status: 200, headers });
});

app.post("/auth/smoke-token", async (c) => {
  const configuredSecret = String(c.env.SMOKE_TEST_SECRET || "");
  if (!configuredSecret) fail(404, "Smoke token endpoint is not configured");
  const payload = await readJson<Record<string, unknown>>(c);
  const suppliedSecret = String(payload.secret || "");
  if (!suppliedSecret || suppliedSecret !== configuredSecret) fail(403, "Smoke token secret is invalid");
  const email = String(payload.email || "").trim().toLowerCase();
  if (!email) fail(422, "email is required");
  const user = await userByEmail(c.env.DB, email);
  if (!user || !user.is_active) fail(404, "Smoke user not found");
  const token = await createOwnerToken(c.env, user);
  const headers = new Headers({ "content-type": "application/json; charset=utf-8" });
  await setSessionCookie(headers, c.env, token);
  return new Response(JSON.stringify({ access_token: token, token_type: "bearer" }), { status: 200, headers });
});

app.post("/auth/tokens/download", async (c) => {
  const owner = await currentOwnerForTokenAdmin(c.env, bearerToken(c));
  const bundleId = crypto.randomUUID();
  const statements = [];
  const lines = [];
  for (const scope of ["service", "org_portal", "org_mcp", "org_admin"] as const) {
    const raw = randomToken("pidp_pat_");
    statements.push(c.env.DB.prepare(
      "INSERT INTO user_api_tokens (id, owner_id, name, token_hash, scope, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
    ).bind(crypto.randomUUID(), owner.id, `env-${bundleId}-${scope}`, await sha256Hex(raw), scope, nowIso()));
    const key = scope === "service" ? "PIDP_PAT" : `PIDP_${scope.toUpperCase()}_TOKEN`;
    lines.push(`${key}=${raw}`);
  }
  await c.env.DB.batch(statements);
  return new Response(lines.join("\n") + "\n", { headers: {
    "Content-Type": "text/plain; charset=utf-8",
    "Content-Disposition": 'attachment; filename=".env.pidp"',
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
  } });
});

app.post("/auth/tokens", async (c) => {
  const owner = await currentOwnerForTokenAdmin(c.env, bearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  const name = String(payload.name || "").trim();
  if (!name) fail(422, "Token name is required");
  const issued = await issueApiToken(c.env, owner.id, name, payload.scope);
  return c.json({ token: issued.token, token_id: issued.row.id, name: issued.row.name, scope: issued.row.scope, scope_grants: TOKEN_SCOPE_GRANTS[issued.row.scope] || [] });
});

app.get("/auth/tokens", async (c) => {
  const owner = await currentOwnerForTokenAdmin(c.env, bearerToken(c));
  const rows = await all<UserApiTokenRow>(c.env.DB.prepare("SELECT * FROM user_api_tokens WHERE owner_id = ? ORDER BY created_at DESC").bind(owner.id));
  return c.json(rows.map(apiTokenPublic));
});

app.patch("/auth/tokens/:tokenId", async (c) => {
  const owner = await currentOwnerForTokenAdmin(c.env, bearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  const name = String(payload.name || "").trim();
  if (!name) fail(422, "Token name is required");
  const row = await apiTokenById(c.env.DB, owner.id, c.req.param("tokenId"));
  if (!row) fail(404, "API token not found");
  await c.env.DB.prepare("UPDATE user_api_tokens SET name = ? WHERE id = ?").bind(name, row.id).run();
  return c.json(apiTokenPublic({ ...row, name }));
});

app.delete("/auth/tokens/:tokenId", async (c) => {
  const owner = await currentOwnerForTokenAdmin(c.env, bearerToken(c));
  const row = await apiTokenById(c.env.DB, owner.id, c.req.param("tokenId"));
  if (!row) fail(404, "API token not found");
  await c.env.DB.prepare("UPDATE user_api_tokens SET is_active = 0 WHERE id = ?").bind(row.id).run();
  return c.json({ revoked: true, token_id: row.id });
});

app.post("/auth/tokens/:tokenId/cycle", async (c) => {
  const owner = await currentOwnerForTokenAdmin(c.env, bearerToken(c));
  const row = await apiTokenById(c.env.DB, owner.id, c.req.param("tokenId"));
  if (!row) fail(404, "API token not found");
  const raw = randomToken("pidp_pat_");
  await c.env.DB.prepare("UPDATE user_api_tokens SET token_hash = ?, is_active = 1, last_used_at = NULL WHERE id = ?").bind(await sha256Hex(raw), row.id).run();
  return c.json({ token: raw, token_id: row.id, name: row.name, scope: row.scope, scope_grants: TOKEN_SCOPE_GRANTS[row.scope] || [] });
});

app.get("/service/me", async (c) => {
  return c.json(userPublic(c.env, await currentOwner(c.env, bearerToken(c))));
});

app.get("/service/token-info", async (c) => {
  const token = bearerToken(c);
  if (token.startsWith("pidp_pat_")) {
    const { user, tokenRow } = await ownerFromPat(c.env, token);
    return c.json({ token_kind: "pat", actor_type: "owner", scope: tokenRow.scope, scope_grants: TOKEN_SCOPE_GRANTS[tokenRow.scope] || [], owner: userPublic(c.env, user) });
  }
  const payload = await verifyJwt(c.env, token);
  if (payload.actor_type === "website_user") {
    const user = await currentWebsiteUser(c.env, token);
    return c.json({ token_kind: "jwt", actor_type: "website_user", scope: "session", scope_grants: ["session:*"], owner: websiteUserPublic(user) });
  }
  const user = await currentOwner(c.env, token);
  return c.json({ token_kind: "jwt", actor_type: "owner", scope: "session", scope_grants: ["session:*"], owner: userPublic(c.env, user) });
});

app.route('/auth/dena-verification', denaVerificationRoutes(async (env, token) => {
  const owner = await currentOwner(env, token);
  if (!isSysadmin(env, owner)) fail(403, 'PIdP reviewer required.');
  return owner.id;
}, async (env, token) => {
  const owner = await requireServicePat(env, token);
  const site = await websiteBySlug(env.DB, env.PORTAL_SSO_APP_SLUG || 'orgportal');
  if (!owner.is_active || site?.owner_id !== owner.id) fail(403, 'Portal service owner required.');
}));

app.post('/service/directory-identities', async c => {
 const owner=await requireServicePat(c.env,bearerToken(c));
 if(!owner.is_active)fail(401,'Inactive account');
 const site=await websiteBySlug(c.env.DB,c.env.PORTAL_SSO_APP_SLUG||'orgportal');
 if(!site||site.owner_id!==owner.id)fail(403,'Portal owner required');
 c.header('Cache-Control','no-store');
 return c.json({aliases:await portalDirectoryAliases(c.env,owner.id),people:await portalDirectoryPeople(c.env,owner.id)});
});

app.get("/service/websites", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const rows = await all<WebsiteRow>(c.env.DB.prepare("SELECT * FROM websites WHERE owner_id = ? ORDER BY created_at").bind(owner.id));
  return c.json(rows.map(websitePublic));
});

app.post("/service/google-calendar/availability", async (c) => {
  await requireServicePat(c.env, bearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  return c.json(await publishGoogleCalendarAvailability(c.env, {
    owner_user_id: String(payload.owner_user_id || "").trim(),
    external_service_id: String(payload.external_service_id || "").trim(),
    summary: String(payload.summary || "").trim(),
    description: String(payload.description || "").trim(),
    timezone: String(payload.timezone || "UTC").trim() || "UTC",
    weekdays: Array.isArray(payload.weekdays) ? payload.weekdays.map((value) => Number(value)).filter((value) => Number.isInteger(value)) : [],
    starts_at: String(payload.starts_at || "").trim(),
    ends_at: String(payload.ends_at || "").trim(),
  }));
});

app.post("/service/google-calendar/busy-check", async (c) => {
  await requireServicePat(c.env, bearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  return c.json(await googleCalendarBusy(
    c.env,
    String(payload.owner_user_id || "").trim(),
    String(payload.starts_at || "").trim(),
    String(payload.ends_at || "").trim(),
  ));
});

app.post("/service/google-calendar/bookings", async (c) => {
  await requireServicePat(c.env, bearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  return c.json(await createGoogleCalendarBooking(c.env, {
    owner_user_id: String(payload.owner_user_id || "").trim(),
    external_service_id: String(payload.external_service_id || "").trim(),
    service_name: String(payload.service_name || "").trim(),
    service_description: String(payload.service_description || "").trim(),
    starts_at: String(payload.starts_at || "").trim(),
    ends_at: String(payload.ends_at || "").trim(),
    attendee_name: String(payload.attendee_name || "").trim(),
    attendee_email: payload.attendee_email ? String(payload.attendee_email) : null,
  }));
});

app.post("/service/websites", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const row = await createWebsiteFromPayload(c.env, owner, await readJson(c), 409);
  return c.json(websitePublic(row));
});

app.get("/auth/users", async (c) => {
  await currentOwner(c.env, bearerToken(c));
  const email = c.req.query("email") || "";
  const rows = await all<UserRow>(c.env.DB.prepare("SELECT * FROM users WHERE lower(email) LIKE lower(?)").bind(email));
  return c.json(rows.map((row) => userPublic(c.env, row)));
});

app.get("/auth/public/users", async (c) => {
  const ids = (c.req.query("ids") || "").split(",").map((item) => item.trim()).filter(Boolean);
  if (!ids.length) return c.json([]);
  const placeholders = ids.map(() => "?").join(",");
  const rows = await all<UserRow>(c.env.DB.prepare(`SELECT * FROM users WHERE id IN (${placeholders})`).bind(...ids));
  return c.json(rows.map((user) => {
    const identity = parseJson<Record<string, unknown>>(user.identity_data, {});
    const publicProfile: Record<string, unknown> = {
      id: user.id,
      full_name: user.full_name,
      display_name: identity.display_name || null,
      avatar_url: identity.avatar_url || null,
    };
    for (const field of PROFILE_LINK_FIELDS) {
      publicProfile[field] = identity[field] ?? (field === "website_urls" ? [] : null);
    }
    return publicProfile;
  }));
});

app.get("/u/:userId", async (c) => {
  const user = await userById(c.env.DB, c.req.param("userId"));
  if (!user || !user.is_active) fail(404, "User not found");
  const profilePath = `/u/${encodeURIComponent(user.id)}`;
  const profileUrl = absoluteUrl(c, profilePath);
  return c.html(renderProfilePage({
    id: user.id,
    email: user.email,
    fullName: user.full_name,
    identity: parseJson<Record<string, unknown>>(user.identity_data, {}),
    profileUrl,
    qrSvg: await renderProfileQrSvg(profileUrl),
    qrDownloadUrl: `${profilePath}/qr.svg`,
  }));
});

app.get("/u/:userId/qr.svg", async (c) => {
  const user = await userById(c.env.DB, c.req.param("userId"));
  if (!user || !user.is_active) fail(404, "User not found");
  return svgAttachment(await renderProfileQrSvg(absoluteUrl(c, `/u/${encodeURIComponent(user.id)}`)), `pidp-${user.id}-qr.svg`);
});

app.get("/users/:userId", async (c) => {
  const userId = c.req.param("userId");
  return c.redirect(`/u/${encodeURIComponent(userId)}`, 308);
});

app.get("/sites/:websiteSlug/users/:websiteUserId/profile", async (c) => {
  const website = await websiteBySlug(c.env.DB, normalizeSlug(c.req.param("websiteSlug")));
  if (!website) fail(404, "Website not found");
  const websiteUser = await websiteUserById(c.env.DB, website.id, c.req.param("websiteUserId"));
  if (!websiteUser || !websiteUser.is_active) fail(404, "Website user not found");
  const profilePath = `/sites/${encodeURIComponent(website.slug)}/users/${encodeURIComponent(websiteUser.id)}/profile`;
  const profileUrl = absoluteUrl(c, profilePath);
  return c.html(renderProfilePage({
    id: websiteUser.id,
    email: websiteUser.email,
    fullName: websiteUser.full_name,
    identity: parseJson<Record<string, unknown>>(websiteUser.identity_data, {}),
    schema: schemaWithSystemFields(parseJson<Record<string, WebsiteSchemaField>>(website.user_schema, SYSTEM_SCHEMA_FIELDS)),
    titleSuffix: website.name,
    profileUrl,
    qrSvg: await renderProfileQrSvg(profileUrl),
    qrDownloadUrl: `${profilePath}/qr.svg`,
  }));
});

app.get("/sites/:websiteSlug/users/:websiteUserId/profile/qr.svg", async (c) => {
  const website = await websiteBySlug(c.env.DB, normalizeSlug(c.req.param("websiteSlug")));
  if (!website) fail(404, "Website not found");
  const websiteUser = await websiteUserById(c.env.DB, website.id, c.req.param("websiteUserId"));
  if (!websiteUser || !websiteUser.is_active) fail(404, "Website user not found");
  const profilePath = `/sites/${encodeURIComponent(website.slug)}/users/${encodeURIComponent(websiteUser.id)}/profile`;
  return svgAttachment(await renderProfileQrSvg(absoluteUrl(c, profilePath)), `pidp-${website.slug}-${websiteUser.id}-qr.svg`);
});

app.post("/auth/avatar/upload-url", async (c) => {
  if (!c.env.AVATARS) fail(503, "R2 avatar bucket not configured");
  const payload = await verifyJwt(c.env, bearerToken(c));
  const objectKey = `avatars/${payload.sub}/${crypto.randomUUID()}.png`;
  const publicBase = (c.env.PUBLIC_R2_BASE_URL || new URL(c.req.url).origin).replace(/\/+$/g, "");
  return c.json({
    upload_url: `/auth/avatar/upload/${objectKey}`,
    public_url: `${publicBase}/${objectKey}`,
    object_key: objectKey,
  });
});

app.put("/auth/avatar/upload/*", async (c) => {
  if (!c.env.AVATARS) fail(503, "R2 avatar bucket not configured");
  await verifyJwt(c.env, bearerToken(c));
  const objectKey = c.req.path.replace("/auth/avatar/upload/", "");
  if (!objectKey.startsWith("avatars/")) fail(422, "Invalid avatar object key");
  await c.env.AVATARS.put(objectKey, c.req.raw.body, { httpMetadata: { contentType: c.req.header("content-type") || "image/png", cacheControl: "public, max-age=31536000, immutable" } });
  return c.json({ object_key: objectKey });
});

app.post("/profile/avatar", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const payload = await readJson<Record<string, unknown>>(c);
  const avatarUrl = String(payload.avatar_url || "").trim();
  const objectKey = String(payload.object_key || "").trim();
  if (!avatarUrl || !objectKey) fail(422, "avatar_url and object_key are required");
  const identity = parseJson<Record<string, unknown>>(owner.identity_data, {});
  identity.avatar_url = avatarUrl;
  identity.avatar_object_key = objectKey;
  identity.avatar_source = "uploaded";
  await c.env.DB.prepare("UPDATE users SET identity_data = ? WHERE id = ?").bind(json(identity), owner.id).run();
  return c.json({ avatar_url: avatarUrl, avatar_object_key: objectKey });
});

app.post("/websites", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const row = await createWebsiteFromPayload(c.env, owner, await readJson(c), 403);
  return c.json(websitePublic(row));
});

app.get("/websites", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const rows = await all<WebsiteRow>(c.env.DB.prepare("SELECT * FROM websites WHERE owner_id = ? ORDER BY created_at").bind(owner.id));
  return c.json(rows.map(websitePublic));
});

app.get("/websites/:websiteId", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  return c.json(websitePublic(await ownedWebsite(c.env, owner.id, c.req.param("websiteId"))));
});

app.put("/websites/:websiteId/schema", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const website = await ownedWebsite(c.env, owner.id, c.req.param("websiteId"));
  const payload = await readJson<{ fields?: Record<string, WebsiteSchemaField> }>(c);
  const schema = normalizeWebsiteSchema(payload.fields || {});
  await c.env.DB.prepare("UPDATE websites SET user_schema = ? WHERE id = ?").bind(json(schema), website.id).run();
  return c.json(websitePublic((await websiteById(c.env.DB, website.id))!));
});

app.put("/websites/:websiteId/auth-config", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const website = await ownedWebsite(c.env, owner.id, c.req.param("websiteId"));
  const payload = await readJson<Record<string, unknown>>(c);
  await c.env.DB.prepare("UPDATE websites SET login_hosts = ?, allowed_redirect_origins = ? WHERE id = ?")
    .bind(json(normalizeHostList(payload.login_hosts)), json(normalizeOriginList(payload.allowed_redirect_origins)), website.id).run();
  return c.json(websitePublic((await websiteById(c.env.DB, website.id))!));
});

app.put("/websites/:websiteId/branding", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const website = await ownedWebsite(c.env, owner.id, c.req.param("websiteId"));
  await c.env.DB.prepare("UPDATE websites SET branding = ? WHERE id = ?").bind(json(normalizeBranding(await readJson(c))), website.id).run();
  return c.json(websitePublic((await websiteById(c.env.DB, website.id))!));
});

app.get("/websites/:websiteId/users", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const website = await ownedWebsite(c.env, owner.id, c.req.param("websiteId"));
  const rows = await all<WebsiteUserRow>(c.env.DB.prepare("SELECT * FROM website_users WHERE website_id = ? ORDER BY created_at").bind(website.id));
  return c.json(rows.map(websiteUserPublic));
});

app.post("/websites/:websiteId/users", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const website = await ownedWebsite(c.env, owner.id, c.req.param("websiteId"));
  const payload = await readJson<Record<string, unknown>>(c);
  const count = await countWhere(c.env.DB, "SELECT count(*) AS n FROM website_users WHERE website_id = ?", website.id);
  if (count >= website.max_users) fail(403, `Website user limit reached (${website.max_users})`);
  const email = String(payload.email || "").trim().toLowerCase();
  if (!email || !payload.password) fail(422, "email and password are required");
  if (await websiteUserByEmail(c.env.DB, website.id, email)) fail(409, "Website user already exists");
  const schema = schemaWithSystemFields(parseJson<Record<string, WebsiteSchemaField>>(website.user_schema, SYSTEM_SCHEMA_FIELDS));
  const identityData = validateIdentityData(payload.identity_data, schema);
  const id = crypto.randomUUID();
  const createdAt = nowIso();
  await c.env.DB.prepare(
    "INSERT INTO website_users (id, website_id, email, hashed_password, full_name, identity_data, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
  ).bind(id, website.id, email, await hashPassword(String(payload.password)), payload.full_name ? String(payload.full_name) : null, json(identityData), createdAt).run();
  return c.json(websiteUserPublic((await websiteUserById(c.env.DB, website.id, id))!));
});

app.put("/websites/:websiteId/users/:websiteUserId", async (c) => {
  const owner = await currentOwner(c.env, bearerToken(c));
  const website = await ownedWebsite(c.env, owner.id, c.req.param("websiteId"));
  const websiteUser = await websiteUserById(c.env.DB, website.id, c.req.param("websiteUserId"));
  if (!websiteUser) fail(404, "Website user not found");
  const payload = await readJson<Record<string, unknown>>(c);
  const fullName = "full_name" in payload ? String(payload.full_name || "") : websiteUser.full_name;
  const isActive = "is_active" in payload ? (payload.is_active ? 1 : 0) : websiteUser.is_active;
  const identityData = "identity_data" in payload
    ? validateIdentityData(payload.identity_data, schemaWithSystemFields(parseJson<Record<string, WebsiteSchemaField>>(website.user_schema, SYSTEM_SCHEMA_FIELDS)))
    : parseJson<Record<string, unknown>>(websiteUser.identity_data, {});
  await c.env.DB.prepare("UPDATE website_users SET full_name = ?, is_active = ?, identity_data = ? WHERE id = ?")
    .bind(fullName || null, isActive, json(identityData), websiteUser.id).run();
  return c.json(websiteUserPublic((await websiteUserById(c.env.DB, website.id, websiteUser.id))!));
});

app.post("/websites/:websiteSlug/auth/register", async (c) => {
  const website = await websiteBySlug(c.env.DB, normalizeSlug(c.req.param("websiteSlug")));
  if (!website) fail(404, "Website not found");
  const payload = await readJson<Record<string, unknown>>(c);
  const count = await countWhere(c.env.DB, "SELECT count(*) AS n FROM website_users WHERE website_id = ?", website.id);
  if (count >= website.max_users) fail(403, `Website user limit reached (${website.max_users})`);
  const email = String(payload.email || "").trim().toLowerCase();
  if (!email || !payload.password) fail(422, "email and password are required");
  if (await websiteUserByEmail(c.env.DB, website.id, email)) fail(409, "Website user already exists");
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    "INSERT INTO website_users (id, website_id, email, hashed_password, full_name, identity_data, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
  ).bind(id, website.id, email, await hashPassword(String(payload.password)), payload.full_name ? String(payload.full_name) : null, json(validateIdentityData(payload.identity_data, schemaWithSystemFields(parseJson(website.user_schema, SYSTEM_SCHEMA_FIELDS)))), nowIso()).run();
  await sendVerification(c.env,(await websiteUserById(c.env.DB,website.id,id))!,website.slug);
  return c.json(websiteUserPublic((await websiteUserById(c.env.DB, website.id, id))!));
});

app.post("/websites/:websiteSlug/auth/token", async (c) => {
  const website = await websiteBySlug(c.env.DB, normalizeSlug(c.req.param("websiteSlug")));
  if (!website) fail(404, "Website not found");
  const payload = await readJson<Record<string, unknown>>(c);
  const websiteUser = await websiteUserByEmail(c.env.DB, website.id, String(payload.email || "").trim().toLowerCase());
  if (!websiteUser || !(await verifyPassword(String(payload.password || ""), websiteUser.hashed_password))) fail(401, "Invalid credentials");
  if (!websiteUser.is_active) fail(403, "Website user is inactive");
  requireVerifiedEmail(c.env,websiteUser);
  return c.json({ access_token: await createWebsiteUserToken(c.env, websiteUser), token_type: "bearer" });
});

app.get("/websites/:websiteSlug/auth/me", async (c) => {
  const website = await websiteBySlug(c.env.DB, normalizeSlug(c.req.param("websiteSlug")));
  if (!website) fail(404, "Website not found");
  const payload = await verifyJwt(c.env, bearerToken(c));
  if (payload.actor_type !== "website_user" || payload.website_id !== website.id) fail(403, "Token does not belong to this website");
  const user = await websiteUserById(c.env.DB, website.id, payload.sub);
  if (!user) fail(404, "Website user not found");
  return c.json(websiteUserPublic(user));
});

app.get("/auth/:provider/login", oauthLogin);

app.get("/auth/:provider/callback", oauthCallback);

export default Object.assign(app, {
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext) {
    ctx.waitUntil(runRetention(env.DB, controller.scheduledTime).then(counts => {
      console.info(JSON.stringify({event:'pidp.retention',counts,backlog:Object.values(counts).some(n=>n===500)}));
    }).catch(() => { console.error(JSON.stringify({event:'pidp.retention',outcome:'error'})); throw new Error('Retention cleanup failed'); }));
  }
});
