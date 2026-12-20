# Account authorization in both PIdP backends

The Python server (`mcp_authorization.py`) and Worker
(`serverless/src/mcpAuthorization.ts`) implement the same account authorization
contract. Configured resources use the deployed portal login and show the signed-in account,
client, resource and requested permissions before consent. Neither a client ID nor
OAuth consent grants organization membership or event-management permissions.

Both backends expose authorization-server discovery, authorization, token,
introspection, revocation and account connections endpoints documented in
`serverless/MCP_AUTHORIZATION.md`. Both use ES256 access tokens lasting five
minutes, rotating refresh tokens with a 30-day absolute grant lifetime, two-minute
one-use codes, PKCE S256, resource binding, and session-bound consent. Replayed
refresh tokens revoke the grant. Disable accounts or revoke connections to deny
refresh and introspection immediately. OrgPortal must enable introspection.

The Python server keeps its existing `pidp_token` session cookie; the Worker keeps
`pidp_session`. Sessions are not interchangeable across deployments. Identity
namespaces are `owner:<id>` and `website:<website-id>:<id>` in both implementations.
OrgPortal's explicit subject mapping must point to the same existing account; do
not map by email or silently assign administrator privileges.

## Central identity and personal data

PIdP owns the persisted `account_identity_links` registry. Linking requires
successful authentication to both the primary PIdP account and the website-member
account. Email, provider metadata, and editable profile fields never auto-link
accounts. Open `/auth/account-links/connect?app=orgportal` in the same browser
to authenticate both accounts, review the identities, and confirm the link.
The API equivalent is `/auth/account-links/preview` and `/apply` with both
session proofs and a one-use, ten-minute receipt.

Regular portal SSO shows an account-linking page when a primary account has no
linked portal member. Users can authenticate both accounts and confirm the link,
or sign in to the portal separately. Linking uses the normal password/social
sign-in page. The original SSO ticket is carried through confirmation, validated
against its application, expiry, and allowed portal origin, then resumed to the
saved destination. No identity link or portal session is created by viewing the
recovery page.

Legacy sign-in requests for `codecollective.us/p/auth/callback` restart on
`orgportal.cc/pidp/auth/sso/start` before creating a browser-bound ticket. PIdP
then authenticates and returns to the OrgPortal root callback with the saved
destination. The existing `code-collective` application slug identifies the
account namespace; it does not select the portal destination.

`GET /auth/me` returns `id` and `canonical_user_id` for the person, plus
`account_id` and `account_subject` for the credential's original namespace.
Linked sign-ins share name, avatar, personal fields, and theme preferences.
Website roles and custom data stay with the website account; a website credential
cannot administer PIdP owner websites or acquire system-administrator privileges.
OAuth `sub`, issuer, audience, scopes, and grants retain their original semantics.
Introspection returns the verified canonical person separately from `sub`.
Inactive source accounts and inactive canonical identities fail closed.

OrgPortal uses the canonical person for live membership authorization, private
tasks, onboarding, and availability. Existing duplicate memberships require
`POST /api/identity-membership/:organizationId/preview`, followed by `/apply` with
`sourceAccountId`, the unchanged receipt, and `confirm: true`. The portal verifies
the link with PIdP and records the consolidation in its audit log.

Apply Worker migration `0010_account_identity_links.sql` before deploying PIdP.
Python deployments run `python scripts/migrate_account_identity.py`.
Release PIdP before the shared OrgPortal Worker through CodeCollective.

The portal handoff creates a separate `__Host-pidp_mcp_session` cookie on the
issuer in both runtimes. It does not copy, replace, or broaden the portal session.

## Portal browser login

Configure `MCP_OAUTH_PORTALS_JSON` with operator-controlled mappings from each
MCP resource to its deployed portal confirmation page:

```json
{
  "https://medtech.social/api/org/mcp": {
    "name": "MedTech",
    "loginUrl": "https://medtech.social/users/mcp-connect"
  }
}
```

The URL must be HTTPS, without credentials, query or fragment, and end in
`/users/mcp-connect` (a `/p/` mount is supported). Dynamic clients cannot set
these mappings. Apply Worker migration `0008_mcp_login_handoff.sql`, or run the
Python OAuth migration helper, before enabling the mapping. Release OrgPortal's
confirmation route through CodeCollective before enabling the PIdP mapping.

1. PIdP validates the client's authorization request and stores a ten-minute
   login handoff, binding it to a random, host-only HttpOnly browser cookie.
2. The browser visits the configured portal route. Its existing authenticated
   route guard uses the normal social/password login and preserves the return path.
3. The portal automatically bridges the authenticated account to the single
   PIdP account-and-permissions review. Its same-origin `/pidp/oauth/mcp/handoff` POST uses the existing
   HttpOnly portal session. PIdP checks the configured portal Origin and active
   account; neither bearer tokens nor a client-supplied identity are accepted.
4. PIdP returns a one-use code, valid for at most two minutes. Only the original
   issuer browser can redeem it at `/oauth/mcp/resume`. The stored namespaced
   subject becomes a ten-minute, resource-bound MCP browser session, not a normal
   portal session or API access token. Owner and website-user subjects are retained
   exactly as authenticated by the portal; no email-based remapping takes place.
5. PIdP resumes the original authorization request and shows the signed-in
   account, requested permissions, account-switching link, and Allow/Deny actions
   together. Explicit Allow access is still required before issuing the client's PKCE-bound authorization code. Existing membership,
   scope, introspection and preview/apply requirements remain unchanged.

Login records and codes are hashed and atomically claimed. Login creation is
bounded to 20 pending records per browser, 30 starts per IP per hour, 1,000 starts
globally per hour, and 10,000 pending records globally. Expired records are pruned.
The Python service must receive a trusted ASGI peer address for its IP limit.
The portal proxy must preserve the browser Origin and forward the portal cookie;
do not replace either with a service credential or broadly enable credentialed CORS.

`prompt=login` returns through portal sign-in even when an MCP browser session
exists. Account switching is offered on the combined PIdP permissions review. Expired or consumed links require a fresh login from the MCP client.
`/oauth/mcp/connections` uses the same bridge when a session is absent; operators
with multiple portal mappings must select a resource using its `resource` query.
Resources without a mapping retain the existing PIdP login path for compatibility.

## Automatic MCP client registration

For compatibility with clients that omit the OAuth `resource` parameter, both
runtimes infer it only when the client has exactly one permitted resource. This
applies to authorization and authorization-code exchange; explicit mismatches
and ambiguous missing resources are rejected. Token audiences remain bound to
the authorized resource.

With `MCP_OAUTH_DYNAMIC_REGISTRATION=true` and migration
`0007_mcp_client_registration.sql` applied, discovery advertises
`/oauth/mcp/register` for OAuth Dynamic Client Registration. Python uses the same
flag and creates the additional tables with `scripts/migrate_mcp_oauth.py`.
This supports standards-compliant desktop and hosted MCP clients without
overwriting the existing confidential client registrations.

Clients may register `none`, `client_secret_basic`, or `client_secret_post`.
Callbacks must be exact HTTPS URLs, or literal loopback HTTP URLs for public
clients. Only loopback ports may vary. Registration does not issue account access:
every connection still requires browser login, explicit consent, S256 PKCE,
resource binding and OrgPortal's account/organization permissions. No client
metadata URLs or logos are fetched. Self-reported client names and the callback
are identified on the consent screen. Confidential secrets are returned only at
registration and stored hashed.

Registration is limited to 10 requests per client IP per hour and 100 globally
per hour, with a maximum of 10,000 registrations. IPs are hashed; old rate-limit
rows are pruned. Python uses the trusted ASGI peer address (configure the proxy
trust boundary correctly); Cloudflare uses `CF-Connecting-IP`. Disabling the flag
also disables dynamically registered clients. Operators can revoke an individual
registration with its `revoked` field; existing account connections remain
user-revocable through the connections page.

For Codex:

```sh
codex mcp add medtech --url https://medtech.social/api/org/mcp
codex mcp login medtech --scopes org:events.read,org:events.write,org:portal.read,org:portal.write
```

For ChatGPT and other MCP clients, add the same server URL and choose OAuth.
Clients supporting Dynamic Client Registration can register their own callback.
Clients that require manual registration can continue using the configured client
list. Compatibility is protocol-based; only Codex is being connected in this
release, not every client product.

## Manual Native Uploader Registration

Merge this client into `MCP_OAUTH_CLIENTS_JSON` in the active PIdP deployment,
preserving existing clients. Client registration is operator-managed; the client
ID is public and no secret is distributed with the uploader.

```json
{
  "orgportal-local-upload": {
    "name": "OrgPortal local image upload",
    "tokenEndpointAuthMethod": "none",
    "redirectUris": ["http://127.0.0.1/callback"],
    "resources": ["https://medtech.social/api/org/mcp"],
    "scopes": ["org:events.read", "org:events.write"]
  }
}
```

Public clients must use literal loopback IP callbacks. Matching permits only the
port to vary; the requested callback including port is bound to the issued code.
No wildcard hosts, localhost DNS, callback query strings, fragments or embedded
credentials are allowed. Existing confidential clients keep HTTPS callbacks and
their current client-secret authentication. All clients require PKCE.

The shared `tests/oauth_redirect_cases.json` is executed by both test suites.
The native-app design follows https://www.rfc-editor.org/rfc/rfc8252.

## Configuration and release

Before uploading a Worker, run `npm run check:oauth-config` in `serverless`.
Wrangler's build command also runs this check. It exercises discovery with the
configured public resource additions and synthetic credentials, catching resource
scopes that the candidate code does not implement. It does not read production
secrets or create grants. For a built bundle, use
`node --import tsx scripts/check-oauth-config.mjs --bundle /path/to/candidate.mjs`;
`--config /path/to/config.json` can supply a JSON object containing `vars`.
This check complements live discovery and authenticated account verification.

On 2026-11-16, the November 9 production bundle was found to omit the already
configured `genomics:data` scope. Configuration validation consequently returned
`authorization_server_not_configured` for all OAuth clients. A verified one-line
bundle repair restored the scope while inheriting all 39 bindings from the
previous active version. Version `1fc1d5b5-4f3e-4c2e-aabd-10afb71bc592` serves the
repair; the embedded build commit still identifies the original November 9
bundle. Bundle fingerprints, local checks and live verification are recorded in
`serverless/test/oauth-repair.test-log.jsonl`.

Both implementations use `MCP_OAUTH_ISSUER`, `MCP_OAUTH_PRIVATE_JWK`,
`MCP_OAUTH_PUBLIC_JWKS`, `MCP_OAUTH_CLIENTS_JSON` and `MCP_OAUTH_RESOURCES_JSON`.
Use the existing secret manager. Never put signing keys or client/resource secrets
in source, command arguments, or chat. Preserve the currently deployed issuer,
signing keys and registrations when adding a client.

For Python, run `python scripts/migrate_mcp_oauth.py` against the intended database
as an explicit release step. It creates only the OAuth tables and indexes;
`AUTO_CREATE_TABLES` need not be enabled. The Worker uses D1 migrations 0006-0008.
The schemas share names and semantics but use their own backend databases.
Do not load balance OAuth traffic across independent grant databases, or switch
backends without migrating grants and preserving keys. Otherwise reconnect users.

Python's JWKS endpoint publishes OAuth ES256 public keys alongside its existing
session-verification keys. No private key material is returned.

Release PIdP through its own deployment path, then release OrgPortal through
CodeCollective. MedTech deployment must not deploy either backend. Before enabling
uploads, verify discovery advertises `none`, register the client and resource,
configure OrgPortal subject mappings/introspection, and test browser consent,
permission denial, one approved gallery upload, and account revocation.

## Tests

The login handoff is covered by both OAuth suites, a real-PostgreSQL atomic-claim
test, and OrgPortal's `web/tests/e2e/mcp-login.spec.ts` on desktop and mobile.
Browser tests mock authentication and provider responses; a real user's final
social sign-in and consent remain a separate production acceptance step.

PIdP also has a Chromium consent-form regression, including a real loopback
callback and revocation POST. Run from `serverless/`:

```sh
npx playwright install chromium
npm run test:browser
```

Consent pages use `Referrer-Policy: same-origin`, not `no-referrer`: Chromium
otherwise sends `Origin: null` on form POSTs and the CSRF check rejects them.
The consent CSP permits only self and the validated callback origin for
`form-action`, because Chromium also checks the post-consent redirect against
that directive. Callback URI validation, same-origin POST checks, and one-use
session-bound consent receipts remain required. Cross-site referrers are omitted.

Consent presentation is shared in `shared/mcp-consent.json`, rendered by
`consent_page.py` and `serverless/src/consentPage.ts`. The trusted MedTech host
uses the existing Baltimore MedTech logo and branding; other portals retain
their configured name. Inline CSS is authorized by its SHA-256 CSP hash, with
no inline scripts or unsafe-inline exception. The browser test checks desktop
and mobile layout, logo loading, and continued form/callback operation.

### Production release: 2026-09-17

- CodeCollective frontend: `3525612c-f95f-4230-a75a-87824e2868ee`.
- PIdP Worker: `a6882337-f566-472c-8df6-08abc270713b` (includes MedTech consent
  branding and the browser Origin/callback-CSP corrections).
- D1 migration 0008 applied; MedTech's mapping above enabled with existing
  variables and signing/client secrets preserved.
- Live MedTech login renders its branding, Google and GitHub options, and the
  MCP return route at desktop and mobile sizes. User consent is not automated.
- Codex completed the real browser authorization and reported a successful
  login to `medtech`. This verifies OAuth login, not event-management permissions
  or gallery uploads; OrgPortal's subject mapping and permissions still apply.
- The Python implementation is tested, not deployed by this Worker release.

Use Python 3.11+ with the project's requirements installed:

```sh
python -m pip install -r requirements-test.txt
python -m unittest discover -s tests -p 'test_mcp_authorization.py' -v
python -m unittest discover -s tests -p 'test_smoke.py' -v
cd serverless
node --import tsx --test test/mcp-authorization.test.mjs
npx tsc --noEmit
```

Local authorization tests exercise real SQLite code/grant SQL and signed JWTs.
Python identity-session checks are tested separately from the OAuth state machine.
`tests/test_mcp_postgres.py` additionally tests schema creation, concurrent code
redemption and refresh replay on PostgreSQL. Set `PIDP_OAUTH_TEST_DATABASE_URL`
to an isolated loopback database named `oauth_test` and run that test explicitly;
it creates and removes its own schema. It skips when the variable is absent.
Production acceptance must still exercise real account login on the Python
deployment and the Worker deployment.

## Cross-domain browser single sign-on

Portal sign-in starts at the same-origin `/pidp/auth/sso/start` proxy. PIdP sets a
ten-minute host-only HttpOnly browser cookie, records its hash and the validated
application/return origin, and redirects to the canonical issuer. The issuer
reuses its active session only when its account namespace matches the requesting
application. Otherwise it uses existing PIdP email or social sign-in.

PIdP returns a random, two-minute one-use code to `/pidp/auth/sso/complete`. Redemption
requires the initiating browser cookie and exact destination origin, then
atomically consumes the request and creates a separate host-only portal session.
Bearer tokens never appear in browser URLs. Existing organization permissions
and MCP resource-bound OAuth scopes are unchanged. Local logout removes the
local session; the central PIdP session continues until signed out at PIdP.

Configure `PUBLIC_BASE_URL`, `PORTAL_SSO_APP_SLUG` and the explicit
`PORTAL_AUTH_ORIGINS` allowlist; include each service's origin. A known website
application requires website-user accounts in that website namespace. The
configured application retains the existing owner namespace if no website is
registered for it. No accounts or memberships are copied or inferred from email.

Apply Worker migration `0009_portal_sso.sql`. For Python/PostgreSQL run
`python scripts/migrate_portal_sso.py` before starting the updated application.
Sessions remain local to each runtime deployment; SSO requires all participating
services to use the same live PIdP instance.

Portal SSO requires the configured `PORTAL_SSO_APP_SLUG` to name an existing
PIdP website application. A missing application returns
`application_not_registered` (503), before creating a login handoff. Register
that application through PIdP's authenticated owner API (`POST /websites`) and
configure its login hosts and return origins. Portal sign-in uses that
application's member namespace throughout; unregistered applications never
substitute an owner account. Existing identities and organization membership
must be linked explicitly, with no privilege mapping inferred from email.


Native public OAuth connections (`tokenEndpointAuthMethod: none`) persist until
explicit revocation or account/client/resource invalidation. Their grant uses
`expires_at = 0`; access tokens still expire after five minutes and refresh tokens
still rotate once. Existing active native grants become persistent on the next
successful refresh. Expired and revoked grants are never revived. Confidential
clients retain their existing 30-day grant expiry. Persistent grants remain visible
in Connected apps and can be revoked individually.

### Explicit system-administrator MCP consent

An administrator may request `account=system_admin` in an OAuth authorization
request. This explicit flow uses the active primary PIdP account and verifies its
system-admin authority before displaying consent and again at consent submission.
Normal portal connections retain their website identity flow. A website account
cannot select this mode based on matching UUIDs, emails, profile fields or links.

Protected live token introspection includes `is_sysadmin`, computed from the
active primary account and PIdP's administrator configuration. Website grants
always report false. Role removal is visible without issuing a new access token.
OrgPortal applies this verified authority to catalog profile management while
preserving portal scopes, resource restrictions and preview/apply receipts.

The normative separation and rollout checklist is
[Portal identity boundaries](PORTAL_IDENTITY_BOUNDARIES.md). Account namespaces,
portal products, hostnames, and deployment owners are separate concepts.

## Anonymous live statistics

Both runtimes instrument fixed OAuth/provider endpoint stages and expose private aggregate counts at `/admin/oauth-statistics?days=1|7|30` to a live primary system administrator. Stored rows contain only UTC date, allowlisted stage/outcome, count, summed duration and maximum duration. No account/client IDs, emails, IP addresses, raw redirects, secrets, authorization codes, arguments, responses or token material are retained. Consent denials and redirects are distinct from successful responses and errors; token exchanges/refreshes are combined. These are operational request counts, not proof of end-to-end success or unique users.

`oauth_live_statistics` expires after 30 UTC dates through bounded retention; reads exclude dates outside the requested window. Reapply retention before serving restored backups. The store is private and must not be added to public exports or identity-linked history. Telemetry failures preserve the original auth response and emit only a sanitized availability warning. Python Base metadata registers the table; serverless migration 0014 creates the matching D1 schema. OrgPortal displays this endpoint alongside its own MCP counters. Each repository requires its own reviewed schema change and release. No tests, migrations or deployment were run for this addition under the user's current instruction.

## Native desktop browser sign-in

Portal SSO supports an external-browser handoff without changing account namespaces
or granting organization permissions. A registered portal calls `/auth/sso/start`
with its existing `app` and validated `next`, plus `redirect_uri`,
`code_challenge_method=S256`, a 43-character SHA-256 base64url `code_challenge`,
and a 43–128-character base64url `state`. The callback must be exactly
`http://127.0.0.1:PORT/callback`, with no credentials, query or fragment.

PIdP keeps the initiating app's HTTP-only browser cookie and returns JSON containing
`authorization_url`, `request`, and `expires_in`. The app opens that authorization
URL in the system browser. After normal PIdP password or social authentication,
PIdP sends a two-minute, one-use code and the original state to the loopback listener.
The listener checks its state and request ID, then the initiating app posts JSON
`request`, `code`, and `code_verifier` to its portal's `/pidp/auth/sso/complete`.
PIdP checks S256 PKCE, the initiating cookie, registered origin and active account,
then returns JSON `next` and sets the normal remembered-session cookie. GET
redemption cannot consume native codes, including after proof metadata expires.
The external browser receives neither the app's cookie nor API tokens.

`portal_desktop_requests` holds only callback URL, challenge, state, opaque request
ID and expiry. Requests expire after ten minutes; successful redemption removes
both handoff records. Each new SSO start removes expired records. Abandoned rows
are therefore physically deleted on the next SSO start, not by a background timer.
The verifier and credentials are never persisted in this table or emitted to logs.
Backups may contain transient metadata; expiry checks still apply after a restore.
Do not include this transient table in application-data exports.

Python local deployments with `AUTO_CREATE_TABLES` create this new table at startup.
Worker releases require migration `0015_portal_desktop_auth.sql` first. Do not
advertise this capability as deployed until the owning PIdP release is verified.

## Local camera challenge evaluation

The PIdP identity lab includes a loopback-only, in-house guided camera exercise.
It uses a pinned MediaPipe Face Landmarker to observe a mouth opening and a
randomly directed head turn in a random order. It processes frames in the browser, starts only after explicit camera
permission, and stops capture on cancellation, timeout, completion, or leaving
the page. The lab has no upload endpoint, account integration, or approval key.

```sh
cd serverless
npm ci
mkdir -p ../.local/liveness-lab
curl --fail --location https://storage.googleapis.com/mediapipe-models/face_landmarker/face_landmarker/float16/1/face_landmarker.task \
  --output ../.local/liveness-lab/face_landmarker.task
node identity-lab/liveness/server.mjs
```

Open `http://127.0.0.1:8892/`. The server checks the model fingerprint at
startup. The lab requires a local browser with camera access and WebAssembly.
Use synthetic inputs or consenting participants. The lab records no video,
landmarks, biometric templates, or account results.

### Android on-device capture

The Android capture app packages the same challenge, model, and measurement UI.
Its WebView serves only bundled assets, grants camera access only to that local
origin after Android permission approval, and stops capture when the app leaves
the foreground. The app has no internet or microphone permission.

After the model and serverless dependencies are in place, use JDK 21, Gradle
8.14.3, Android SDK Platform 36, and Build Tools 35.0.0 to build and install a
debug APK on a connected device:

```sh
gradle -p android assembleDebug
adb install -r "android/build/outputs/apk/debug/PIdP Capture-debug.apk"
```

Open **PIdP Capture**. The MediaPipe jaw score and inner-lip gap divided by
mouth width update in the camera view. The head-turn readout uses the face-pose
transform to show estimated yaw in degrees. The exercise requires one face in
frame with sufficient landmark coverage and a usable pose, then a turn of at
least 22° and a return within 10° of center. These are prototype thresholds. A completed check shows a confirmation
and saves the next due date on the device, one calendar month after completion.
The local schedule is for the research exercise.
Production Play Integrity and the authenticated review flow are pending.
Routine frames and measurements should stay on-device. Reserve server-side
media processing for explicit review of initial enrollment, recovery, or
inconclusive higher-risk cases. A retry after a poor capture can stay local.
The server remains responsible for session integrity and account decisions.

### Production acceptance

A completed movement challenge is a research observation. An independently
evaluated presentation attack detector, an independently evaluated identity
matching system where applicable, and separate sensor and media integrity
controls are required before this can be used for remote proofing. The browser
lab does not produce any production evidence.

Use [NIST SP 800-63A-4](https://pages.nist.gov/800-63-4/sp800-63a/ial-general/)
to set the production acceptance criteria for the selected assurance level.
For remote biometric collection and comparison, independently test
presentation attack detection under ISO/IEC 30107-3:2023 and demonstrate an
impostor attack presentation accept rate below 0.07. Test genuine and manipulated
media separately, document false positive and false negative rates, and assess
operational performance across the expected users and devices. Publish the
required performance summaries.

Bind any production capture to a short-lived, single-use, authenticated session
on a protected channel. Require documented sensor integrity and media analysis
controls before accepting results. For identity proofing, validate the relevant
identity evidence separately. Provide a trained, accessible alternative for
people who cannot complete the capture. Obtain explicit consent and publish
retention, deletion, and redress procedures before collecting biometric data.
Keep approval and account claims disabled until those controls and the
appropriate evaluation evidence are available.

### Reproduce the public-data baseline

Use the five `Screen` clips from [Axon Labs’ CC BY 4.0 display-replay sample](https://huggingface.co/datasets/AxonData/Display_replay_attacks/tree/f5560f659e185ded62c2f09ff502426b0588406e)
and `eyeblink8.zip` from [Fogelton and Benešová’s GPLv3 Eyeblink8 dataset](https://www.blinkingmatters.com/research).
Put the downloads in `PIdP/.local/liveness-lab/evaluation/input/` with their
original filenames. Eyeblink8 archive SHA-256 is
`856cb82f3437f3c0d94633027cb74cf74186920ca5926aeebb630d715eba9295`.

From `serverless/`, with the lab server running on port 8892, run:

```sh
evaluation=../.local/liveness-lab/evaluation
python3 identity-lab/liveness/prepare-evaluation.py "$evaluation"
LIVENESS_LAB_URL=http://127.0.0.1:8892/ node identity-lab/liveness/evaluate.mjs "$evaluation/replay-inputs.json" "$evaluation/replay-results.json"
LIVENESS_LAB_URL=http://127.0.0.1:8892/ node identity-lab/liveness/evaluate.mjs "$evaluation/blink-inputs.json" "$evaluation/blink-results.json"
```

The preparation script requires FFmpeg and FFprobe. The evaluator uses Chromium
and the same pinned model and gesture state machine as the browser
lab. It samples the first 20 seconds of each clip at 80 ms intervals and runs
both prompt orders over the same frames. For Eyeblink8, it aligns sampled
frames to the original tag file, counts a positive when both eyes are tagged
closed, and uses frames outside a tagged blink as the reference negative.
Ambiguous frames within a blink are excluded from the eye metric. Dataset
media and aggregate results stay in the ignored local directory.

Interpret the replay sample as a narrow regression check. Its clips show
screens displaying still selfies, so completion counts do not establish
resistance to replayed prompted motions, injected video, or generated media.
Eyeblink8 records natural blinks without prompts. Its frame-level signal
measurement does not estimate how often a user can complete the full exercise.
Use a separate consented, prompted dataset for that measurement, and keep any
threshold calibration set separate from held-out evaluation data.

The December 19 baseline found a single face in 1,929 of 2,000 Eyeblink8
frames. At the lab's unchanged 0.65 cutoff, 5 of 50 sampled, fully closed-eye
frames reached the cutoff and 0 of 1,771 reference negatives did. No full
challenge completed in the unprompted videos. On the display-replay sample,
0 of 5 clips completed either prompt order, despite a single face being found
in 950 of 954 sampled frames. Neither dataset supports a full prompted
completion or NIST presentation-attack acceptance estimate.
