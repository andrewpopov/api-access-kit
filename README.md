# @andrewpopov/api-access-kit

Pure primitives for opaque, lifecycle-owned API credentials. It issues a secret once,
hashes it for host storage, evaluates exact named scopes and lifecycle state, and
keeps workspace binding explicit. It does not own a database, HTTP framework,
request middleware, user session, or product resource authorization.

## Install

This package is distributed through immutable GitHub tags:

```bash
npm install github:andrewpopov/api-access-kit#v0.9.1
```

## Quick start

```ts
import {
  defineApiScopes,
  defineApiAccessPepperRing,
  issueApiAccessCredential,
  authenticateApiAccessCredential,
  authorizeApiAccess,
} from "@andrewpopov/api-access-kit";

const scopes = defineApiScopes(["example.items.read", "example.items.write"] as const);

// The current pepper is `primary`; keep prior versions here until every
// credential hashed under them has rotated.
const pepperRing = defineApiAccessPepperRing([
  { version: "2026-07", value: process.env.API_ACCESS_PEPPER! }, // host-provided
]);

// Issue once; only `secretHash` is persisted, `issued.secret` is shown to the caller once.
const issued = issueApiAccessCredential({
  id: crypto.randomUUID(),
  ownerId: user.id, // host-provided
  prefix: "example_",
  pepper: pepperRing.primary,
  scopes: scopes.values,
});
await credentialStore.create(issued.credential); // host-provided

// Later, on each request:
const authentication = await authenticateApiAccessCredential({
  rawCredential, // host-provided: the raw secret from the request
  prefix: "example_",
  store: credentialStore, // host-provided: implements ApiAccessCredentialStore
  peppers: pepperRing.values,
});
if (!authentication.ok) throw new UnauthorizedError(authentication.reason); // host-provided

const decision = authorizeApiAccess(authentication.credential, {
  scope: "example.items.write",
  workspaceId,
});
if (!decision.allowed) throw new ForbiddenError(decision.reason); // host-provided

// Step 4 (mandatory, not shown above): authorize the credential's bound
// principal against the host's own resource policy. See "Security boundary".
```

## Security boundary

API access is evaluated in this order:

1. Parse the versioned opaque credential's public id and load the host-owned credential record by index.
2. Select the stored record's pepper version and constant-time verify only the random secret segment.
3. Call `authorizeApiAccess` for exact scope and workspace binding.
4. Authorize the credential's explicitly bound **principal** against the host's resource policy.

Step 4 is mandatory. A scope permits an API operation category; it never grants
access to a product resource by itself. `ownerId` is the accountable issuer and
lifecycle owner; it is not automatically the resource authorization principal.

```ts
const exampleScopes = defineApiScopes([
  "example.items.read",
  "example.items.write",
] as const);

const decision = authorizeApiAccess(credential, {
  scope: "example.items.write",
  workspaceId,
});
if (!decision.allowed) throw new ForbiddenError(decision.reason); // host-provided

const principal = createApiAccessPrincipalBinding({
  credential,
  principalType: "organization",
  principalId: organization.id,
});
// host-provided: the product's own resource-authorization path
await authorization.requireSpace("item.edit", workspaceId, principal.principalId, spaceId, itemId);
```

Step 4 always runs through the host's own resource-authorization path. If a
write also has to go through an authoritative content pipeline (an event log,
a CRDT document, a queue), route the write there rather than replacing it with
a projection written directly through this endpoint.

## Reason codes

`authorizeApiAccess` and `authenticateApiAccessCredential` never throw for an
ordinary deny/reject outcome — they return a discriminated result whose
`reason` names why. A malformed lifecycle timestamp is the same underlying
state at both layers; each layer just names it appropriately for its own
result type (`INVALID` for a post-authentication authorization decision,
`MALFORMED` for an authentication attempt that never resolved to a credential).

### `ApiAccessDenyReason` (from `authorizeApiAccess`)

| Reason | Meaning | Suggested host response |
| --- | --- | --- |
| `REVOKED` | The credential's `revokedAt` is set. | 403 Forbidden |
| `EXPIRED` | The credential's `expiresAt` has passed. | 403 Forbidden |
| `INVALID` | The credential's `expiresAt` is not a well-formed ISO 8601 timestamp. | 403 Forbidden (treat as invalid, not retryable) |
| `WORKSPACE_MISMATCH` | The credential is bound to a `workspaceId` that does not match the request. | 403 Forbidden |
| `SCOPE_DENIED` | The request's `scope` is not in the credential's `scopes`. | 403 Forbidden |

### `ApiAccessAuthenticationFailure` (from `authenticateApiAccessCredential`)

| Reason | Meaning | Suggested host response |
| --- | --- | --- |
| `MALFORMED` | `rawCredential` exceeds `MAX_RAW_CREDENTIAL_LENGTH`, does not parse as `<prefix><id>.<secret>`, the stored record's `formatVersion` is unrecognized, or the stored record's `expiresAt` is not a well-formed ISO 8601 timestamp. | 401 Unauthorized |
| `INVALID_PEPPER_RING` | The `peppers` passed in are empty, blank, or contain duplicate versions. | 500 Internal Server Error (host misconfiguration) |
| `NOT_FOUND` | No credential matches the parsed public id. A comparable dummy hash still runs on this path so a missing credential id is not trivially distinguishable by response timing, but exact timing parity with `HASH_MISMATCH` across hash versions is not guaranteed. | 401 Unauthorized |
| `HASH_MISMATCH` | The credential exists but the secret segment does not verify against its stored hash. | 401 Unauthorized |
| `REVOKED` | The credential's `revokedAt` is set. | 401 Unauthorized |
| `EXPIRED` | The credential's `expiresAt` has passed. | 401 Unauthorized |
| `UNKNOWN_PEPPER_VERSION` | The credential's `pepperVersion` is not present in the supplied pepper ring. | 500 Internal Server Error (rotate/restore the missing pepper) |
| `UNSUPPORTED_HASH_VERSION` | The credential's `hashVersion` is not one of `SUPPORTED_API_ACCESS_HASH_VERSIONS`. | 401 Unauthorized (and alert — this should not be issuable) |

## Issuing a credential

### Organization and service principals

Do not create a synthetic bot user for every API key just to route a key through
user-membership authorization. Persist a host-owned
`ApiAccessPrincipalBinding` for each credential and evaluate it directly in
the product's organization and resource policy. The binding records a
credential's authorization principal separately from the accountable issuer:

```ts
const binding = createApiAccessPrincipalBinding({
  credential: issued.credential,
  principalType: "organization",
  principalId: organization.id,
});
await credentialStore.create(issued.credential);
await principalBindingStore.insert({
  ...binding,
  projectScopes: [project.id], // host-defined, immutable resource scope
  projectRole: "MEMBER",      // host-defined role, never inferred from issuer
});
```

At request time, authenticate the credential first, then load the binding and
enforce in order: credential lifecycle → exact operation scope → organization
binding → resource scope → role. The issuer may manage lifecycle actions but
must not silently grant every permission that the issuer personally has. Never
issue `OWNER` to a non-human credential unless the host has an explicit,
reviewed need; prefer named resources and the lowest role. Retire legacy
synthetic users only after preserving any audit/agent history that references
them.

```ts
const issued = issueApiAccessCredential({
  id: crypto.randomUUID(),
  ownerId: user.id,
  workspaceId,
  prefix: "example_",
  pepper: { version: "2026-07", value: process.env.API_ACCESS_PEPPER! },
  scopes: ["example.items.read", "example.items.write"],
  expiresAt,
});

await credentialStore.create(issued.credential); // stores only `secretHash`
return issued.secret; // reveal once, never list it again
```

The v1 wire format is `<prefix><id>.<random-secret>`, for example
`example_credential-1.abc…`. The id is public indexed metadata; only the random
secret segment authenticates the credential. Persist `formatVersion`,
`hashVersion`, and `pepperVersion` with the hash. Keep prior named peppers in
the verification key ring until their credentials have rotated; never rehash or
log a raw credential during rotation. New credentials default to HMAC-SHA256
(`hashVersion` v2); v1 (`sha256-peppered-secret-v1`) credentials remain
verifiable, so keep persisting each credential's own `hashVersion`.

For HTTP, call `authenticateApiAccessCredential` from the host's raw-credential
adapter, then let the HTTP kit map the successful record to its request context.
Do not make an HTTP middleware hash the whole credential before lookup: that
breaks public-id lookup and secret-only verification.

**Guards worth knowing about:**

- A pepper (`ApiAccessPepper.value`) must be at least `MIN_API_ACCESS_PEPPER_LENGTH`
  (16) characters; `defineApiAccessPepperRing` and `issueApiAccessCredential`
  both throw otherwise.
- `secretBytes` at issuance must be an integer between 16 and
  `MAX_API_ACCESS_SECRET_BYTES` (256); out-of-range values throw.
- `rawCredential` presented to `authenticateApiAccessCredential` longer than
  `MAX_RAW_CREDENTIAL_LENGTH` (4096 characters) is rejected as `MALFORMED`
  before any parsing.
- `expiresAt` is parsed as strict ISO 8601 (`YYYY-MM-DDTHH:mm:ss[.sss](Z|±HH:mm)`);
  a date-only string like `"2026-01-01"` or another loose format does not parse
  and surfaces as `INVALID` (`authorizeApiAccess`) or `MALFORMED`
  (`authenticateApiAccessCredential`).
- `id` at issuance (both `issueApiAccessCredential` and
  `issueReplacementApiAccessCredential`) must match `^[A-Za-z0-9_-]+$` — the
  same grammar `parseApiAccessSecret` enforces at authentication — and the
  composed `<prefix><id>.<secret>` must not exceed `MAX_RAW_CREDENTIAL_LENGTH`.
  Both are rejected at issuance time so a host can never mint a credential that
  authentication would then be unable to parse.

## Lifecycle adapters

Use `defineApiAccessPepperRing` to validate a named key ring before passing its
values into issuance or authentication. Empty, blank, and duplicate versions
are rejected. The host still owns environment-variable parsing and secret
providers.

`issueReplacementApiAccessCredential` creates fresh material for an active
credential while preserving its owner, exact scopes, workspace binding, and
expiry. It does not write a database record or revoke the prior credential.
The host applies both sides atomically through `ApiAccessCredentialLifecycleStore`:

```ts
const replacement = issueReplacementApiAccessCredential({
  credential: current,
  id: crypto.randomUUID(),
  prefix: "example_",
  pepper: pepperRing.primary,
});

const result = await credentialStore.replaceActive({
  previousCredentialId: current.id,
  replacement: replacement.credential,
  revokedAt: new Date().toISOString(),
});
if (!result.applied) throw new Error(`Credential replacement failed: ${result.reason}`);
return replacement.secret; // reveal once
```

The store interface is deliberately small. It does not dictate whether an app
creates a replacement row, changes a credential inside an existing row, adds an
audit record, or uses an ORM transaction. Those are host responsibilities.

Use `runApiAccessCredentialLifecycleConformance` only with a disposable store
fixture. It verifies that create, replacement, prior-credential invalidation,
revocation, and last-used touch honor the portable contract before a host
adopts the package — including reading each mutation back through `findById`
and asserting the persisted state actually changed, so an adapter whose
`touchLastUsed` (or any other lifecycle method) is a no-op fails conformance
instead of passing silently. The last-used check compares the persisted
`lastUsedAt` by instant, not by exact string, so an adapter that round-trips
the timestamp through an equivalent format (for example normalizing
`"...00Z"` to `"...00.000Z"`) still passes; it fails only when the value is
missing, unparseable, or genuinely a different instant.

## Scope model

Scopes are exact strings. The kit deliberately has no wildcard or implication
rules because those are easy to misinterpret across applications. Define each
application vocabulary locally and use multiple explicit scopes when needed.

### Typed scopes

`issueApiAccessCredential`, `issueReplacementApiAccessCredential`, and
`authorizeApiAccess` (plus their input/result types) are generic over a
`Scopes extends ApiAccessScope = ApiAccessScope` parameter. The default keeps
existing untyped callers working exactly as before; opting in makes an unknown
scope a compile error instead of a runtime `SCOPE_DENIED`:

```ts
const myScopes = defineApiScopes(["example.items.read", "example.items.write"] as const);
type Scope = (typeof myScopes.values)[number];

const issued = issueApiAccessCredential<Scope>({
  id: crypto.randomUUID(),
  ownerId: user.id,
  prefix: "example_",
  pepper: pepperRing.primary,
  scopes: myScopes.values,
});

const decision = authorizeApiAccess<Scope>(issued.credential, {
  scope: "example.items.write", // a typo here is now a compile error
  workspaceId,
});
```

## Content commands

`defineApiCommands` gives an API a small, versioned command wire contract. A
command carries an operation, resource identity, JSON payload, idempotency key,
and an optional expected resource version. The host stores a fingerprint and
receipt under the idempotency key, then executes against its authoritative content model.

`expectedVersion`, when present, must be a non-blank string — `commands.assert`
rejects `""` or whitespace so a caller that computed an empty version by
mistake fails loudly instead of silently disabling
`evaluateApiCommandPrecondition`'s optimistic-concurrency check. Omit the field
entirely to signal "no precondition to enforce". This is enforced twice
deliberately: `assert` rejects a blank value up front, and
`evaluateApiCommandPrecondition` itself also fails closed on any defined value
that does not exactly match — including a blank one — since it is a public
export a caller can reach directly, or via an `ApiCommandEnvelope` built
without going through `assert`.

```ts
const commands = defineApiCommands(["page.update", "blocks.append", "block.update"] as const);
const command = commands.assert(request.body);
const idempotency = evaluateApiCommandIdempotency(command, await idempotencyStore.get(command.idempotencyKey));
if (idempotency.action === "REPLAY") return ok(idempotency.receipt); // ok(...): host-provided response helper
if (idempotency.action === "REJECT") return conflict(idempotency); // conflict(...): host-provided response helper
const precondition = evaluateApiCommandPrecondition(command.expectedVersion, current.version);
if (!precondition.allowed) return conflict(precondition);

// The host checks credential scope and resource authorization before applying.
const receipt = createApiCommandReceipt(command, { commandId, version: next.version });
```

The package never executes a command, stores an idempotency ledger, or decides
what a block means. One consumer might map these commands to CRDT transactions;
another can adapt them to a different authoritative engine. Its fingerprint
uses canonical JSON, so equivalent object key ordering safely replays.

## API

Every export below is derived directly from `src/index.ts` and `src/commands.ts`.

### Functions

Every signature is copied from `src/index.ts` and `src/commands.ts`. "Throws" lists the `Error` messages the function raises; `requireText` failures read `<label> must not be empty.`

| Export | Signature and behavior |
| --- | --- |
| `defineApiScopes` | `(scopes: readonly Scopes[]) => DefinedApiScopes<Scopes>`: finite, application-owned vocabulary, exact matching, deduplicated, frozen; `has(scope)` is a type guard, `assert(scope)` returns it. Throws `At least one API scope is required.` and `Unknown API scope: <scope>` (from `assert`). |
| `defineApiAccessPepperRing` | `(peppers: readonly ApiAccessPepper[]) => DefinedApiAccessPepperRing`: validates a named pepper ring. Throws `At least one API credential pepper is required.`, `Duplicate credential pepper version: <v>`, blank version, or a pepper shorter than `MIN_API_ACCESS_PEPPER_LENGTH` (`Credential pepper must be at least 16 characters.`). |
| `issueApiAccessCredential` | `(input: IssueApiAccessCredentialInput) => IssuedApiAccessCredential`: `hashVersion` defaults to `DEFAULT_API_ACCESS_HASH_VERSION`, `secretBytes` to `32` (integer, `16..MAX_API_ACCESS_SECRET_BYTES`). The one-time secret is `<prefix><id>.<entropy>`. Throws on a blank owner, prefix or pepper version, a prefix with characters outside letters, digits, `_` and `-`, an unsupported hash version, a bad `secretBytes`, no scopes, or a credential longer than `MAX_RAW_CREDENTIAL_LENGTH`. |
| `issueReplacementApiAccessCredential` | `(input: IssueReplacementApiAccessCredentialInput) => IssuedApiAccessCredential`: fresh material for an active credential, keeping owner, scopes, workspace and expiry. Throws `Only an active API credential can be replaced.` |
| `runApiAccessCredentialLifecycleConformance` | `(input: ApiAccessCredentialLifecycleConformanceInput) => Promise<ApiAccessCredentialLifecycleConformanceResult>`: exercises a host lifecycle store (replace, revoke, touch last-used) against the portable contract; disposable fixture only. Throws `Conformance ...` errors naming the violated step. |
| `hashApiAccessSecret` | `(secret, pepper, hashVersion = DEFAULT_API_ACCESS_HASH_VERSION) => string`: v1 is SHA-256 over `pepper\0secret`, v2 is HMAC-SHA256 keyed by the pepper, both base64url. Throws `Unsupported hash version "<v>".` |
| `verifyApiAccessSecret` | `(secret, storedHash, pepper, hashVersion) => boolean`: constant-time comparison. |
| `parseApiAccessSecret` | `(secret, prefix) => { id, secret } \| undefined`: splits `<prefix><id>.<entropy>`; `undefined` when malformed. |
| `authenticateApiAccessCredential` | `(input: AuthenticateApiAccessCredentialInput) => Promise<ApiAccessAuthentication>`: id lookup via `input.store.findById`, constant-time secret check, lifecycle check. Returns `{ ok: false, reason }` for every ordinary failure; see *Reason codes*. |
| `getApiAccessCredentialStatus` | `(credential, now = new Date()) => 'ACTIVE' \| 'REVOKED' \| 'EXPIRED' \| 'INVALID'` from `revokedAt` and `expiresAt`. |
| `formatApiAccessCredentialMask` | `(prefix, credentialId) => string`: masked display string. Throws `Credential prefix or id is malformed.` |
| `authorizeApiAccess` | `(credential, request: ApiAccessRequest) => ApiAccessDecision`: lifecycle status, exact scope and workspace binding; does not throw for a deny. |
| `toApiAccessCredentialMetadata` | `(credential) => Omit<ApiAccessCredential, 'secretHash'>`: frozen, list-safe copy. |
| `isSupportedHashVersion` | `(value: string) => value is ApiAccessHashVersion`. |
| `createApiAccessPrincipalBinding` | `(input: CreateApiAccessPrincipalBindingInput) => ApiAccessPrincipalBinding`: immutable binding of a credential to the principal that resource authorization runs against. Throws on blank credential id, issuer id, principal type or principal id. |
| `defineApiCommands` | `(operations: readonly Operation[]) => DefinedApiCommands<Operation>`: finite versioned operation vocabulary with envelope validation. Throws `At least one API command is required.`, `Unsupported API command version.`, `Unknown API command operation.`, `API command resource is required.`, `API command idempotency key must be 8-200 characters.`, `API command payload must be a JSON object.`, `API command expected version must be a string.` |
| `evaluateApiCommandPrecondition` | `(expectedVersion: string \| undefined, actualVersion: string) => ApiCommandPrecondition`: `{ allowed: true }` when no expected version or equal, else `{ allowed: false, reason: 'VERSION_CONFLICT', expectedVersion, actualVersion }`. Throws on a blank `actualVersion`. |
| `createApiCommandFingerprint` | `(command) => string`: `sha256:<hex>` over canonical JSON of `v`, `operation`, `resource`, `payload` and `expectedVersion`; key order does not matter. |
| `evaluateApiCommandIdempotency` | `(command, existing: ApiCommandIdempotencyRecord \| undefined) => ApiCommandIdempotency`: `APPLY` with no record, `REPLAY` (with the stored receipt) on the same fingerprint, `REJECT` with `IDEMPOTENCY_KEY_REUSED` otherwise. |
| `createApiCommandReceipt` | `(command, { commandId, version, outcome? }) => ApiCommandReceipt`: `outcome` defaults to `APPLIED`; frozen. Throws on a blank `commandId` or `version`. |

### Constants

| Export | Purpose |
| --- | --- |
| `API_ACCESS_HASH_VERSION_V1` | The v1 hash version string (`sha256-peppered-secret-v1`; SHA-256 over pepper + secret). |
| `API_ACCESS_HASH_VERSION_V2` | The v2 hash version string (`hmac-sha256-peppered-secret-v2`; HMAC-SHA256 keyed by pepper). |
| `SUPPORTED_API_ACCESS_HASH_VERSIONS` | Every hash version this package can verify. |
| `DEFAULT_API_ACCESS_HASH_VERSION` | The hash version new credentials are issued with (currently v2). |
| `MIN_API_ACCESS_PEPPER_LENGTH` | Minimum required pepper length, in characters (16). |
| `MAX_RAW_CREDENTIAL_LENGTH` | Maximum accepted `rawCredential` length for authentication, in characters (4096). |
| `MAX_API_ACCESS_SECRET_BYTES` | Maximum accepted `secretBytes` at issuance (256). |

### Types — credentials, authentication, and authorization

| Export | Purpose |
| --- | --- |
| `ApiAccessScope` | Base scope type (`string`); narrow it via the generic `Scopes` parameter for typed scopes. |
| `ApiAccessHashVersion` | Union of the supported hash version literals. |
| `ApiAccessCredential<Scopes>` | Storage-safe credential state; never carries the secret itself. |
| `ApiAccessPrincipalBinding` | Host-owned resource-authorization identity bound to a credential. |
| `CreateApiAccessPrincipalBindingInput` | Input to `createApiAccessPrincipalBinding`. |
| `IssuedApiAccessCredential<Scopes>` | The `{ credential, secret }` shape returned by issuance — the only shape that carries the raw secret. |
| `ApiAccessDenyReason` | Deny-reason union returned by `authorizeApiAccess`. |
| `ApiAccessDecision` | Allowed/denied result returned by `authorizeApiAccess`. |
| `ApiAccessRequest<Scopes>` | Input to `authorizeApiAccess`. |
| `IssueApiAccessCredentialInput<Scopes>` | Input to `issueApiAccessCredential`. |
| `ApiAccessPepper` | A named pepper: `{ version, value }`. |
| `ApiAccessCredentialStore` | Minimal read-only persistence seam (`findById`). |
| `ApiAccessCredentialLifecycleStore` | Full lifecycle persistence seam: `create`, `replaceActive`, `revokeActive`, `touchLastUsed`. |
| `ApiAccessCredentialReplacement` | Input to `replaceActive`. |
| `ApiAccessCredentialRevocation` | Input to `revokeActive`. |
| `ApiAccessCredentialLifecycleMutation` | Applied/not-applied result from a lifecycle store mutation. |
| `ApiAccessCredentialLifecycleConformanceInput` | Input to `runApiAccessCredentialLifecycleConformance`. |
| `ApiAccessCredentialLifecycleConformanceResult` | Result from `runApiAccessCredentialLifecycleConformance`. |
| `ApiAccessAuthenticationFailure` | Failure-reason union returned by `authenticateApiAccessCredential`. |
| `ApiAccessAuthentication` | Ok/failure result returned by `authenticateApiAccessCredential`. |
| `AuthenticateApiAccessCredentialInput` | Input to `authenticateApiAccessCredential`. |
| `DefinedApiAccessPepperRing` | Validated pepper ring returned by `defineApiAccessPepperRing`. |
| `ApiAccessCredentialStatus` | `"ACTIVE" \| "REVOKED" \| "EXPIRED" \| "INVALID"`, returned by `getApiAccessCredentialStatus`. |
| `IssueReplacementApiAccessCredentialInput<Scopes>` | Input to `issueReplacementApiAccessCredential`. |
| `DefinedApiScopes<Scopes>` | Validated scope vocabulary returned by `defineApiScopes`. |

### Types — content commands

| Export | Purpose |
| --- | --- |
| `ApiCommandEnvelope<Operation>` | Versioned command wire envelope. |
| `ApiCommandIdempotency<Operation>` | `APPLY` / `REPLAY` / `REJECT` result from `evaluateApiCommandIdempotency`. |
| `ApiCommandIdempotencyRecord<Operation>` | A stored fingerprint + receipt record for a host's idempotency ledger. |
| `ApiCommandPrecondition` | Allowed/version-conflict result from `evaluateApiCommandPrecondition`. |
| `ApiCommandReceipt<Operation>` | Storage-safe command receipt. |
| `ApiCommandResource` | `{ kind, id }` resource identity referenced by a command. |
| `DefinedApiCommands<Operation>` | Validated command operation vocabulary returned by `defineApiCommands`. |
| `JsonObject` | Readonly JSON object type used by command payloads. |
| `JsonValue` | JSON value union used by command payloads. |

Run `npm test && npm run typecheck && npm run compile && npm run verify:pack`.
