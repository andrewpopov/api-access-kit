# api-access-kit project guidelines

Pure primitives for opaque, lifecycle-owned API credentials: issue a secret once, store only a peppered hash, authenticate, and decide exact named scopes and workspace binding. No database, HTTP framework, middleware, session or product resource authorization.

## Commands and gates

Run everything through `lane run --repo api-access-kit --lane default -- <cmd>` (`~/proj/CLAUDE.md`, *Tests and lanes*); the pre-push hook below runs bare, as the fast kit packages do.

| Command | What it does |
|---|---|
| `npm ci` | install from the lockfile |
| `npm run hooks` | once per clone: `git config core.hooksPath .githooks` |
| `npm run typecheck` | `tsc --noEmit -p tsconfig.typecheck.json` |
| `npm test` | `vitest run` (one file: `npx vitest run src/index.test.ts`) |
| `npm run compile` | `tsc` into the committed `dist/` |
| `npm run verify:dist-fresh` | fails when `dist/` is stale against `src/` |
| `npm run verify:pack` | packs the tarball, installs it in a throwaway project, checks CJS and ESM named exports |
| `npm run verify` | the typecheck, test, compile, `verify:dist-fresh` and `verify:pack` rows above in one chain; the gate before calling work done |

`.githooks/pre-push` runs `npm install --prefer-offline` (fails if the lockfile changes), `deploy-kit verify-pins`, then `typecheck`, `test`, `verify:dist-fresh` and `verify:pack` as separate steps (not `compile` and not the `verify` chain). `git push --no-verify` is the only bypass; use it for a WIP or docs-only branch, never to get past a red check.

Release: a change touching `src/` ships a fragment (`npm run release:note -- --kind <kind> --slug <slug> --summary "..."`; `npm run release:hygiene -- --base origin/main` checks it); `npm run release:cut` bumps the version and `CHANGELOG.md`. Steps in `RELEASING.md`.

## Architecture rules

- The package never touches storage: hosts implement `ApiAccessCredentialStore` and `ApiAccessCredentialLifecycleStore`, and `runApiAccessCredentialLifecycleConformance` checks an adapter against a disposable fixture only.
- Access is evaluated in four steps: parse the credential id, verify the secret against the stored pepper version, `authorizeApiAccess` for scope and workspace, then the host's own resource authorization for the bound principal. A scope never grants a product resource.
- `authorizeApiAccess` and `authenticateApiAccessCredential` return a discriminated result for ordinary deny or reject outcomes; they do not throw for them.
- The secret appears once, at issuance; stored shapes never carry it. Secret comparison is constant-time.
- Scopes are a finite, application-owned vocabulary with exact matching.
- Hash versions are a closed list (`SUPPORTED_API_ACCESS_HASH_VERSIONS`); the default is `API_ACCESS_HASH_VERSION_V2`.
- Commands are data (`src/commands.ts`): the package never executes one or stores an idempotency ledger.

## Conventions

- TypeScript, `src/` compiled to `dist/` with `tsc`; `dist/` is committed and `verify:dist-fresh` enforces it, so run `npm run compile` after any `src/` edit.
- Tests: `src/*.test.ts` beside the source (`index.test.ts`, `index.security.test.ts`); `npm run coverage` is `vitest run --coverage` with thresholds lines/functions/statements 90, branches 85 (`vitest.config.ts`) (vitest).
- Every export is a compatibility commitment: add it to `src/index.ts`, and to the README `## API` in the same change.

## Pointers

- Public API, defaults and errors: `README.md` `## API` (source: `src/index.ts`).
- `CONTRIBUTING.md`, `RELEASING.md`, `.changes/README.md`: contribution and release mechanics.
- Fleet boundaries and catalog entry: `packages-meta`; code standards: `agent_brain/knowledge/shared-package-standards.md`.
- Personal workflow standards load from `~/proj/CLAUDE.md`; this file does not restate them.
