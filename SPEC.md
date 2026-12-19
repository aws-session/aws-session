# AWS Scope — Technical Specification

**Status:** Draft v0.4\
**Date:** 2026-12-14\
**Executable:** `aws-scope`\
**Proposed repository:** `github.com/aws-scope/aws-scope`\
**Implementation:** Go\
**Platforms:** macOS, Linux, Windows\
**Licence:** MIT (proposed)

## 1. Purpose

AWS Scope is a lightweight, independent open-source CLI for executing commands within isolated AWS authentication contexts, powered by the AWS CLI. It offers familiar isolated execution without maintaining an independent credential store or implementing AWS authentication itself.

Its value is authentication on demand, understandable profile discovery and creation, source-profile resolution, isolated execution, compatibility with environment-based tooling. If the AWS CLI already provides a capability adequately, AWS Scope should delegate it rather than reimplement it.

### Non-goals

- Storing, importing or rotating permanent access keys, managing MFA devices, or implementing STS role assumption.
- Replacing the AWS CLI, AWS SDK credential providers, or IAM administration.
- Credential migration, aws-vault credential import or bridging, and full aws-vault command or flag compatibility.
- Providing a credential server, daemon, or console federation in the initial release.

## 2. Dependencies and architecture

Require an installed AWS CLI v2 supporting the relevant authentication commands and `aws configure export-credentials`. Establish and document the exact minimum tested CLI version before release; detect missing or unsupported functionality and provide actionable errors.

Use Go with the standard library for JSON, process execution, environment handling and testing; Cobra is the proposed CLI framework. A small INI parser may be used for AWS configuration. Avoid an AWS SDK dependency and CGO where practical.

```text
aws-scope
  CLI / profile discovery / authentication orchestration
  child process environment / platform-specific process handling
                    |
                    v
  AWS CLI v2: login, SSO, credential resolution, caching, STS
                    |
                    v
                   AWS
```

The AWS CLI remains the authority for credential resolution. AWS Scope must not write its own credential cache or depend on undocumented cache formats.

## 3. Command interface

```sh
aws-scope exec <profile> [options] [-- command [args...]]
aws-scope list [--json] [--verbose] [--aws-vault]
aws-scope profile show <profile> [--json]
aws-scope profile create [<name>]
aws-scope profile delete <profile> [--yes] [--dry-run] [--aws-vault]
aws-scope login <profile> [--remote]
aws-scope logout <profile>
aws-scope logout --all
aws-scope status [profile] [--json]
aws-scope version
aws-scope --version
aws-scope --help
```

Examples:

```sh
aws-scope exec development
aws-scope exec production -- pnpm cdk deploy
aws-scope exec production -- terraform apply
aws-scope exec production --profile-only -- aws s3 ls
```

### 3.1 `exec`

With no command, start an interactive shell. Otherwise execute the supplied command with its arguments intact. Wrapper options must precede `--`; everything following it belongs to the child process.

| Option | Behaviour |
|---|---|
| `--env` | Export resolved credentials into the child environment (default). |
| `--profile-only` | Set the AWS profile and rely on native provider resolution. |
| `--no-login` | Never initiate automatic interactive authentication. |
| `--shell <path>` | Override the interactive shell executable; valid only without a command. |
| `--quiet` | Suppress informational output, not errors. |

Reject conflicting modes and unsupported flags explicitly.

Execution sequence:

1. Validate the requested profile and resolve its authentication source.
2. Construct an isolated environment, removing inherited authentication overrides.
3. Resolve credentials through the AWS CLI in that environment.
4. If resolution fails because a supported interactive authentication session is missing or expired, authenticate its source once, provided interactive login is permitted.
5. Retry resolution once; otherwise report the original or resulting error without looping.
6. Configure the selected execution mode and launch the command or shell.
7. Propagate the child exit status and handle interruption appropriately for the platform.

For interactive shells, display the selected profile and verified account/role when available. Do not claim an identity was verified if it was not. Informational output goes to stderr.

### 3.2 `list`

Discover the union of profiles in AWS configuration and shared credentials files, including `default`, profiles without roles, and incomplete configurations. Make the account, intended role, authentication method, MFA configuration and source relationship understandable without requiring users to read INI files.

Human-readable output groups dependent profiles beneath their `source_profile`, indenting two spaces per level. Sort roots and siblings alphabetically. Still show every profile once when sources are missing or cyclic. Group two or more SSO root profiles sharing a valid named `sso-session` beneath an `SSO: <session-name>` display heading. For legacy SSO configuration, match the start URL and SSO region (normalizing host case and trailing path slashes) and show `SSO: <start-url> (<sso-region>)`. Keep different named sessions separate and do not merge named sessions with legacy groups. Singleton or incomplete SSO configurations remain ordinary profile rows. Keep role descendants under their actual source profiles. Order groups at their first alphabetic member and sort members alphabetically. Group headings are not profiles or proof of a shared active login.

JSON remains a flat, alphabetically sorted array containing only real profiles.

```text
PROFILE         ACCOUNT (CONFIGURED)  ROLE    DETAILS
client          345678901234          Viewer  SSO
existing        unknown               -       Access keys, aws-vault stored-creds
  production    234567890123          Deploy  MFA configured
main            unknown               -       AWS login
  development   123456789012          Admin   -
```

The default table has PROFILE, ACCOUNT (CONFIGURED), ROLE and DETAILS columns. DETAILS contains comma-separated labels: authentication on root/source rows (`AWS login`, `SSO`, `Access keys`, `Credential process`, or another provider), `MFA configured` only where a device is configured, and optional `aws-vault stored-creds` for direct stored entries. Omit separate SOURCE, AUTHENTICATION, MFA and SESSION columns. Indentation conveys inheritance. Retain complete source, authentication, MFA and session fields in JSON and detailed explanations.

Account IDs and role names read from configuration are labelled as configured, not verified identities. Do not equate a profile with an account: multiple profiles can target one account, and one authentication source can serve multiple accounts. Detailed explanations and JSON show MFA as configured, provider-managed, not configured, or unknown as appropriate; an `mfa_serial` indicates configuration, not that MFA was performed. Explain IAM Identity Center as SSO and distinguish its shared session from a credential source profile.

Default listing must be offline, must not trigger authentication or invoke credential providers with side effects, and must report `unknown` where session state cannot be determined via supported interfaces. Do not infer validity of an assumed-role credential from the root login session. Show actionable configuration warnings without blocking otherwise valid profiles. `--verbose` adds complete source chains, configuration locations, MFA details and known session status. JSON output must be documented, machine-readable and free of credentials.

Optional `--aws-vault` delegates storage discovery to `aws-vault list --credentials`, inheriting backend/store environment settings. It may prompt to unlock a store and must time out after 10 seconds. Add `aws-vault stored-creds` to DETAILS only for direct stored entries; indentation communicates inherited storage. Omit absent or unchecked storage labels. Resolve inherited entries through role source chains for JSON metadata. Missing/cyclic chains are unknown unless a direct entry exists. Check configured profiles only; do not add orphaned vault names. Failures warn without preventing profile listing. Do not print raw subprocess diagnostics. Allow a trusted executable override through `AWS_SCOPE_AWS_VAULT`.

With this flag, JSON profiles gain an `aws_vault` object with `status` (`present`, `absent`, `unknown`) and optional `source` for inherited entries. Omit the object otherwise. Discovery reports storage metadata only: it must not validate keys, change provider classification, import credentials or enable execution through aws-vault. Listing invokes aws-vault only when explicitly enabled by a flag or the settings preference.

### 3.2.1 `profile show`

Explain one profile in plain language: target account and role, region, authentication method, complete source chain, shared SSO session where applicable, MFA configuration, configuration file locations, and dependent profiles. Distinguish configured information from verified identity and unavailable information. Explain conflicting providers, missing references and cycles, with a concrete next command to resolve or investigate each issue. This command is offline and has the same side-effect restrictions as `list`.

### 3.2.2 `profile create`

Provide an interactive guided setup that asks what the user wants to access, then gathers only the configuration required for the chosen authentication method. Offer native AWS login, IAM Identity Center (SSO), or assuming a role through an existing source. Explain account, role, authentication source and MFA at the point they are needed. Prefer reusing suitable existing sources and SSO sessions; avoid requiring duplicate authentication configuration for each role.

Delegate native authentication setup to supported AWS CLI configuration commands where possible. For role profiles, gather the role ARN, source profile, optional region and applicable MFA configuration. Do not offer creation or storage of long-lived access keys as the default onboarding path. Explain other existing provider types without pretending AWS Scope manages their setup.

Before writes or native setup that may write files, show the intended destination and changes, and obtain confirmation. Preserve unrelated profiles and settings, use configured file overrides, reject duplicate names unless the user explicitly chooses replacement, and detect concurrent modifications. For AWS Scope-owned edits, use safe replacement and preserve restrictive permissions; native AWS CLI writes retain that tool's behaviour. Do not promise rollback of authentication or external setup side effects. Show the resulting profile explanation and next commands; verification is an explicit step and may require network access or authentication. In non-interactive use, fail with actionable setup instructions before prompts or writes; declarative creation flags are outside the MVP.

### 3.2.3 `profile delete`

`profile delete <profile>` previews affected configuration paths and asks for confirmation in a terminal. `--yes` skips prompting and allows noninteractive deletion; `--dry-run` previews without writes or confirmation. Refuse deletion if other profiles reference the target, directly or transitively, including incomplete configurations. List those dependents. Do not provide cascading deletion.

Remove the target profile's sections from both AWS config and shared credentials files, respecting configured paths and supporting `default`. Preserve unrelated content, comments, line endings, file permissions and shared SSO sessions. Leave login sessions intact; preserve aws-vault stored credentials unless `--aws-vault` is explicitly passed. Explain that local deletion does not revoke AWS access. Never display secret values in previews.

Reject non-regular files, acquire advisory locks, compare snapshots to detect concurrent changes, and stage same-directory replacements before writing. Attempt rollback after a partial write failure without overwriting detected external changes; report any partial result. Two-file replacement is not fully atomic, and external writers do not honour advisory locks.

With explicit `profile delete --aws-vault`, preview the exact stored credential name along with local configuration removal and obtain the same confirmation (or `--yes`). `--dry-run` must not invoke aws-vault. After confirmation, resolve the executable and check `aws-vault list --credentials` before local writes; failures prevent local deletion. Only after successful local deletion, remove a direct matching stored entry using `aws-vault remove --force -- <name>`. Never remove inherited source credentials. No matching stored entry is a successful no-op. Use the selected backend/store, the same trusted executable override and a 10-second timeout for each store operation. Suppress raw backend output. If removal fails after local deletion, report that the profile was deleted and credentials may remain; do not pretend to roll back external store operations. The discovery settings preference must never implicitly enable credential deletion.

### 3.3 `login`

Resolve the authentication source and invoke the appropriate native command:

```sh
aws login --profile <source-profile>
aws sso login --profile <source-profile>
```

Before login, show the requested account/role and the authentication source account (including the account configured in a `login_session` ARN). Native browser login uses the console identity selected by the user; it cannot preselect an account from the profile. Support `login --remote` for native login to allow a chosen browser session. Stop automatic execution if native login changes the configured source identity; allow refreshed session names for the same assumed role. Report native configuration changes without silently rolling them back.

For other provider types, report that AWS Scope does not manage their login. Explicit login requires a suitable interactive authentication environment; delegate browser and authentication UX to AWS CLI.

**Intentional incompatibility:** `aws-vault login` opens the AWS Console; `aws-scope login` authenticates the CLI. There is no console-opening command in the MVP.

### 3.4 `logout`

Resolve the underlying source and delegate logout to the supported AWS CLI operation for that provider. Report dependent profiles that may be affected. Deduplicate shared sources for `--all`; respect provider-specific logout scope (in particular, SSO logout may clear sessions beyond the requested profile). Do not present a provider-wide logout as profile-specific. Warn before unexpectedly broad logout and report partial failures.

Logout does not revoke previously issued STS credentials, which may remain valid until expiry.

### 3.5 `status`

Show the active context or a specified profile, source, provider type, region, identity, and credential expiration when available. With no profile, prefer `AWS_SCOPE`, then the configured AWS profile, then `default`.

Use supported AWS CLI operations, such as `aws sts get-caller-identity --profile <profile>`, where necessary. Status may make network requests and resolve or refresh credentials but must not automatically initiate interactive login. Distinguish the actual inherited environment credentials from a separately resolved profile when they differ. Report unavailable or unverified values explicitly. Never expose raw credentials in text or JSON.

## 4. Profile resolution and authentication

Use the standard AWS configuration and shared credentials files, including `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` overrides. Respect the special `default` profile and named profile syntax.

Example:

```ini
[profile main]
login_session = <configured-session>

[profile staging]
role_arn = arn:aws:iam::123456789012:role/Admin
source_profile = main

[profile production]
role_arn = arn:aws:iam::234567890123:role/Admin
source_profile = staging
```

Resolve `production -> staging -> main`. Authenticate `main`, but resolve and execute with `production`.

- Support direct AWS login profiles, IAM Identity Center (SSO), and recursive `source_profile` chains.
- Detect circular and missing references and report the chain involved; allow AWS CLI-supported self-reference patterns where applicable.
- Support SSO session references without duplicating AWS authentication semantics.
- Recognise `mfa_serial` on role chains and explain how MFA is configured; delegate challenges and credential resolution to the native provider. Do not collect or cache MFA secrets.
- Defer static credentials, `credential_process`, web identity and `credential_source` to AWS CLI; do not automatically launch browser authentication for unknown providers.
- Preserve necessary provider-specific inputs deliberately. An explicit environment-sourced profile may require inherited credentials; reject ambiguous configurations rather than silently use the wrong identity.

Resolve credentials with:

```sh
aws configure export-credentials --profile <profile> --format process
```

Parse and validate the JSON response (`Version`, `AccessKeyId`, `SecretAccessKey`, optional `SessionToken`, optional `Expiration`). Do not evaluate shell output or assume every provider returns temporary credentials. Static credentials may be usable through native profile resolution but should not be exported silently in environment mode; report this limitation and direct users to profile mode.

Classify missing or expired authentication separately from invalid profiles, permission errors, network errors, service failures and malformed output. AWS CLI error text is not a stable typed API: use conservative detection, fail safely on ambiguous failures, and provide explicit login instructions. Never perform more than one automatic login per invocation.

## 5. Execution and security model

### 5.1 Environment mode (default)

Set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` (when supplied), `AWS_SESSION_EXPIRATION` (when supplied), and `AWS_SCOPE` to the requested profile. Preserve or set region variables according to a documented precedence policy. If the requested profile omits a region, fall back to its authentication source region after inherited environment regions; normalize the effective region into `AWS_DEFAULT_REGION` for AWS CLI. Retain necessary configuration paths. Do not silently combine credentials from different sources.

This mode preserves familiar aws-vault execution semantics and supports tools unable to access AWS configuration or newer credential providers. Exported credentials are a snapshot and cannot be automatically refreshed by AWS Scope. Descendant processes can inherit them. Warn for known short remaining lifetimes when appropriate.

### 5.2 Profile mode

Set `AWS_PROFILE` and `AWS_SCOPE` to the requested profile, removing conflicting credential overrides. Compatible AWS CLI/SDK providers can obtain and refresh credentials themselves; AWS Scope cannot guarantee refresh or compatibility for every SDK. The child must have access to AWS configuration and any required native authentication cache.

### 5.3 Environment isolation

Never modify the parent process environment. Remove conflicting inherited values, including `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_SECURITY_TOKEN`, `AWS_SESSION_EXPIRATION`, `AWS_PROFILE`, `AWS_DEFAULT_PROFILE`, and conflicting scope markers. Consider web identity, container credential and other provider overrides in a provider-aware manner. Preserve unrelated variables and required configuration inputs.

Nested sessions replace the existing AWS Scope context. `AWS_SCOPE=<profile>` is the canonical shell-prompt integration variable. An optional compatibility setting may expose `AWS_VAULT=<profile>`; disabled by default.

### 5.4 Security requirements

- Never store resolved credentials on disk, in an independent cache, in command-line arguments, or in logs.
- Redact sensitive data from errors, diagnostics and test output; do not blindly forward credential-export output.
- Use structured subprocess argument passing; do not construct shell command strings from arbitrary input.
- Preserve AWS CLI certificate verification and security settings; avoid disabling TLS verification.
- Do not trigger implicit interactive login in CI or non-interactive contexts. `--no-login` overrides automatic detection.
- Preserve stdout for the child command or documented structured output.
- Document environment-variable exposure and the limits of process isolation; AWS Scope is not a security sandbox.
- Validate executable selection and document that the installed AWS CLI and configured external credential providers must be trusted.

## 6. Cross-platform support

Windows is a first-release requirement, not a future enhancement.

| OS | AMD64 | ARM64 |
|---|---|---|
| macOS | Build and test | Build and test |
| Linux | Build and test | Build and test |
| Windows | Build and test | Build; native testing and compatible AWS CLI availability required for full support |

Support Bash, Zsh and Fish on Unix-like systems, PowerShell 7 on supported platforms, and Windows PowerShell 5.1 and Command Prompt on Windows. WSL is treated as a separate Linux environment; do not assume shared Windows credentials or configuration.

- Locate `aws`/`aws.exe` using native executable discovery. Allow an explicit trusted executable override.
- On Unix, use a valid `$SHELL` or documented fallback. On Windows, prefer a configured shell, then detectable invoking shell where reliable, then an available PowerShell or Command Prompt fallback. Support `--shell` on all platforms.
- Connect stdin, stdout and stderr to the child and preserve terminal interaction. Handle platform-specific interrupts, termination, exit codes and process cleanup. Avoid Unix-only assumptions about `exec`, process groups or signals.
- Handle Windows case-insensitive environment keys, paths with spaces, Unicode, and native command-line quoting. Windows batch scripts and shell built-ins may require explicit invocation through their shell; document rather than silently applying shell interpretation.
- Use platform-specific Go files/build constraints only where necessary.
- Generate shell completions for Bash, Zsh, Fish and PowerShell. Command Prompt execution is supported without a completion requirement.

## 7. Configuration

Use AWS configuration as the source of truth for profiles and authentication. An optional `~/.aws-scope` file stores AWS Scope preferences only. Support `aws_vault = true` or `false` to set the default for `list` discovery, with discovery disabled when the file or setting is absent. Support blank lines, a UTF-8 BOM and `#`/`;` comments. Reject unknown or duplicate keys and invalid values with actionable errors that do not echo values. Read settings only for `list`; explicit `--aws-vault` / `--aws-vault=false` bypass the file and take precedence. The preference never enables destructive operations, changes authentication providers or stores credentials.

| Setting | Default |
|---|---|
| Execution mode | Environment |
| Automatic login | Interactive only |
| Shell | Platform-appropriate detection/fallback |
| Identity banner | Interactive shells only |
| `AWS_VAULT` marker | Disabled |
| AWS CLI executable | Native PATH lookup |
| aws-vault discovery | Disabled; opt in with `~/.aws-scope` or `list --aws-vault` |

Document the precedence of command-line options, environment settings and defaults. Exact optional environment-setting names may be decided during implementation.

## 8. Testing and acceptance criteria

Use a mock AWS CLI executable with platform-independent fixtures. Tests must not require live AWS credentials by default.

Cover:

- Valid, missing and expired native login sessions; direct and chained profiles; SSO; shared source logout; unsupported providers; missing/circular references.
- Network, IAM and authentication errors; malformed credential JSON; missing executable; unsupported CLI version; no-login and non-interactive operation; bounded retries.
- Custom configuration paths, default profile, provider-specific environment requirements, nested contexts, region handling, case-insensitive Windows variables, and preservation of unrelated variables.
- Argument boundaries, spaces, Unicode, special characters, interactive shell selection, exit status, Ctrl+C and subprocess cleanup on each OS.
- Credential redaction, no secret output, JSON schema stability, offline list/profile explanation behaviour and truthful status reporting.
- Guided creation for login, SSO and role profiles; source/session reuse; duplicate names; cancellation; custom paths; preservation of unrelated configuration and permissions; concurrent edits and partial native setup failures.
- Existing static and temporary credential profiles, overlapping account/profile relationships, shared authentication sources, unresolved account identities and ambiguous provider configurations.

Run opt-in integration tests with real AWS login and SSO profiles and chained roles, using least-privilege test accounts. Do not expose secrets to untrusted pull-request workflows. Document the tested CLI versions and provider combinations.

MVP acceptance: with a supported AWS CLI authentication source configured, normal aws-vault exec command syntax requires only a command-name change, supported interactive login succeeds on demand, invalid configurations fail clearly, and commands run with the intended identity on each supported OS. Users can understand an existing authentication chain, create a supported profile through guided setup and understand its account, role, MFA and SSO configuration. No independent credential storage is introduced.

## 9. CI, releases and distribution

Use GitHub Actions with native Linux, macOS and Windows runners. Run formatting, vetting, unit tests, platform-specific process tests and security checks on pull requests. Test additional architectures on native runners where available; cross-compilation is not equivalent to runtime validation. Public standard hosted runners are the intended CI infrastructure; verify runner availability and current quotas at implementation time.

Use GoReleaser to build AMD64 and ARM64 binaries for all three operating systems, produce checksums, archives, release notes and signed releases/build provenance where supported. Publish from protected version tags with least-privilege permissions; pin third-party workflow actions and separate build from publishing privileges.

Distribution targets:

- GitHub Releases (all platforms).
- Homebrew tap (macOS/Linux).
- Scoop and WinGet (Windows; after packaging validation and registry acceptance).
- `go install github.com/aws-scope/aws-scope@latest` once module namespace is established.

## 10. Project identity and repository

Proposed independent GitHub organisation: `aws-scope`, owned initially by the maintainer's existing personal account. Do not tie the project to a consultancy unless ownership requirements dictate otherwise.

```text
aws-scope/
  aws-scope/       main Go module and CLI
  homebrew-tap/    Homebrew formulae, when needed
```

Suggested description: A lightweight CLI for executing commands within isolated AWS authentication contexts, powered by native AWS CLI authentication.

Tagline: Scoped AWS access. Native authentication.

Use original branding and include a README disclaimer: AWS Scope is an independent open-source project and is not affiliated with or endorsed by Amazon Web Services. Licence and namespace must be confirmed before public release. GitHub organisation, repository and package name availability have not been definitively verified. The disclaimer does not itself grant trademark permission.

## 11. Delivery milestones

1. Establish Go module, CLI skeleton, mock AWS CLI fixtures and CI matrix.
2. Implement profile discovery/resolution and native credential export.
3. Implement `exec`, both modes, authentication retry and cross-platform subprocess handling.
4. Implement `login`, `logout`, understandable `list`/`profile show`, guided `profile create`, JSON output and shell completion.
5. Validate on native platforms, audit secret handling, prepare documentation and publish initial releases.

Future enhancements: console access, credential expiry warnings, optional native AWS Credential Daemon integration, and additional providers where justified. Avoid adding features that simply duplicate AWS CLI behaviour.

## 12. Open decisions and validation tasks

- Confirm GitHub and distribution namespaces and licence before publishing.
- Establish minimum supported AWS CLI version and verify native login/logout and SSO semantics against it.
- Determine whether a supported offline session-status API exists; otherwise retain `unknown` without inspecting private cache formats.
- Finalise Windows interactive shell selection and interruption handling through native tests.
- Verify ARM64 runner and AWS CLI availability, especially on Windows; label untested builds accurately.
- Finalise exact environment-setting names, JSON schemas and CLI error classification fixtures.
- Confirm whether the local repository currently named `aws-session` will be renamed to `aws-scope`; the specification uses the new project name regardless of local directory name.
- Validate guided native setup commands, configuration write behaviour and recovery guarantees against the minimum supported AWS CLI version.
