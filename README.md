# AWS Scope

Scoped AWS access. Native authentication.

`aws-scope` runs commands and shells with an isolated AWS context. It makes profiles, account/role relationships, MFA configuration and shared SSO sessions easier to understand, and delegates authentication and credential resolution to AWS CLI v2.

The intended behaviour is documented in [SPEC.md](SPEC.md).

This is an initial implementation. Mock-backed tests run without AWS credentials. Live AWS authentication and native Windows/Linux behaviour still require validation before a supported release.

## Build

Requires Go 1.24+ to build, and AWS CLI **v2.32.0 or later** for commands that authenticate or resolve credentials. Profile listing and explanation do not require the AWS CLI. The minimum version is based on the documented introduction of `aws login`; installed providers/versions must still support the requested operation.

```sh
go build -ldflags "-X main.version=$(cat VERSION)" -o aws-scope .
./aws-scope --help
```

On Windows, use `go build -o aws-scope.exe .`.

## Use

```sh
aws-scope list
aws-scope list --verbose
aws-scope list --aws-vault
aws-scope profile delete old-profile --dry-run
aws-scope profile delete old-profile
aws-scope profile delete old-profile --aws-vault
aws-scope profile show production
aws-scope profile create
aws-scope login production
aws-scope exec production -- terraform plan
aws-scope exec production --profile-only -- aws s3 ls
aws-scope exec production                 # interactive shell
aws-scope status production --json
aws-scope logout production
aws-scope logout --all
```

Wrapper flags go before `--`. Everything after it is passed to the child as individual arguments, without shell evaluation. Invoke a shell explicitly for shell built-ins, pipelines or Windows batch files, for example `aws-scope exec production -- cmd.exe /c script.cmd`.

`profile create` guides native console login, IAM Identity Center (SSO), or role setup through an existing profile. Native login and SSO setup delegate to AWS CLI; SSO setup displays existing sessions so they can be reused. Role setup previews its changes, then appends a profile while preserving unrelated settings. Existing names are rejected. Setup requires a terminal, confirms writes, and checks for configuration changes; AWS CLI's own writes and authentication side effects are not rolled back. AWS Scope writes use a same-directory temporary file and advisory lock; external tools do not honour that lock, so avoid editing the files simultaneously. A stale `.aws-scope.lock` can be removed after confirming no setup process is active. Non-regular configuration files, including symlinks, are rejected for creation.

`list` shows PROFILE, ACCOUNT (CONFIGURED), ROLE and DETAILS. DETAILS uses comma-separated labels such as `AWS login`, `SSO`, `Access keys`, `Credential process`, `MFA configured` and `aws-vault stored-creds`. Authentication appears on source rows; MFA appears where an MFA device is configured. Source relationships are shown by indentation, and session state is omitted from the compact table. `--verbose` and `profile show` retain the full explanation.

`list` groups dependent profiles beneath their source profile, indenting two spaces per level. Roots and siblings are sorted alphabetically. When two or more SSO profiles share a named `sso-session`, they appear under an `SSO: <session-name>` display heading. Legacy SSO profiles with the same start URL and SSO region appear under a shared portal heading; a trailing slash on the URL is ignored. Distinct named sessions stay separate, even if they use the same portal. Singleton SSO profiles stay as ordinary rows. Dependent roles stay nested beneath their profiles. These headings are display groups, not selectable profiles, and do not imply an active shared login. Profiles with missing sources or cycles are still listed with warnings. JSON remains a flat, alphabetically sorted array.

`list` (with aws-vault discovery disabled) and `profile show` work offline. Account and role details are configured values, not verified identities. MFA `configured` means an MFA device is specified; `provider-managed` means the authentication provider manages the challenge. Neither proves a challenge occurred. Session state is `unknown`; private AWS cache files are never inspected.

`status` may make network requests and refresh credentials, but does not initiate interactive login. It reports profile identity separately from inherited environment identity. Credential expiration is shown only when available. Identity verification failure returns a non-zero status even when JSON output was produced.

For a role in another account, login authenticates its **source** account first. The login banner shows both accounts; the source account is read from the configured `login_session` ARN. AWS CLI's browser flow uses the console identity you select, and the AWS profile does not preselect a browser account. Sign into the displayed source account first. To use a different browser session, run `aws-scope login <profile> --remote` and open the authorization URL there. This flag is for native login; SSO's device flow is available through `aws sso login --profile <source> --no-browser --use-device-code`.

If native login changes an existing source's `login_session` to a different identity, AWS Scope stops rather than continuing execution. A new session name for the same assumed role is allowed. Native AWS CLI may already have updated the configuration; inspect the source profile and restore the intended `login_session` before retrying. AWS Scope does not roll back AWS CLI's authentication side effects.

Credential resolution errors include a native `aws sts get-caller-identity --profile <profile>` diagnostic command, which does not export raw keys. Avoid sharing authentication URLs or credential-export output when reporting problems.

Login follows `source_profile` chains to the authentication source. AWS CLI performs MFA and role assumption. Unsupported provider login must be handled using that provider's own tools. SSO logout clears **all** cached SSO sessions, including sessions beyond the selected profile/configuration, so it requires interactive confirmation. Logout does not revoke issued STS credentials.

## Execution modes and environment

Environment mode is the default: resolve temporary credentials through `aws configure export-credentials`, then pass them only to the child. They are a snapshot and cannot refresh. Credentials without a session token are refused in this mode; use `--profile-only` for permanent credentials. Profile mode sets `AWS_PROFILE` instead, allowing compatible AWS tools and SDKs to resolve and refresh through their providers.

Inherited credential, profile, web identity and container overrides are removed to prevent mixing identities. A profile explicitly using `credential_source = Environment` retains its required environment credentials; `EcsContainer` retains its container inputs. Credentials and providers resolved by AWS CLI must be trusted. Configuration-file overrides and unrelated environment settings are preserved. Region precedence is inherited `AWS_REGION`, then inherited `AWS_DEFAULT_REGION`, then the requested profile's region, then the authentication source profile's region, then AWS defaults. The effective region is passed as `AWS_DEFAULT_REGION` so AWS CLI and SDKs agree. This fallback is required for role chains whose login source has a region but whose target profile omits one.

`AWS_SCOPE` identifies the requested context for prompts. Nested executions replace it. The parent environment is never modified; descendant processes inherit the child's credentials. This is process context management, not a security sandbox.

Options include `--no-login`, `--quiet`, and `--shell <executable>`. Automatic login occurs only in a terminal outside CI, for conservatively recognised expired/missing login or SSO sessions, with one retry. Permission, network and ambiguous failures never trigger login. Run `aws-scope login <profile>` explicitly when detection cannot determine the cause.

Set `AWS_SCOPE_AWS` to an explicit trusted AWS CLI executable path. Otherwise native `PATH` discovery is used. CLI options take precedence over environment-derived behaviour and defaults. Unix shells use `--shell`, then a valid `SHELL`, then `sh`; Windows uses `--shell`, then `pwsh.exe`, `powershell.exe`, `COMSPEC`, or `cmd.exe`. Windows environment keys are compared case-insensitively. WSL uses its own Linux configuration.

AWS credential-export diagnostics are classified and suppressed, never printed verbatim, to avoid leaking provider output. For diagnosis, run the native AWS CLI directly. Interactive native authentication/setup owns its prompts and output. No resolved credentials are stored in an AWS Scope cache or written to disk.

## JSON and completion

`list --json` returns an array; `profile show <name> --json` returns one profile object. Fields: `name`, `configured_account`, `configured_role`, `provider`, optional `source`, `sso_session` and `region`, `mfa`, `mfa_details`, `chain`, `files`, `dependents`, `warnings`, and `session`. Empty collections are arrays. `unknown` denotes unavailable account/session information; an absent role is `-`. Credential/configuration values are never included wholesale.

`status --json` returns nullable `profile`, `source`, nullable `profile_identity`, optional `expiration`, `inherited_environment_credentials_present`, optional `inherited_environment_identity`, and `warnings`. Identities contain `Account`, `Arn`, and `UserId`. Consumers should tolerate additional fields; incompatible changes require a versioned release. This pre-release schema may evolve before v1.

```sh
aws-scope completion bash > aws-scope.bash
aws-scope completion zsh > _aws-scope
aws-scope completion fish > aws-scope.fish
aws-scope completion powershell > aws-scope.ps1
```

Load the generated file using your shell's completion setup. Profile completion is offline.

## Development and release

```sh
go test -race ./...
go vet ./...
```

Tests use the test executable as a native mock AWS CLI/child, including on Windows. They never require real credentials. CI runs on Linux, macOS and Windows; cross-builds cover AMD64/ARM64. Cross-building is not runtime validation. Windows console interrupt behaviour, shell interactions and ARM64 availability require native validation; no broader support claim is made based on cross-compilation.

`VERSION` is the release version (initially `0.1.0`, without a `v` prefix). Bump it in a pull request, for example to `0.1.1`, `0.2.0`, or `0.2.0-rc.1`. After a push/merge to `main` passes all CI jobs, the release workflow tags that exact tested commit as `v<VERSION>` and publishes a GitHub release. Merges that keep an already tagged version do not publish again. Release candidates, alpha and beta versions are marked as prereleases. Published versions are immutable; fixes need a new version. An interrupted run can be rerun for the same commit/tag.

Each release includes six ZIP files for macOS (`darwin`), Linux and Windows, with `amd64` and `arm64` variants, plus `checksums.txt` containing SHA-256 hashes. Each ZIP contains the executable, README and licence. Executables report their release version through `aws-scope version` or `aws-scope --version`. Download from [GitHub Releases](https://github.com/aws-scope/aws-scope/releases).

Download your ZIP and `checksums.txt` from the same release into one directory. Verify before extracting. For example, for version 0.1.0 on Linux AMD64:

```sh
file=aws-scope_0.1.0_linux_amd64.zip
grep "  $file$" checksums.txt > selected-checksum.txt
sha256sum --check selected-checksum.txt
unzip "$file"
./aws-scope --version
```

On macOS, choose the `darwin` ZIP and replace `sha256sum --check` with `shasum -a 256 --check`. The check must succeed and report `OK` before extracting.

On Windows PowerShell, for example:

```powershell
$file = 'aws-scope_0.1.0_windows_amd64.zip'
$entry = @(Get-Content .\checksums.txt | Where-Object { ($_ -split '\s+', 2)[1] -ceq $file })
if ($entry.Count -ne 1) { throw 'Expected exactly one checksum entry' }
$expected = ($entry[0] -split '\s+', 2)[0]
if ((Get-FileHash $file -Algorithm SHA256).Hash -ine $expected) { throw 'Checksum mismatch' }
Expand-Archive $file -DestinationPath .\aws-scope-release
.\aws-scope-release\aws-scope.exe --version
```

Checksums detect corrupted or altered downloads when compared with a trusted checksum file; they are not release signatures. Signing/provenance and package-manager registration remain future work.

The workflow uses the repository's `GITHUB_TOKEN` with `contents: write` for tag and release creation. Repository rules must permit this workflow to create `v*` tags. Protect `main` with required CI checks and restrict release tag updates. `goreleaser release --snapshot --clean` prepares local review artifacts without publishing; snapshot versions differ from final tagged versions.

Credential migration, aws-vault credential import/bridging, key storage/rotation and console federation are outside scope.

AWS Scope is an independent open-source project and is not affiliated with or endorsed by Amazon Web Services. MIT licensed; see [LICENSE](LICENSE).

Native command references: [AWS login](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html), [credential export](https://docs.aws.amazon.com/cli/latest/reference/configure/export-credentials.html), [SSO configuration](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html), and [SSO logout scope](https://docs.aws.amazon.com/cli/latest/reference/sso/logout.html).

### Optional aws-vault discovery

`list --aws-vault` runs `aws-vault list --credentials` and adds `aws-vault stored-creds` to DETAILS on rows with a direct stored entry. Dependent profiles inherit that context through indentation. Absent and unchecked entries add no label; discovery failures produce a warning. It checks configured profiles and their role source chains; stored names without a configured profile are not added to the list. Invalid source chains are `unknown` unless a direct entry exists. Discovery failures warn and leave the listing usable.

The check inherits aws-vault backend/store environment settings and may prompt to unlock the store; it times out after 10 seconds. Set `AWS_SCOPE_AWS_VAULT` to a trusted executable path to override `aws-vault` on PATH. Presence means a stored entry was reported, not that keys are valid or usable by AWS Scope. Authentication and execution behavior remain unchanged.

With `--json`, profiles gain `aws_vault: {"status":"present|absent|unknown","source":"<source-profile>"}`; `source` is included only for inherited entries. When discovery is disabled, this field is omitted and aws-vault is never invoked. This feature does not import credentials or read secret values directly.

### Delete a local profile

`aws-scope profile delete <name> --dry-run` previews the affected paths without writing. `aws-scope profile delete <name>` shows the same preview and asks for confirmation in a terminal. Use `--yes` for noninteractive deletion. All modes refuse deletion when another profile references the target, including through a chain; dependents are listed for you to resolve first.

Deletion removes the named profile sections from both configured AWS config and credentials files, including `default`. It preserves unrelated settings, comments, line endings, file permissions and shared SSO sessions. It leaves login sessions intact and, by default, keeps aws-vault stored credentials. It does not revoke AWS access. Preview output contains paths, not credential values.

Deletion rejects non-regular files (including symlinks), takes advisory locks, detects configuration changes during confirmation, and stages replacements in the same directories. Two files cannot be replaced as a single atomic operation: if a replacement fails, AWS Scope attempts to restore earlier replacements and reports any partial result. External tools do not honour these locks; avoid simultaneous edits. Remove stale `.aws-scope.lock` files only after confirming no AWS Scope writer is running.

### AWS Scope preferences

Create `~/.aws-scope` to enable aws-vault discovery for `list` by default:

```ini
# Optional storage discovery; may unlock your aws-vault store
aws_vault = true
```

The file is optional; without it, discovery is off. `aws_vault = false` disables the default. Blank lines and `#`/`;` comments are supported. Unknown or duplicate keys and values other than `true`/`false` produce an actionable error without echoing their values. Settings are read only for `list`; an explicit `--aws-vault` or `--aws-vault=false` overrides and bypasses the file. For example, `aws-scope list --aws-vault=false` skips store discovery even when enabled in settings. The settings file stores preferences, never credentials, and does not change AWS profile configuration.

### Delete aws-vault credentials with a profile

`aws-scope profile delete <name> --aws-vault` previews and confirms removal of both local profile sections and that exact name's stored credentials in the selected aws-vault backend/store. Add `--dry-run` to preview without invoking aws-vault, or `--yes` to skip confirmation. The settings preference never enables deletion: this flag must be explicit.

After confirmation, AWS Scope checks `aws-vault list --credentials` before editing files. Missing aws-vault or an inaccessible store prevents local deletion. If no direct stored entry exists, profile deletion still succeeds; source-profile credentials are never targeted. After successful local deletion, it calls `aws-vault remove --force -- <name>`. Store operations have a 10-second timeout. If credential removal fails, the local profile remains deleted and the error clearly reports that credentials may remain; inspect the selected store and retry removal using aws-vault. No raw backend output or secret values are displayed. Shared sessions are left intact, and deleting local keys does not revoke them in AWS.
