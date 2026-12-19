package scope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ExitError carries the child exit code without echoing potentially sensitive diagnostics.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("child exited with status %d", e.Code) }

type awsError struct{ kind string }

func (e *awsError) Error() string {
	return "AWS CLI " + e.kind + "; check configuration, connectivity and permissions using the AWS CLI directly (AWS output suppressed to protect credentials)"
}
func classify(data []byte) string {
	s := strings.ToLower(string(data))
	if strings.Contains(s, "please reauthenticate using 'aws login'") && strings.Contains(s, "session has expired") {
		return "authentication required"
	}
	if strings.Contains(s, "error loading login session token") && (strings.Contains(s, "unable to load a existing login session") || strings.Contains(s, "unable to load an existing login session") || strings.Contains(s, "unable to load a login session")) {
		return "authentication required"
	}
	if strings.Contains(s, "error loading sso token") && strings.Contains(s, "does not exist") {
		return "authentication required"
	}
	for _, text := range []string{"token has expired", "sso session associated with this profile has expired", "login session has expired", "no login session"} {
		if strings.Contains(s, text) {
			return "authentication required"
		}
	}

	switch {
	case strings.Contains(s, "you must specify a region"):
		return "region not configured; set AWS_REGION or configure a region on the target or source profile"
	case strings.Contains(s, "accessdenied") || strings.Contains(s, "access denied") || strings.Contains(s, "insufficient permissions"):
		return "permission denied"
	case strings.Contains(s, "could not connect") || strings.Contains(s, "connection") || strings.Contains(s, "ssl validation"):
		return "network or TLS failure"
	case strings.Contains(s, "invalid choice") || strings.Contains(s, "unknown options"):
		return "unsupported command; upgrade AWS CLI v2"
	default:
		return "credential operation failed"
	}
}
func (a *App) awsPath() (string, error) {
	name := a.AWS
	if name == "" {
		name = "aws"
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", errors.New("AWS CLI v2 not found; install AWS CLI v2 or set AWS_SCOPE_AWS to a trusted executable")
	}
	return path, nil
}

var cliVersion = regexp.MustCompile(`aws-cli/(\d+)\.(\d+)\.(\d+)`)

func (a *App) checkAWS(env []string) error {
	path, err := a.awsPath()
	if err != nil {
		return err
	}
	cmd := exec.Command(path, "--version")
	cmd.Env = env
	b, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New("could not determine AWS CLI version")
	}
	v := cliVersion.FindSubmatch(b)
	if len(v) != 4 {
		return errors.New("unrecognised AWS CLI version; AWS CLI v2.32.0 or later is required")
	}
	major, _ := strconv.Atoi(string(v[1]))
	minor, _ := strconv.Atoi(string(v[2]))
	if major != 2 || minor < 32 {
		return errors.New("AWS CLI v2.32.0 or later is required")
	}
	return nil
}
func (a *App) aws(env []string, interactive bool, args ...string) ([]byte, error) {
	path, err := a.awsPath()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path, args...)
	cmd.Env = setEnv(setEnv(env, "AWS_PAGER", ""), "AWS_CLI_AUTO_PROMPT", "off")
	var out bytes.Buffer
	var diagnostics bytes.Buffer
	if interactive {
		cmd.Stdin = a.In
		cmd.Stdout = a.Err
		cmd.Stderr = a.Err
	} else {
		cmd.Stdout = &out
		cmd.Stderr = &diagnostics
	}
	if err := runProcess(cmd); err != nil {
		if interactive {
			return nil, errors.New("AWS authentication/setup command failed; configuration changes made by AWS CLI may remain")
		}
		return nil, &awsError{classify(diagnostics.Bytes())}
	}
	return out.Bytes(), nil
}

type credentials struct {
	Version         int
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string
	SessionToken    string
	Expiration      string
}

func parseCredentials(data []byte) (credentials, error) {
	var c credentials
	if err := json.Unmarshal(data, &c); err != nil || c.Version != 1 || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return credentials{}, errors.New("AWS CLI returned malformed credentials (output suppressed)")
	}
	for _, s := range []string{c.AccessKeyID, c.SecretAccessKey, c.SessionToken, c.Expiration} {
		if strings.ContainsAny(s, "\x00\r\n") {
			return credentials{}, errors.New("AWS CLI returned invalid credential fields")
		}
	}
	if c.Expiration != "" {
		t, err := time.Parse(time.RFC3339, c.Expiration)
		if err != nil {
			return credentials{}, errors.New("AWS CLI returned an invalid expiration")
		}
		if !t.After(time.Now()) {
			return credentials{}, &awsError{"authentication required"}
		}
	}
	return c, nil
}
func (a *App) export(name string, env []string) (credentials, error) {
	b, err := a.aws(env, false, "configure", "export-credentials", "--profile", name, "--format", "process")
	if err != nil {
		return credentials{}, err
	}
	return parseCredentials(b)
}
func (a *App) loginContext(target, source *Profile) {
	fmt.Fprintf(a.Err, "Requested profile %s: configured account %s, role %s\n", target.Name, target.Account, target.Role)
	fmt.Fprintf(a.Err, "Authenticating source %s: configured account %s\n", source.Name, source.Account)
	if baseProvider(source.Values) == "login" {
		if source.Account != "unknown" && strings.HasPrefix(source.Values["login_session"], "arn:aws:iam::") {
			fmt.Fprintf(a.Err, "Sign into the source account first if needed: https://%s.signin.aws.amazon.com/console/\n", source.Account)
		}
		fmt.Fprintln(a.Err, "Choose the SOURCE identity in your browser. AWS CLI uses the console session you select; the profile does not select a browser account.")
		fmt.Fprintf(a.Err, "For another browser session: aws-scope login %s --remote\n", target.Name)
	}
}

// A refreshed assumed-role console session may have a new session name while
// retaining the same configured role. IAM users and other identity forms match exactly.
func sameLoginIdentity(before, after string) bool {
	principal := func(arn string) string {
		parts := strings.SplitN(arn, ":", 6)
		if len(parts) == 6 && parts[0] == "arn" && parts[2] == "sts" && strings.HasPrefix(parts[5], "assumed-role/") && strings.Count(parts[5], "/") >= 2 {
			return arn[:strings.LastIndex(arn, "/")]
		}
		return arn
	}
	return principal(before) == principal(after)
}
func (a *App) login(source *Profile, env []string, remote bool) error {
	if err := a.checkAWS(env); err != nil {
		return err
	}
	args := []string{}
	switch baseProvider(source.Values) {
	case "login":
		args = []string{"login"}
	case "sso":
		if remote {
			return errors.New("--remote is for native AWS login; for SSO use aws sso login --profile " + source.Name + " --no-browser --use-device-code")
		}
		args = []string{"sso", "login"}
	default:
		return fmt.Errorf("AWS Scope does not manage login for provider %s; use the provider's setup instructions", source.Provider)
	}
	args = append(args, "--profile", source.Name)
	if remote {
		args = append(args, "--remote")
	}
	_, err := a.aws(env, true, args...)
	if err != nil {
		return err
	}
	if baseProvider(source.Values) == "login" && source.Values["login_session"] != "" {
		updated, e := LoadConfig()
		if e != nil {
			return e
		}
		actual := updated.Profiles[source.Name]
		if actual == nil || !sameLoginIdentity(source.Values["login_session"], actual.Values["login_session"]) {
			return fmt.Errorf("AWS CLI changed the login identity configured for source %s; stopping instead of continuing with a different identity. Review aws-scope profile show %s and restore the intended login_session before retrying. AWS CLI configuration changes have not been rolled back", source.Name, source.Name)
		}
	}
	return nil
}
func (a *App) execute(name string, command []string, profileOnly, noLogin, quiet bool, shell string) error {
	c, err := LoadConfig()
	if err != nil {
		return err
	}
	source, err := c.Source(name)
	if err != nil {
		return err
	}
	env, err := isolatedEnv(os.Environ(), c, name)
	if err != nil {
		return err
	}
	if err = a.checkAWS(env); err != nil {
		return err
	}
	creds, err := a.export(name, env)
	if err != nil {
		var e *awsError
		if errors.As(err, &e) && e.kind == "authentication required" && a.Interactive && !noLogin && (baseProvider(source.Values) == "login" || baseProvider(source.Values) == "sso") {
			loginEnv, loginEnvErr := isolatedEnv(os.Environ(), c, source.Name)
			if loginEnvErr != nil {
				return loginEnvErr
			}
			if !quiet {
				a.loginContext(c.Profiles[name], source)
			}
			if err = a.login(source, loginEnv, false); err != nil {
				return err
			}
			creds, err = a.export(name, env)
		}
	}
	if err != nil {
		return fmt.Errorf("%w; inspect the native error with aws sts get-caller-identity --profile %s. If authentication is needed, run aws-scope login %s", err, name, name)
	}
	if profileOnly {
		env = setEnv(env, "AWS_PROFILE", name)
	} else {
		if creds.SessionToken == "" {
			return errors.New("credentials are not temporary; use --profile-only to use this provider without exporting permanent credentials")
		}
		env = setEnv(env, "AWS_ACCESS_KEY_ID", creds.AccessKeyID)
		env = setEnv(env, "AWS_SECRET_ACCESS_KEY", creds.SecretAccessKey)
		env = setEnv(env, "AWS_SESSION_TOKEN", creds.SessionToken)
		if creds.Expiration != "" {
			env = setEnv(env, "AWS_SESSION_EXPIRATION", creds.Expiration)
			expiry, _ := time.Parse(time.RFC3339, creds.Expiration)
			if time.Until(expiry) < 15*time.Minute && !quiet {
				fmt.Fprintln(a.Err, "Warning: exported credentials expire in less than 15 minutes; this snapshot will not refresh")
			}
		}
	}
	env = setEnv(env, "AWS_SCOPE", name)
	if len(command) == 0 {
		shell, err = selectShell(shell)
		if err != nil {
			return err
		}
		command = []string{shell}
		if !quiet {
			fmt.Fprintf(a.Err, "AWS Scope: %s (configured account %s, role %s; identity unverified)\n", name, c.Profiles[name].Account, c.Profiles[name].Role)
		}
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = env
	cmd.Stdin = a.In
	cmd.Stdout = a.Out
	cmd.Stderr = a.Err
	if err = runProcess(cmd); err != nil {
		var e *exec.ExitError
		if errors.As(err, &e) {
			code := e.ExitCode()
			if code < 0 {
				code = interruptedExitCode(e)
			}
			return &ExitError{code}
		}
		return fmt.Errorf("cannot start child command: %w", err)
	}
	return nil
}

type identity struct {
	Account string `json:"Account"`
	ARN     string `json:"Arn"`
	UserID  string `json:"UserId"`
}

func (a *App) identity(env []string, name string) (*identity, error) {
	args := []string{"sts", "get-caller-identity", "--output", "json"}
	if name != "" {
		args = append(args, "--profile", name)
	}
	b, err := a.aws(env, false, args...)
	if err != nil {
		return nil, err
	}
	var id identity
	if json.Unmarshal(b, &id) != nil || id.Account == "" || id.ARN == "" {
		return nil, errors.New("AWS CLI returned invalid identity JSON")
	}
	return &id, nil
}

type statusResult struct {
	Profile           *Profile  `json:"profile"`
	Source            string    `json:"source"`
	Identity          *identity `json:"profile_identity"`
	Expiration        string    `json:"expiration,omitempty"`
	InheritedIdentity *identity `json:"inherited_environment_identity,omitempty"`
	InheritedPresent  bool      `json:"inherited_environment_credentials_present"`
	Warnings          []string  `json:"warnings"`
}

func (a *App) status(args []string, asJSON bool) error {
	name := os.Getenv("AWS_SCOPE")
	if name == "" {
		name = os.Getenv("AWS_PROFILE")
	}
	if name == "" {
		name = os.Getenv("AWS_DEFAULT_PROFILE")
	}
	if name == "" {
		name = "default"
	}
	if len(args) > 0 {
		name = args[0]
	}
	c, err := LoadConfig()
	if err != nil {
		return err
	}

	inherited := envMap(os.Environ())
	if len(args) == 0 && c.Profiles[name] == nil && (inherited["AWS_ACCESS_KEY_ID"] != "" || inherited["AWS_SECRET_ACCESS_KEY"] != "") {
		if err = a.checkAWS(os.Environ()); err != nil {
			return err
		}
		id, e := a.identity(os.Environ(), "")
		r := statusResult{Source: "inherited environment", InheritedPresent: true, InheritedIdentity: id, Warnings: []string{"selected profile is not configured; showing inherited environment identity only"}}
		if e != nil {
			r.Warnings = append(r.Warnings, "inherited environment identity could not be verified")
		}
		if asJSON {
			if err = a.json(r); err != nil {
				return err
			}
		} else {
			fmt.Fprintln(a.Out, "Profile: unavailable; inherited environment credentials are active")
			if id != nil {
				fmt.Fprintln(a.Out, "Verified inherited environment identity:", id.ARN)
			} else {
				fmt.Fprintln(a.Out, "Inherited environment identity: unverified")
			}
		}
		return e
	}
	source, err := c.Source(name)
	if err != nil {
		return err
	}
	env, err := isolatedEnv(os.Environ(), c, name)
	if err != nil {
		return err
	}
	if err = a.checkAWS(env); err != nil {
		return err
	}

	r := statusResult{Profile: c.Profiles[name], Source: source.Name, Warnings: []string{}}
	id, idErr := a.identity(env, name)
	r.Identity = id
	if idErr != nil {
		r.Warnings = append(r.Warnings, idErr.Error())
	}
	if cred, e := a.export(name, env); e == nil {
		r.Expiration = cred.Expiration
	}
	m := envMap(os.Environ())
	if m["AWS_ACCESS_KEY_ID"] != "" || m["AWS_SECRET_ACCESS_KEY"] != "" {
		r.InheritedPresent = true
		inherited, e := a.identity(os.Environ(), "")
		r.InheritedIdentity = inherited
		if e != nil {
			r.Warnings = append(r.Warnings, "inherited environment identity could not be verified")
		}
	}
	if asJSON {
		if err = a.json(r); err != nil {
			return err
		}
	} else {
		a.show(r.Profile)
		if id != nil {
			fmt.Fprintf(a.Out, "Verified profile identity: %s (account %s)\n", id.ARN, id.Account)
		} else {
			fmt.Fprintln(a.Out, "Profile identity: unavailable")
		}
		fmt.Fprintln(a.Out, "Credential expiration:", dash(r.Expiration))
		if r.InheritedPresent {
			if r.InheritedIdentity != nil {
				fmt.Fprintln(a.Out, "Inherited environment identity:", r.InheritedIdentity.ARN)
			} else {
				fmt.Fprintln(a.Out, "Inherited environment identity: unverified")
			}
		}
		for _, w := range r.Warnings {
			fmt.Fprintln(a.Err, w)
		}
	}
	if idErr != nil {
		return errors.New("profile identity verification failed; status did not initiate interactive login")
	}
	return nil
}
func (a *App) logout(names []string, all bool) error {
	c, err := LoadConfig()
	if err != nil {
		return err
	}
	sources := map[string]*Profile{}
	var failures []error
	if all {
		for _, p := range c.Sorted() {
			source, e := c.Source(p.Name)
			if e != nil {
				failures = append(failures, e)
				continue
			}
			if baseProvider(source.Values) == "login" || baseProvider(source.Values) == "sso" {
				sources[source.Name] = source
			}
		}
	} else {
		source, e := c.Source(names[0])
		if e != nil {
			return e
		}
		sources[source.Name] = source
	}
	hasSSO := false
	for _, source := range sources {
		if baseProvider(source.Values) == "sso" {
			hasSSO = true
		}
	}
	if hasSSO {
		fmt.Fprintln(a.Err, "Warning: AWS SSO logout clears cached SSO sessions across ALL profiles, including profiles outside this configuration.")
		if !a.Interactive {
			return errors.New("SSO logout requires interactive confirmation because it affects all SSO sessions")
		}
		ok, e := a.confirm("Clear all SSO sessions?")
		if e != nil {
			return e
		}
		if !ok {
			return errors.New("logout cancelled")
		}
	}
	if len(sources) == 0 && len(failures) == 0 {
		return errors.New("no managed login or SSO sources found")
	}
	ssoDone := false
	for _, p := range c.Sorted() {
		source := sources[p.Name]
		if source == nil {
			continue
		}
		env, e := isolatedEnv(os.Environ(), c, source.Name)
		if e != nil {
			failures = append(failures, e)
			continue
		}
		if e = a.checkAWS(env); e != nil {
			return e
		}
		fmt.Fprintf(a.Err, "Logging out source %s; dependent profiles: %s\n", source.Name, dash(strings.Join(source.Dependents, ", ")))
		var args []string
		switch baseProvider(source.Values) {
		case "login":
			args = []string{"logout", "--profile", source.Name}
		case "sso":
			if ssoDone {
				continue
			}
			ssoDone = true
			args = []string{"sso", "logout"}
		default:
			failures = append(failures, fmt.Errorf("logout is not managed for %s (%s)", source.Name, source.Provider))
			continue
		}
		if _, e = a.aws(env, false, args...); e != nil {
			failures = append(failures, e)
		}
	}
	fmt.Fprintln(a.Err, "Previously issued STS credentials may remain valid until expiry.")
	return errors.Join(failures...)
}
