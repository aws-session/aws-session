package scope

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as a native mock AWS CLI and child command on every OS.
func TestMain(m *testing.M) {
	if os.Getenv("SCOPE_TEST_HELPER") == "1" {
		os.Exit(mockAWS(os.Args[1:]))
	}
	os.Exit(m.Run())
}
func mockAWS(args []string) int {
	if os.Getenv("SCOPE_TEST_VAULT") != "" {
		if len(args) == 4 && args[0] == "remove" && args[1] == "--force" && args[2] == "--" {
			if path := os.Getenv("SCOPE_TEST_VAULT_REMOVE_LOG"); path != "" {
				if err := os.WriteFile(path, []byte(args[3]), 0600); err != nil {
					return 2
				}
			}
			if os.Getenv("SCOPE_TEST_VAULT") == "remove-fail" {
				fmt.Fprintln(os.Stderr, "private backend details")
				return 1
			}
			// Removal must happen after local profile sections have been removed.
			config, err := LoadConfig()
			if err != nil || config.Profiles[args[3]] != nil {
				return 4
			}
			return 0
		}
		if strings.Join(args, " ") != "list --credentials" {
			return 3
		}
		if os.Getenv("SCOPE_TEST_VAULT") == "fail" {
			fmt.Fprintln(os.Stderr, "private backend details")
			return 1
		}
		fmt.Print(os.Getenv("SCOPE_TEST_VAULT_NAMES"))
		return 0
	}

	if len(args) > 0 && args[0] == "--wait" {
		if e := os.WriteFile(os.Getenv("SCOPE_TEST_READY"), []byte(fmt.Sprint(os.Getpid())), 0600); e != nil {
			return 2
		}
		for {
			time.Sleep(time.Hour)
		}
	}
	if len(args) > 0 && args[0] == "--wrapper" {
		exe, _ := os.Executable()
		child := exec.Command(exe, "--wait")
		child.Env = os.Environ()
		if e := runProcess(child); e != nil {
			if x, ok := e.(*exec.ExitError); ok {
				return interruptedExitCode(x)
			}
			return 2
		}
		return 0
	}

	if len(args) > 0 && args[0] == "--child" {
		m := envMap(os.Environ())
		out := map[string]any{"args": args[1:]}
		for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_SCOPE", "AWS_DEFAULT_REGION", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_VAULT", "UNRELATED"} {
			out[k] = m[k]
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return 0
	}
	if len(args) > 0 && args[0] == "--exit" {
		return 42
	}
	if len(args) > 0 && args[0] == "--version" {
		fmt.Println("aws-cli/2.32.0 mock")
		return 0
	}
	if log := os.Getenv("SCOPE_TEST_LOG"); log != "" {
		f, e := os.OpenFile(log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			return 2
		}
		fmt.Fprintln(f, strings.Join(args, " "))
		f.Close()
	}
	joined := strings.Join(args, " ")
	mode := os.Getenv("SCOPE_TEST_MODE")
	if mode == "setup" && (strings.HasPrefix(joined, "login ") || strings.HasPrefix(joined, "configure sso ")) {
		name := ""
		for i, arg := range args {
			if arg == "--profile" && i+1 < len(args) {
				name = args[i+1]
			}
		}
		f, e := os.OpenFile(os.Getenv("AWS_CONFIG_FILE"), os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			return 2
		}
		defer f.Close()
		if strings.HasPrefix(joined, "configure sso ") {
			fmt.Fprintf(f, "\n[profile %s]\nsso_start_url=https://example.com\nsso_region=eu-west-2\nsso_account_id=123456789012\nsso_role_name=Viewer\n", name)
		} else {
			fmt.Fprintf(f, "\n[profile %s]\nlogin_session=session\n", name)
		}
		return 0
	}
	if strings.HasPrefix(joined, "login ") || strings.HasPrefix(joined, "sso login ") {
		if mode == "switch-identity" {
			data, e := os.ReadFile(os.Getenv("AWS_CONFIG_FILE"))
			if e != nil {
				return 2
			}
			data = bytes.ReplaceAll(data, []byte("login_session = session"), []byte("login_session = arn:aws:iam::999999999999:user/wrong"))
			if e = os.WriteFile(os.Getenv("AWS_CONFIG_FILE"), data, 0600); e != nil {
				return 2
			}
		}

		_ = os.WriteFile(os.Getenv("SCOPE_TEST_MARKER"), []byte(os.Getenv("AWS_DEFAULT_REGION")), 0600)
		return 0
	}
	if strings.Contains(joined, "logout") {
		return 0
	}
	if strings.HasPrefix(joined, "sts ") {
		if mode == "denied" {
			fmt.Fprintln(os.Stderr, "AccessDenied SECRET-DIAGNOSTIC")
			return 1
		}
		fmt.Println(`{"Account":"123456789012","Arn":"arn:aws:sts::123456789012:assumed-role/Admin/mock","UserId":"test"}`)
		return 0
	}
	if !strings.HasPrefix(joined, "configure export-credentials ") {
		return 2
	}
	if mode == "no-region" || (mode == "require-region-login" && os.Getenv("AWS_DEFAULT_REGION") == "") {
		fmt.Fprintln(os.Stderr, "You must specify a region. SECRET-DIAGNOSTIC")
		return 1
	}
	if mode == "require-region-login" || mode == "expired" || mode == "login-expired" || mode == "login-missing" || mode == "switch-identity" {
		if _, err := os.Stat(os.Getenv("SCOPE_TEST_MARKER")); err != nil {
			if mode == "login-expired" {
				fmt.Fprintln(os.Stderr, "Your session has expired or credentials have changed. Please reauthenticate using 'aws login'.")
			} else if mode == "login-missing" {
				fmt.Fprintln(os.Stderr, "Error loading login session token: Unable to load a existing login session for session example. Please reauthenticate with 'aws login'.")
			} else {
				fmt.Fprintln(os.Stderr, "Error loading SSO Token: token has expired SECRET-DIAGNOSTIC")
			}
			return 1
		}
	}
	if mode == "denied" {
		fmt.Fprintln(os.Stderr, "AccessDenied SECRET-DIAGNOSTIC")
		return 1
	}
	if mode == "network" {
		fmt.Fprintln(os.Stderr, "Could not connect to endpoint SECRET-DIAGNOSTIC")
		return 1
	}
	if mode == "malformed" {
		fmt.Fprintln(os.Stdout, `{"AccessKeyId":"SECRET-DIAGNOSTIC",oops`)
		return 0
	}
	if mode == "static" {
		fmt.Println(`{"Version":1,"AccessKeyId":"mock-key","SecretAccessKey":"mock-secret"}`)
		return 0
	}
	expiration := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	fmt.Printf("{\"Version\":1,\"AccessKeyId\":\"mock-key\",\"SecretAccessKey\":\"mock-secret\",\"SessionToken\":\"mock-token\",\"Expiration\":%q}\n", expiration)
	return 0
}
func TestListGroupsSourceProfiles(t *testing.T) {
	app, out, _, _ := fixture(t, `[profile z-source]
credential_process = unused
[profile a-role]
source_profile = z-source
[profile b-chain]
source_profile = a-role
[profile orphan]
source_profile = missing
[profile cycle-a]
source_profile = cycle-b
[profile cycle-b]
source_profile = cycle-a
`, "")
	if err := app.Run([]string{"list"}); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")[1:] {
		name := strings.Fields(line)[0]
		indent := len(line) - len(strings.TrimLeft(line, " "))
		names = append(names, strings.Repeat(" ", indent)+name)
	}
	want := []string{"orphan", "z-source", "  a-role", "    b-chain", "cycle-a", "  cycle-b"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("profile hierarchy = %q, want %q", names, want)
	}
}

func fixture(t *testing.T, config, keys string) (*App, *bytes.Buffer, *bytes.Buffer, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	cp := filepath.Join(dir, "config")
	kp := filepath.Join(dir, "credentials")
	if err := os.WriteFile(cp, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, []byte(keys), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cp)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", kp)
	t.Setenv("SCOPE_TEST_HELPER", "1")
	t.Setenv("SCOPE_TEST_MODE", "")
	t.Setenv("SCOPE_TEST_MARKER", filepath.Join(dir, "session"))
	log := filepath.Join(dir, "calls")
	t.Setenv("SCOPE_TEST_LOG", log)
	t.Setenv("CI", "true")
	out, diagnostics := new(bytes.Buffer), new(bytes.Buffer)
	app := NewApp(strings.NewReader(""), out, diagnostics)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	app.AWS = exe
	return app, out, diagnostics, log
}

const loginConfig = "[profile base]\nlogin_session = session\nregion = eu-west-2\n[profile prod]\nrole_arn = arn:aws:iam::123456789012:role/Admin\nsource_profile = base\nregion = eu-west-1\n"

func TestOfflineDiscovery(t *testing.T) {
	app, out, _, log := fixture(t, loginConfig+"[sso-session corp]\nsso_region = eu-west-2\nsso_start_url = https://example.com/start\n[profile client]\nsso_session = corp\nsso_account_id = 234567890123\nsso_role_name = Viewer\n", "[default]\naws_access_key_id = NEVER-PRINT-KEY\naws_secret_access_key = NEVER-PRINT-SECRET\n")
	if err := app.Run([]string{"list", "--json"}); err != nil {
		t.Fatal(err)
	}
	var p []Profile
	if err := json.Unmarshal(out.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if len(p) != 4 {
		t.Fatal(len(p))
	}
	if strings.Contains(out.String(), "NEVER-PRINT") {
		t.Fatal("secret leaked")
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatal("offline list executed provider")
	}
	out.Reset()
	if err := app.Run([]string{"profile", "show", "prod", "--json"}); err != nil {
		t.Fatal(err)
	}
	var prod Profile
	_ = json.Unmarshal(out.Bytes(), &prod)
	if prod.Provider != "role via login" || prod.Account != "123456789012" || !reflect.DeepEqual(prod.Chain, []string{"prod", "base"}) {
		t.Fatalf("unexpected profile: %+v", prod)
	}
}
func TestResolutionErrors(t *testing.T) {
	for _, tc := range []struct{ name, data, want string }{{"missing", "[profile a]\nrole_arn=x\nsource_profile=missing\n", "missing profile"}, {"cycle", "[profile a]\nrole_arn=x\nsource_profile=b\n[profile b]\nrole_arn=y\nsource_profile=a\n", "circular source chain"}} {
		t.Run(tc.name, func(t *testing.T) {
			fixture(t, tc.data, "")
			c, e := LoadConfig()
			if e != nil {
				t.Fatal(e)
			}
			_, e = c.Resolve("a")
			if e == nil || !strings.Contains(e.Error(), tc.want) {
				t.Fatal(e)
			}
		})
	}
}
func TestSelfReferenceWithStaticSource(t *testing.T) {
	fixture(t, "[profile self]\nrole_arn=arn:aws:iam::123456789012:role/Admin\nsource_profile=self\n", "[self]\naws_access_key_id=key\naws_secret_access_key=secret\n")
	c, e := LoadConfig()
	if e != nil {
		t.Fatal(e)
	}
	chain, e := c.Resolve("self")
	if e != nil || len(chain) != 1 {
		t.Fatal(chain, e)
	}
}
func TestExecIsolationAndArguments(t *testing.T) {
	app, out, _, _ := fixture(t, loginConfig, "")
	for k, v := range map[string]string{"AWS_ACCESS_KEY_ID": "inherited", "AWS_SECRET_ACCESS_KEY": "inherited", "AWS_PROFILE": "wrong", "AWS_SCOPE": "outer", "AWS_ROLE_ARN": "wrong", "AWS_WEB_IDENTITY_TOKEN_FILE": "wrong", "AWS_CONTAINER_CREDENTIALS_FULL_URI": "wrong", "AWS_VAULT": "outer", "UNRELATED": "keep"} {
		t.Setenv(k, v)
	}
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	exe, _ := os.Executable()
	args := []string{"exec", "prod", "--", exe, "--child", "argument with spaces", "日本語", "$HOME; $(false)", "--quiet"}
	if e := app.Run(args); e != nil {
		t.Fatal(e)
	}
	var got map[string]any
	if e := json.Unmarshal(out.Bytes(), &got); e != nil {
		t.Fatal(e)
	}
	if got["AWS_ACCESS_KEY_ID"] != "mock-key" || got["AWS_SCOPE"] != "prod" || got["UNRELATED"] != "keep" || got["AWS_DEFAULT_REGION"] != "eu-west-1" {
		t.Fatal(got)
	}
	for _, k := range []string{"AWS_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_VAULT"} {
		if got[k] != "" {
			t.Errorf("%s leaked", k)
		}
	}
	if !reflect.DeepEqual(got["args"], []any{"argument with spaces", "日本語", "$HOME; $(false)", "--quiet"}) {
		t.Fatal(got["args"])
	}
	if os.Getenv("AWS_PROFILE") != "wrong" {
		t.Fatal("parent environment changed")
	}
}
func TestProfileModeAndStaticRejection(t *testing.T) {
	app, out, _, _ := fixture(t, loginConfig, "")
	t.Setenv("SCOPE_TEST_MODE", "static")
	exe, _ := os.Executable()
	if e := app.Run([]string{"exec", "prod", "--", exe, "--child"}); e == nil || !strings.Contains(e.Error(), "--profile-only") {
		t.Fatal(e)
	}
	out.Reset()
	if e := app.Run([]string{"exec", "prod", "--profile-only", "--", exe, "--child"}); e != nil {
		t.Fatal(e)
	}
	var m map[string]any
	_ = json.Unmarshal(out.Bytes(), &m)
	if m["AWS_PROFILE"] != "prod" || m["AWS_ACCESS_KEY_ID"] != "" {
		t.Fatal(m)
	}
}
func TestAuthenticationRetryAndRedaction(t *testing.T) {
	for _, tc := range []struct {
		mode                          string
		interactive, noLogin, success bool
		logins                        int
	}{{"expired", true, false, true, 1}, {"login-expired", true, false, true, 1}, {"login-missing", true, false, true, 1}, {"expired", false, false, false, 0}, {"expired", true, true, false, 0}, {"denied", true, false, false, 0}, {"network", true, false, false, 0}, {"malformed", true, false, false, 0}, {"no-region", true, false, false, 0}} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			app, out, diagnostics, log := fixture(t, loginConfig, "")
			app.Interactive = tc.interactive
			t.Setenv("SCOPE_TEST_MODE", tc.mode)
			exe, _ := os.Executable()
			args := []string{"exec", "prod"}
			if tc.noLogin {
				args = append(args, "--no-login")
			}
			args = append(args, "--", exe, "--child")
			err := app.Run(args)
			if (err == nil) != tc.success {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(log)
			count := strings.Count(string(b), "login --profile base")
			if count != tc.logins {
				t.Fatal(string(b))
			}
			if strings.Contains(fmt.Sprint(err)+out.String()+diagnostics.String(), "SECRET-DIAGNOSTIC") {
				t.Fatal("leaked AWS output")
			}
			if n := strings.Count(string(b), "export-credentials"); n > 2 {
				t.Fatal("unbounded retries")
			}
		})
	}
}
func TestExitAndArgumentValidation(t *testing.T) {
	app, _, _, _ := fixture(t, loginConfig, "")
	exe, _ := os.Executable()
	err := app.Run([]string{"exec", "prod", "--", exe, "--exit"})
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 42 {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"exec", "prod", "--bogus"}, {"exec", "prod", "--env", "--profile-only"}, {"exec", "prod", "echo", "hello"}, {"exec", "prod", "--shell", "sh", "--", "echo"}} {
		if app.Run(args) == nil {
			t.Fatal(args)
		}
	}
}
func TestEnvironmentSource(t *testing.T) {
	fixture(t, "[profile env]\nrole_arn=x\ncredential_source=Environment\n", "")
	c, _ := LoadConfig()
	_, err := isolatedEnv([]string{}, c, "env")
	if err == nil {
		t.Fatal("missing inherited credentials accepted")
	}
	env, err := isolatedEnv([]string{"aws_access_key_id=key", "AWS_SECRET_ACCESS_KEY=secret", "AWS_PROFILE=wrong", "UNRELATED=ok"}, c, "env")
	if err != nil {
		t.Fatal(err)
	}
	m := envMap(env)
	if m["AWS_ACCESS_KEY_ID"] != "key" || m["AWS_PROFILE"] != "" || m["UNRELATED"] != "ok" {
		t.Fatal("incorrect environment filtering")
	}
}
func TestCreateRolePreservesConfig(t *testing.T) {
	app, out, _, _ := fixture(t, loginConfig, "")
	app.Interactive = true
	app.In = strings.NewReader("3\nbase\narn:aws:iam::234567890123:role/Deploy\neu-west-2\n\ny\n")
	before, _ := os.ReadFile(os.Getenv("AWS_CONFIG_FILE"))
	if err := app.Run([]string{"profile", "create", "new"}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(os.Getenv("AWS_CONFIG_FILE"))
	if !bytes.HasPrefix(after, before) || !bytes.Contains(after, []byte("[profile new]")) {
		t.Fatal("existing config changed")
	}
	if !strings.Contains(out.String(), "234567890123") {
		t.Fatal(out.String())
	}
	c, _ := LoadConfig()
	if c.Profiles["new"].Source != "base" {
		t.Fatal("source missing")
	}
}
func TestCreateCancellationAndConcurrency(t *testing.T) {
	app, _, _, _ := fixture(t, loginConfig, "")
	app.Interactive = true
	app.In = strings.NewReader("3\nbase\narn:aws:iam::234567890123:role/Deploy\n\n\nn\n")
	path := os.Getenv("AWS_CONFIG_FILE")
	before, _ := snapshot(path)
	if err := app.Run([]string{"profile", "create", "new"}); err == nil {
		t.Fatal("cancel expected")
	}
	if err := unchanged(path, before); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(path, []byte(loginConfig+"\n# concurrent edit\n"), 0600)
	if err := appendProfile(path, "new", map[string]string{"source_profile": "base"}, before, func() error { return nil }); err == nil {
		t.Fatal("concurrent edit overwritten")
	}
}
func TestNoninteractiveCreateAndDuplicate(t *testing.T) {
	app, _, _, _ := fixture(t, loginConfig, "")
	if app.Run([]string{"profile", "create", "new"}) == nil {
		t.Fatal("noninteractive create accepted")
	}
	app.Interactive = true
	if app.Run([]string{"profile", "create", "base"}) == nil {
		t.Fatal("duplicate accepted")
	}
}
func TestStatusAndBroadLogout(t *testing.T) {
	app, out, _, log := fixture(t, loginConfig+"[profile sso]\nsso_start_url=https://example.com\nsso_region=eu-west-2\nsso_account_id=123456789012\nsso_role_name=Viewer\n", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "inherited")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "inherited")
	if err := app.Run([]string{"status", "prod", "--json"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "inherited_environment_identity") || strings.Contains(out.String(), "mock-secret") {
		t.Fatal(out.String())
	}
	if err := app.Run([]string{"logout", "sso"}); err == nil {
		t.Fatal("broad logout without confirmation")
	}
	b, _ := os.ReadFile(log)
	if strings.Contains(string(b), "sso logout") {
		t.Fatal("logged out before confirmation")
	}
	app.Interactive = true
	app.In = strings.NewReader("y\n")
	if err := app.Run([]string{"logout", "--all"}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(log)
	if strings.Count(string(b), "logout --profile base") != 1 || strings.Count(string(b), "sso logout") != 1 {
		t.Fatal(string(b))
	}
}
func TestCredentialValidation(t *testing.T) {
	for _, data := range []string{`{}`, `{"Version":2,"AccessKeyId":"a","SecretAccessKey":"s"}`, `{"Version":1,"AccessKeyId":"a","SecretAccessKey":"s","Expiration":"yesterday"}`, `{"Version":1,"AccessKeyId":"a","SecretAccessKey":"s","Expiration":"2000-01-01T00:00:00Z"}`, `{"Version":1,"AccessKeyId":"a\n","SecretAccessKey":"s"}`} {
		if _, e := parseCredentials([]byte(data)); e == nil {
			t.Fatal("invalid credentials accepted")
		}
	}
}

func TestIndentedConfigurationAndMFAChain(t *testing.T) {
	fixture(t, "[profile base]\n  login_session = session\n[profile intermediate]\n  role_arn = arn:aws:iam::123456789012:role/First\n  source_profile = base\n  mfa_serial = arn:aws:iam::123456789012:mfa/test\n[profile leaf]\nrole_arn = arn:aws:iam::234567890123:role/Second\nsource_profile = intermediate\ns3 =\n  addressing_style = path\n", "")
	c, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Profiles["leaf"]; p.MFA != "configured" || len(p.MFADetails) != 1 || p.Provider != "role via login" {
		t.Fatalf("MFA/source chain missing: %+v", p)
	}
}
func TestMissingAWSAndCompletion(t *testing.T) {
	app, out, _, _ := fixture(t, loginConfig, "")
	app.AWS = filepath.Join(t.TempDir(), "missing-aws")
	if err := app.Run([]string{"exec", "prod", "--", "echo"}); err == nil {
		t.Fatal("missing executable accepted")
	}
	if err := app.Run([]string{"list"}); err != nil {
		t.Fatal("offline list requires AWS", err)
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		out.Reset()
		if err := app.Run([]string{"completion", shell}); err != nil {
			t.Fatal(err)
		}
		if out.Len() == 0 {
			t.Fatal("empty completion")
		}
	}
}

func TestNativeProfileSetupDelegation(t *testing.T) {
	for _, choice := range []string{"1", "2"} {
		t.Run(choice, func(t *testing.T) {
			app, out, _, log := fixture(t, loginConfig, "")
			t.Setenv("SCOPE_TEST_MODE", "setup")
			app.Interactive = true
			app.In = strings.NewReader(choice + "\ny\n")
			if e := app.Run([]string{"profile", "create", "new"}); e != nil {
				t.Fatal(e)
			}
			b, _ := os.ReadFile(log)
			want := "login --profile new"
			if choice == "2" {
				want = "configure sso --profile new"
			}
			if !strings.Contains(string(b), want) || !strings.Contains(out.String(), "Profile: new") {
				t.Fatal(string(b), out.String())
			}
		})
	}
}
func TestSSOAutomaticLogin(t *testing.T) {
	app, _, _, log := fixture(t, "[profile sso]\nsso_start_url=https://example.com\nsso_region=eu-west-2\nsso_account_id=123456789012\nsso_role_name=Viewer\n", "")
	app.Interactive = true
	t.Setenv("SCOPE_TEST_MODE", "expired")
	exe, _ := os.Executable()
	if e := app.Run([]string{"exec", "sso", "--", exe, "--child"}); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(log)
	if strings.Count(string(b), "sso login --profile sso") != 1 {
		t.Fatal(string(b))
	}
}

func TestStatusEnvironmentWithoutProfile(t *testing.T) {
	app, out, _, _ := fixture(t, "", "")
	t.Setenv("AWS_SCOPE", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_DEFAULT_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "inherited")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "inherited")
	if e := app.Run([]string{"status", "--json"}); e != nil {
		t.Fatal(e)
	}
	var result map[string]any
	if e := json.Unmarshal(out.Bytes(), &result); e != nil {
		t.Fatal(e)
	}
	if result["profile"] != nil || result["profile_identity"] != nil || result["inherited_environment_identity"] == nil {
		t.Fatal("inherited credentials confused with configured profile")
	}
}

func TestLoginUsesSourceRegion(t *testing.T) {
	app, _, _, _ := fixture(t, loginConfig, "")
	app.Interactive = true
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("SCOPE_TEST_MODE", "expired")
	exe, _ := os.Executable()
	if e := app.Run([]string{"exec", "prod", "--", exe, "--child"}); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(os.Getenv("SCOPE_TEST_MARKER"))
	if e != nil || string(b) != "eu-west-2" {
		t.Fatal("login used target role region instead of authentication source region", string(b), e)
	}
}

func TestLoginExplainsSourceAccountAndSupportsRemote(t *testing.T) {
	config := strings.Replace(loginConfig, "login_session = session", "login_session = arn:aws:iam::531206945835:user/example", 1)
	app, _, diagnostics, log := fixture(t, config, "")
	app.Interactive = true
	c, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.Profiles["base"].Account != "531206945835" || c.Profiles["prod"].Account != "123456789012" {
		t.Fatal("source and target accounts confused")
	}
	if err = app.Run([]string{"login", "prod", "--remote"}); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	if !strings.Contains(string(calls), "login --profile base --remote") || strings.Contains(string(calls), "login --profile prod") {
		t.Fatal(string(calls))
	}
	for _, want := range []string{"Authenticating source base", "531206945835", "123456789012", "SOURCE identity"} {
		if !strings.Contains(diagnostics.String(), want) {
			t.Fatalf("missing login guidance %q", want)
		}
	}
}

func TestDifferentLoginIdentityStopsAutomaticExecution(t *testing.T) {
	app, out, _, log := fixture(t, loginConfig, "")
	app.Interactive = true
	t.Setenv("SCOPE_TEST_MODE", "switch-identity")
	exe, _ := os.Executable()
	err := app.Run([]string{"exec", "prod", "--", exe, "--child"})
	if err == nil || !strings.Contains(err.Error(), "changed the login identity") {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	if strings.Count(string(calls), "export-credentials") != 1 || out.Len() != 0 {
		t.Fatal("continued execution after identity changed")
	}
}

func TestRoleWithoutRegionAutomaticallyLogsIntoSource(t *testing.T) {
	config := strings.Replace(loginConfig, "region = eu-west-1\n", "", 1)
	app, out, _, log := fixture(t, config, "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("SCOPE_TEST_MODE", "require-region-login")
	app.Interactive = true
	exe, _ := os.Executable()
	if err := app.Run([]string{"exec", "prod", "--", exe, "--child"}); err != nil {
		t.Fatal(err)
	}
	var child map[string]any
	if err := json.Unmarshal(out.Bytes(), &child); err != nil {
		t.Fatal(err)
	}
	if child["AWS_DEFAULT_REGION"] != "eu-west-2" {
		t.Fatal("source region not used")
	}
	calls, _ := os.ReadFile(log)
	if strings.Count(string(calls), "login --profile base") != 1 || strings.Count(string(calls), "export-credentials") != 2 {
		t.Fatal(string(calls))
	}
}

func TestRegionPrecedenceForCLIAndSDKs(t *testing.T) {
	fixture(t, loginConfig, "")
	c, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env  []string
		want string
	}{
		{nil, "eu-west-1"},
		{[]string{"AWS_DEFAULT_REGION=us-east-2"}, "us-east-2"},
		{[]string{"AWS_REGION=ap-south-1"}, "ap-south-1"},
		{[]string{"AWS_REGION=ap-south-1", "AWS_DEFAULT_REGION=us-east-2"}, "ap-south-1"},
	} {
		env, e := isolatedEnv(tc.env, c, "prod")
		if e != nil {
			t.Fatal(e)
		}
		if envMap(env)["AWS_DEFAULT_REGION"] != tc.want {
			t.Fatal("incorrect effective region", tc.want)
		}
	}
}

func TestLoginIdentityComparison(t *testing.T) {
	for _, tc := range []struct {
		before, after string
		equal         bool
	}{
		{"arn:aws:sts::123456789012:assumed-role/Admin/old", "arn:aws:sts::123456789012:assumed-role/Admin/new", true},
		{"arn:aws:sts::123456789012:assumed-role/Admin/old", "arn:aws:sts::999999999999:assumed-role/Admin/new", false},
		{"arn:aws:sts::123456789012:assumed-role/Admin/old", "arn:aws:sts::123456789012:assumed-role/Other/new", false},
		{"arn:aws:iam::123456789012:user/a", "arn:aws:iam::123456789012:user/b", false},
	} {
		if sameLoginIdentity(tc.before, tc.after) != tc.equal {
			t.Fatal("incorrect identity comparison")
		}
	}
}

func TestListVaultDiscovery(t *testing.T) {
	const config = `[profile base]
credential_process = unused
[profile role]
role_arn = arn:aws:iam::123456789012:role/Admin
source_profile = base
[profile chained]
role_arn = arn:aws:iam::123456789012:role/Viewer
source_profile = role
[profile empty]
credential_process = unused
[profile broken]
role_arn = arn:aws:iam::123456789012:role/Admin
source_profile = missing
[profile cycle]
role_arn = arn:aws:iam::123456789012:role/Admin
source_profile = cycle
`
	for _, mode := range []string{"present", "empty", "fail", "missing"} {
		t.Run(mode, func(t *testing.T) {
			app, out, diagnostics, _ := fixture(t, config, "")
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("AWS_SCOPE_AWS_VAULT", executable)
			t.Setenv("SCOPE_TEST_VAULT", mode)
			if mode == "present" {
				t.Setenv("SCOPE_TEST_VAULT_NAMES", "base\r\n")
			} else {
				t.Setenv("SCOPE_TEST_VAULT_NAMES", "")
			}
			if mode == "missing" {
				t.Setenv("AWS_SCOPE_AWS_VAULT", filepath.Join(t.TempDir(), "missing"))
			}
			if err := app.Run([]string{"list", "--aws-vault", "--json"}); err != nil {
				t.Fatal(err)
			}
			var profiles []Profile
			if err := json.Unmarshal(out.Bytes(), &profiles); err != nil {
				t.Fatal(err)
			}
			for _, p := range profiles {
				wantStatus, wantSource := "absent", ""
				if mode == "fail" || mode == "missing" || p.Name == "broken" || p.Name == "cycle" {
					wantStatus = "unknown"
				}
				if mode == "present" && (p.Name == "base" || p.Name == "role" || p.Name == "chained") {
					wantStatus = "present"
					if p.Name != "base" {
						wantSource = "base"
					}
				}
				if p.VaultCredentials == nil || p.VaultCredentials.Status != wantStatus || p.VaultCredentials.Source != wantSource {
					t.Fatalf("%s: got %+v, want %s via %s", p.Name, p.VaultCredentials, wantStatus, wantSource)
				}
			}
			if strings.Contains(diagnostics.String(), "private backend details") {
				t.Fatal("leaked backend diagnostics")
			}
			if (mode == "fail" || mode == "missing") && !strings.Contains(diagnostics.String(), "stored credentials unknown") {
				t.Fatal("missing discovery warning")
			}
			out.Reset()
			if err := app.Run([]string{"list", "--aws-vault"}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "DETAILS") {
				t.Fatal("missing details column")
			}
			if strings.Contains(out.String(), "SOURCE") || strings.Contains(out.String(), "SESSION") {
				t.Fatal("verbose columns in compact list")
			}
			count := strings.Count(out.String(), "aws-vault stored-creds")
			if mode == "present" && count != 1 {
				t.Fatalf("want one direct storage marker, got %d", count)
			}
			if mode != "present" && count != 0 {
				t.Fatal("unexpected storage marker")
			}
			out.Reset()
			if err := app.Run([]string{"list", "--json"}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "aws_vault") {
				t.Fatal("default JSON changed")
			}
		})
	}
}
