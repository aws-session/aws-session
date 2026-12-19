package scope

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeleteProfilePreservesOtherConfiguration(t *testing.T) {
	const config = "\ufeff# config\r\n[profile target] # remove\r\nregion = eu-west-2\r\n# retained comment\r\n[profile keep]\r\nregion = us-east-1\r\n[sso-session shared]\r\nsso_region = eu-west-2\r\n"
	const keys = "; credentials\n[target]\naws_access_key_id = test-id\naws_secret_access_key = test-secret\n\n[keep]\naws_access_key_id = keep-id\naws_secret_access_key = keep-secret\n"
	app, out, _, _ := fixture(t, config, keys)
	cp, kp := os.Getenv("AWS_CONFIG_FILE"), os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if err := os.Chmod(cp, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(kp, 0400); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(kp)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"profile", "delete", "target", "--dry-run"}, {"profile", "delete", "target"}} {
		err := app.Run(args)
		if args[len(args)-1] == "--dry-run" && err != nil {
			t.Fatal(err)
		}
		if args[len(args)-1] == "target" && err == nil {
			t.Fatal("noninteractive delete did not require --yes")
		}
		for path, want := range map[string]string{cp: config, kp: keys} {
			got, err := os.ReadFile(path)
			if err != nil || string(got) != want {
				t.Fatalf("preview changed %s: %v", path, err)
			}
		}
	}
	if strings.Contains(out.String(), "test-secret") {
		t.Fatal("preview exposed a secret")
	}
	if err := app.Run([]string{"profile", "delete", "target", "--yes"}); err != nil {
		t.Fatal(err)
	}
	wantConfig := "\ufeff# config\r\n# retained comment\r\n[profile keep]\r\nregion = us-east-1\r\n[sso-session shared]\r\nsso_region = eu-west-2\r\n"
	wantKeys := "; credentials\n\n[keep]\naws_access_key_id = keep-id\naws_secret_access_key = keep-secret\n"
	for path, want := range map[string]string{cp: wantConfig, kp: wantKeys} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("unexpected deletion result in %s: %q, %v", path, got, err)
		}
	}
	st, err := os.Stat(kp)
	if err != nil || st.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("permissions changed: %v", err)
	}
	if _, err := os.Stat(cp + ".aws-scope.lock"); !os.IsNotExist(err) {
		t.Fatal("lock left behind")
	}
	c, err := LoadConfig()
	if err != nil || c.Profiles["target"] != nil || c.Profiles["keep"] == nil || c.Sessions["shared"] == nil {
		t.Fatalf("unexpected config after deletion: %v", err)
	}
}

func TestDeleteProfileDependenciesAndMissing(t *testing.T) {
	app, _, _, _ := fixture(t, "[profile base]\nregion=x\n[profile role]\nsource_profile=base\n[profile chain]\nsource_profile=role\n", "")
	for _, flag := range []string{"--yes", "--dry-run"} {
		err := app.Run([]string{"profile", "delete", "base", flag})
		if err == nil || !strings.Contains(err.Error(), "role") || !strings.Contains(err.Error(), "chain") {
			t.Fatalf("missing dependency refusal: %v", err)
		}
	}
	if err := app.Run([]string{"profile", "delete", "missing", "--yes"}); err == nil {
		t.Fatal("deleted missing profile")
	}
}

func TestDeleteDefaultAndCredentialsOnly(t *testing.T) {
	for _, name := range []string{"default", "only-keys"} {
		t.Run(name, func(t *testing.T) {
			config := "[profile other]\nregion=x\n"
			if name == "default" {
				config += "[default]\nregion=y\n[profile default]\noutput=json\n"
			}
			app, _, _, _ := fixture(t, config, "["+name+"]\naws_access_key_id=id\naws_secret_access_key=secret\n")
			if err := app.Run([]string{"profile", "delete", name, "--yes"}); err != nil {
				t.Fatal(err)
			}
			c, err := LoadConfig()
			if err != nil || c.Profiles[name] != nil {
				t.Fatalf("profile remains: %v", err)
			}
		})
	}
}

type changingConfirmation struct {
	change func()
	input  *strings.Reader
}

func (r *changingConfirmation) Read(p []byte) (int, error) {
	if r.change != nil {
		r.change()
		r.change = nil
	}
	return r.input.Read(p)
}

func TestDeleteConfirmationAndConcurrentEdits(t *testing.T) {
	for _, answer := range []string{"no\n", "yes\n", "change"} {
		t.Run(strings.TrimSpace(answer), func(t *testing.T) {
			original := "[profile target]\nregion=x\n"
			app, _, _, _ := fixture(t, original, "")
			app.Interactive = true
			app.In = strings.NewReader(answer)
			path := os.Getenv("AWS_CONFIG_FILE")
			if answer == "change" {
				app.In = &changingConfirmation{input: strings.NewReader("yes\n"), change: func() {
					if err := os.WriteFile(path, []byte(original+"# external edit\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}}
			}
			err := app.Run([]string{"profile", "delete", "target"})
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			switch answer {
			case "no\n":
				if err != nil || string(data) != original {
					t.Fatalf("cancel changed file: %v", err)
				}
			case "yes\n":
				if err != nil || bytes.Contains(data, []byte("[profile target]")) {
					t.Fatalf("confirmed delete failed: %v", err)
				}
			case "change":
				if err == nil || string(data) != original+"# external edit\n" {
					t.Fatalf("external edit overwritten: %v", err)
				}
			}
		})
	}
}

func TestDeleteLockedOrSymlinkedFiles(t *testing.T) {
	for _, mode := range []string{"lock", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			original := "[profile target]\nregion=x\n"
			app, _, _, _ := fixture(t, original, "")
			path := os.Getenv("AWS_CONFIG_FILE")
			if mode == "lock" {
				if err := os.WriteFile(path+".aws-scope.lock", nil, 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				target := filepath.Join(t.TempDir(), "real-config")
				if err := os.Rename(path, target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Skip(err)
				}
			}
			if err := app.Run([]string{"profile", "delete", "target", "--yes"}); err == nil {
				t.Fatal("unsafe deletion allowed")
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != original {
				t.Fatalf("original file changed: %v", err)
			}
		})
	}
}

func TestCompactListDetails(t *testing.T) {
	app, out, _, _ := fixture(t, "[profile login]\nlogin_session=arn:aws:sts::123456789012:assumed-role/Admin/session\n[profile role]\nrole_arn=arn:aws:iam::234567890123:role/Viewer\nsource_profile=login\nmfa_serial=arn:aws:iam::123456789012:mfa/device\n", "")
	if err := app.Run([]string{"list"}); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "AWS login") || !strings.Contains(text, "MFA configured") {
		t.Fatalf("missing details: %s", text)
	}
	for _, omitted := range []string{"SOURCE", "AUTHENTICATION", "SESSION", "provider-managed", "role via"} {
		if strings.Contains(text, omitted) {
			t.Fatalf("unexpected %s: %s", omitted, text)
		}
	}
}

func TestDeleteVaultCredentials(t *testing.T) {
	cases := []struct {
		name, mode, answer                  string
		flags                               []string
		wantDeleted, wantRemoved, wantError bool
	}{
		{name: "remove", mode: "present", flags: []string{"--yes", "--aws-vault"}, wantDeleted: true, wantRemoved: true},
		{name: "confirmed remove", mode: "present", answer: "yes\n", flags: []string{"--aws-vault"}, wantDeleted: true, wantRemoved: true},
		{name: "preview", mode: "present", flags: []string{"--dry-run", "--aws-vault"}},
		{name: "cancel", mode: "present", answer: "no\n", flags: []string{"--aws-vault"}},
		{name: "no confirmation", mode: "present", flags: []string{"--aws-vault"}, wantError: true},
		{name: "missing executable", mode: "missing", flags: []string{"--yes", "--aws-vault"}, wantError: true},
		{name: "store unavailable", mode: "fail", flags: []string{"--yes", "--aws-vault"}, wantError: true},
		{name: "failed removal", mode: "remove-fail", flags: []string{"--yes", "--aws-vault"}, wantDeleted: true, wantRemoved: true, wantError: true},
		{name: "discovery preference never enables removal", mode: "present", flags: []string{"--yes"}, wantDeleted: true},
		{name: "inherited credential not targeted", mode: "present", flags: []string{"--yes", "--aws-vault"}, wantDeleted: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, out, diagnostics, _ := fixture(t, "[profile source]\nregion=x\n[profile target]\nrole_arn=arn:aws:iam::123456789012:role/Admin\nsource_profile=source\n", "")
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			if tc.mode == "missing" {
				exe = filepath.Join(t.TempDir(), "missing")
			}
			t.Setenv("AWS_SCOPE_AWS_VAULT", exe)
			t.Setenv("SCOPE_TEST_VAULT", tc.mode)
			names := "source\ntarget\n"
			if tc.name == "inherited credential not targeted" {
				names = "source\n"
			}
			t.Setenv("SCOPE_TEST_VAULT_NAMES", names)
			log := filepath.Join(t.TempDir(), "removed")
			t.Setenv("SCOPE_TEST_VAULT_REMOVE_LOG", log)
			home, err := os.UserHomeDir()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, ".aws-scope"), []byte("aws_vault = true\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.answer != "" {
				app.Interactive = true
				app.In = strings.NewReader(tc.answer)
			}
			args := append([]string{"profile", "delete", "target"}, tc.flags...)
			err = app.Run(args)
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, want error %v", err, tc.wantError)
			}
			if tc.mode == "remove-fail" && (err == nil || !strings.Contains(err.Error(), "local profile") || !strings.Contains(err.Error(), "credentials may remain")) {
				t.Fatalf("unclear partial result: %v", err)
			}
			c, loadErr := LoadConfig()
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if got := c.Profiles["target"] == nil; got != tc.wantDeleted {
				t.Fatalf("deleted = %v, want %v", got, tc.wantDeleted)
			}
			if c.Profiles["source"] == nil {
				t.Fatal("source deleted")
			}
			data, logErr := os.ReadFile(log)
			if tc.wantRemoved {
				if logErr != nil || string(data) != "target" {
					t.Fatalf("wrong vault removal target: %q %v", data, logErr)
				}
			} else if !os.IsNotExist(logErr) {
				t.Fatalf("vault removal ran unexpectedly: %q %v", data, logErr)
			}
			if strings.Contains(out.String()+diagnostics.String(), "private backend details") {
				t.Fatal("raw diagnostics leaked")
			}
		})
	}
}

func TestDeleteVaultRefusesDependents(t *testing.T) {
	app, _, _, _ := fixture(t, "[profile base]\nregion=x\n[profile child]\nsource_profile=base\n", "")
	log := filepath.Join(t.TempDir(), "removed")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_SCOPE_AWS_VAULT", exe)
	t.Setenv("SCOPE_TEST_VAULT", "present")
	t.Setenv("SCOPE_TEST_VAULT_REMOVE_LOG", log)
	if err := app.Run([]string{"profile", "delete", "base", "--yes", "--aws-vault"}); err == nil {
		t.Fatal("dependent profile ignored")
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatal("vault removal ran despite dependency")
	}
}

func TestReplaceProfileFileFailurePreservesReadOnlyDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials")
	const original = "original credentials"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := replaceProfileFile(filepath.Join(t.TempDir(), "missing"), path, before.Mode()); err == nil {
		t.Fatal("replacement with missing staged file succeeded")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != original {
		t.Fatalf("failed replacement changed original: %q, %v", data, err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("failed replacement changed permissions: %v -> %v", before.Mode(), after.Mode())
	}
}
