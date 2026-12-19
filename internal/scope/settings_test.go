package scope

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsControlVaultDiscovery(t *testing.T) {
	cases := []struct {
		name, content        string
		args                 []string
		wantVault, wantError bool
	}{
		{name: "missing", args: []string{"list", "--json"}},
		{name: "enabled", content: "# preferences\naws_vault = true\n", args: []string{"list", "--json"}, wantVault: true},
		{name: "disabled", content: "aws_vault = false\n", args: []string{"list", "--json"}},
		{name: "override off", content: "aws_vault = true\n", args: []string{"list", "--aws-vault=false", "--json"}},
		{name: "override on", content: "aws_vault = false\n", args: []string{"list", "--aws-vault", "--json"}, wantVault: true},
		{name: "invalid value", content: "aws_vault = sensitive-value\n", args: []string{"list"}, wantError: true},
		{name: "unknown setting", content: "unknown = sensitive-value\n", args: []string{"list"}, wantError: true},
		{name: "duplicate", content: "aws_vault = false\naws_vault = true\n", args: []string{"list"}, wantError: true},
		{name: "bypass invalid", content: "bad\n", args: []string{"list", "--aws-vault=false", "--json"}},
		{name: "other command", content: "bad\n", args: []string{"profile", "show", "base", "--json"}},
		{name: "comments and BOM", content: "\ufeff; comment\r\naws_vault = true # store discovery\r\n", args: []string{"list", "--json"}, wantVault: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, out, _, _ := fixture(t, "[profile base]\nregion=eu-west-2\n", "")
			home, err := os.UserHomeDir()
			if err != nil {
				t.Fatal(err)
			}
			if tc.content != "" {
				if err := os.WriteFile(filepath.Join(home, ".aws-scope"), []byte(tc.content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("AWS_SCOPE_AWS_VAULT", exe)
			t.Setenv("SCOPE_TEST_VAULT", "present")
			t.Setenv("SCOPE_TEST_VAULT_NAMES", "base\n")
			err = app.Run(tc.args)
			if (err != nil) != tc.wantError {
				t.Fatalf("error = %v, want error %v", err, tc.wantError)
			}
			if err != nil && strings.Contains(err.Error(), "sensitive-value") {
				t.Fatal("settings value leaked")
			}
			if got := strings.Contains(out.String(), `"aws_vault"`); got != tc.wantVault {
				t.Fatalf("vault metadata = %v, want %v: %s", got, tc.wantVault, out)
			}
		})
	}
}
