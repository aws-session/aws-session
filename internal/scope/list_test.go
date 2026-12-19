package scope

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestListGroupsSharedSSO(t *testing.T) {
	app, out, _, _ := fixture(t, `[profile sso-envisr]
sso_account_id=692859940706
sso_role_name=AdministratorAccess
sso_start_url=https://truveal.awsapps.com/start/
sso_region=eu-west-1
[profile sso-truveal]
sso_account_id=258625444492
sso_role_name=AdministratorAccess
sso_start_url=https://truveal.awsapps.com/start
sso_region=eu-west-1
[profile deploy]
role_arn=arn:aws:iam::258625444492:role/Deploy
source_profile=sso-truveal
[profile other-region]
sso_account_id=123456789012
sso_role_name=Viewer
sso_start_url=https://truveal.awsapps.com/start
sso_region=us-east-1
[sso-session corp]
sso_start_url=https://company.awsapps.com/start
sso_region=eu-west-1
[profile client-a]
sso_session=corp
sso_account_id=123456789012
sso_role_name=Viewer
[profile client-b]
sso_session=corp
sso_account_id=234567890123
sso_role_name=Admin
[sso-session separate]
sso_start_url=https://company.awsapps.com/start
sso_region=eu-west-1
[profile independent]
sso_session=separate
sso_account_id=345678901234
sso_role_name=Viewer
`, "")
	if err := app.Run([]string{"list"}); err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")[1:] {
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "SSO:") {
			rows = append(rows, strings.TrimSpace(strings.Split(text, "  ")[0]))
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		rows = append(rows, strings.Repeat(" ", indent)+strings.Fields(text)[0])
	}
	want := []string{"SSO: corp", "  client-a", "  client-b", "independent", "other-region", "SSO: https://truveal.awsapps.com/start (eu-west-1)", "  sso-envisr", "  sso-truveal", "    deploy"}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Fatalf("unexpected SSO hierarchy:\n%s", strings.Join(rows, "\n"))
	}
	out.Reset()
	if err := app.Run([]string{"list", "--json"}); err != nil {
		t.Fatal(err)
	}
	var profiles []Profile
	if err := json.Unmarshal(out.Bytes(), &profiles); err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 7 {
		t.Fatalf("JSON should contain only 7 real profiles, got %d", len(profiles))
	}
	for i, p := range profiles {
		if i > 0 && profiles[i-1].Name >= p.Name {
			t.Fatal("JSON no longer sorted")
		}
	}
}
