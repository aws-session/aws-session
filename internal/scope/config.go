package scope

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Profile struct {
	VaultCredentials *VaultCredentials `json:"aws_vault,omitempty"`
	Name             string            `json:"name"`
	Account          string            `json:"configured_account"`
	Role             string            `json:"configured_role"`
	Provider         string            `json:"provider"`
	Source           string            `json:"source,omitempty"`
	SSOSession       string            `json:"sso_session,omitempty"`
	Region           string            `json:"region,omitempty"`
	MFADetails       []string          `json:"mfa_details"`
	MFA              string            `json:"mfa"`
	Chain            []string          `json:"chain"`
	Files            []string          `json:"files"`
	Dependents       []string          `json:"dependents"`
	Warnings         []string          `json:"warnings"`
	Session          string            `json:"session"`
	Values           map[string]string `json:"-"`
}

type Config struct {
	Profiles                    map[string]*Profile
	Sessions                    map[string]map[string]string
	ConfigPath, CredentialsPath string
}

func configPaths() (string, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	c, k := os.Getenv("AWS_CONFIG_FILE"), os.Getenv("AWS_SHARED_CREDENTIALS_FILE")
	if c == "" {
		c = filepath.Join(home, ".aws", "config")
	}
	if k == "" {
		k = filepath.Join(home, ".aws", "credentials")
	}
	return c, k, nil
}

func LoadConfig() (*Config, error) {
	c, k, err := configPaths()
	if err != nil {
		return nil, err
	}
	return ReadConfig(c, k)
}

// Parse only configuration, never execute providers or inspect AWS private caches.
func ReadConfig(configPath, credentialsPath string) (*Config, error) {
	c := &Config{Profiles: map[string]*Profile{}, Sessions: map[string]map[string]string{}, ConfigPath: configPath, CredentialsPath: credentialsPath}
	for i, path := range []string{configPath, credentialsPath} {
		sections, err := readINI(path)
		if err != nil {
			return nil, err
		}
		for section, values := range sections {
			name := section
			if i == 0 {
				if strings.HasPrefix(section, "sso-session ") {
					c.Sessions[strings.TrimSpace(strings.TrimPrefix(section, "sso-session "))] = values
					continue
				}
				if section != "default" {
					if !strings.HasPrefix(section, "profile ") {
						continue
					}
					name = strings.TrimSpace(strings.TrimPrefix(section, "profile "))
				}
			}
			if name == "" {
				continue
			}
			p := c.Profiles[name]
			if p == nil {
				p = &Profile{Name: name, Values: map[string]string{}, Files: []string{}, Dependents: []string{}, Warnings: []string{}, Chain: []string{}, Session: "unknown", MFADetails: []string{}, Account: "unknown", Role: "-", MFA: "unknown"}
				c.Profiles[name] = p
			}
			p.Files = append(p.Files, path)
			for k, v := range values {
				p.Values[k] = v
			}
		}
	}
	for _, p := range c.Profiles {
		c.describe(p)
	}
	for _, p := range c.Sorted() {
		chain, err := c.Resolve(p.Name)
		p.Chain = chain
		if err != nil {
			p.Warnings = append(p.Warnings, err.Error()+"; inspect the referenced profiles with aws-scope profile show <name>")
		}
		if len(chain) > 0 {
			source := c.Profiles[chain[len(chain)-1]]
			if source != nil && p.Provider == "role" && source != p {
				p.Provider = "role via " + source.Provider
				if p.SSOSession == "" {
					p.SSOSession = source.SSOSession
				}
				if p.MFA == "not configured" {
					p.MFA = source.MFA
				}
			}
		}
		for _, n := range chain {
			if step := c.Profiles[n]; step != nil && step.Values["mfa_serial"] != "" {
				p.MFADetails = append(p.MFADetails, n+": "+step.Values["mfa_serial"])
				p.MFA = "configured"
			}
		}
		for _, n := range chain[1:] {
			if d := c.Profiles[n]; d != nil {
				d.Dependents = append(d.Dependents, p.Name)
			}
		}
	}
	return c, nil
}

func readINI(path string) (map[string]map[string]string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read configuration %s: %w", path, err)
	}
	return parseINI(string(data), path)
}
func parseINI(data, path string) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	section := ""
	scanner := bufio.NewScanner(strings.NewReader(strings.TrimPrefix(data, "\ufeff")))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	line := 0
	nested := false
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") || strings.HasPrefix(text, ";") {
			continue
		}
		if strings.HasPrefix(text, "[") {
			end := strings.Index(text, "]")
			if end < 1 {
				return nil, fmt.Errorf("invalid section in %s at line %d", path, line)
			}
			tail := strings.TrimSpace(text[end+1:])
			if tail != "" && !strings.HasPrefix(tail, "#") && !strings.HasPrefix(tail, ";") {
				return nil, fmt.Errorf("invalid section in %s at line %d", path, line)
			}
			nested = false
			section = strings.TrimSpace(text[1:end])
			if _, ok := out[section]; ok {
				return nil, fmt.Errorf("duplicate section in %s at line %d", path, line)
			}
			out[section] = map[string]string{}
			continue
		}
		// Nested service settings are irrelevant to authentication and are left untouched.
		indented := len(scanner.Text()) > 0 && (scanner.Text()[0] == ' ' || scanner.Text()[0] == '\t')
		if nested && indented {
			continue
		}
		k, v, ok := strings.Cut(text, "=")
		if section == "" || !ok {
			return nil, fmt.Errorf("invalid configuration in %s at line %d", path, line)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if _, ok := out[section][key]; ok {
			return nil, fmt.Errorf("duplicate configuration key in %s at line %d", path, line)
		}
		out[section][key] = strings.TrimSpace(v)
		nested = strings.TrimSpace(v) == ""
	}
	if scanner.Err() != nil {
		return nil, fmt.Errorf("cannot parse configuration %s", path)
	}
	return out, nil
}
func (c *Config) describe(p *Profile) {
	v := p.Values
	p.Source = v["source_profile"]
	p.Region = v["region"]
	p.SSOSession = v["sso_session"]
	p.MFA = "not configured"
	p.Provider = baseProvider(v)
	if p.Provider == "role" && v["credential_source"] != "" {
		p.Provider = "role via " + v["credential_source"]
	}
	if v["mfa_serial"] != "" {
		p.MFA = "configured"
	} else if p.Provider == "sso" || p.Provider == "login" {
		p.MFA = "provider-managed"
	} else if p.Provider == "process" || p.Provider == "web identity" || p.Provider == "unknown" {
		p.MFA = "unknown"
	}
	if arn := strings.SplitN(v["role_arn"], ":", 6); len(arn) == 6 {
		p.Account = arn[4]
		p.Role = strings.TrimPrefix(arn[5], "role/")
	}
	if arn := strings.SplitN(v["login_session"], ":", 6); len(arn) == 6 && regexp.MustCompile(`^[0-9]{12}$`).MatchString(arn[4]) {
		p.Account = arn[4]
	}
	if v["sso_account_id"] != "" {
		p.Account = v["sso_account_id"]
	}
	if v["sso_role_name"] != "" {
		p.Role = v["sso_role_name"]
	}
	count := 0
	for _, k := range []string{"login_session", "credential_process", "web_identity_token_file", "aws_access_key_id"} {
		if v[k] != "" {
			count++
		}
	}
	if v["sso_session"] != "" || v["sso_start_url"] != "" {
		count++
	}
	// A role may use static credentials in the same profile (AWS CLI self-reference).
	if count > 1 {
		p.Warnings = append(p.Warnings, "conflicting authentication providers; review this profile's configuration files")
	}
	if v["role_arn"] != "" && v["web_identity_token_file"] == "" {
		if p.Source == "" && v["credential_source"] == "" {
			p.Warnings = append(p.Warnings, "role requires source_profile or credential_source")
		}
		if p.Source != "" && v["credential_source"] != "" {
			p.Warnings = append(p.Warnings, "source_profile and credential_source conflict")
		}
	}
	if (v["aws_access_key_id"] == "") != (v["aws_secret_access_key"] == "") {
		p.Warnings = append(p.Warnings, "incomplete static credentials; review this profile's credentials file")
	}
	if p.SSOSession != "" {
		if _, ok := c.Sessions[p.SSOSession]; !ok {
			p.Warnings = append(p.Warnings, "missing SSO session; run aws configure sso --profile "+p.Name)
		}
	}
	if p.Provider == "sso" && (v["sso_account_id"] == "" || v["sso_role_name"] == "") {
		p.Warnings = append(p.Warnings, "incomplete SSO target; run aws configure sso --profile "+p.Name)
	}
}
func baseProvider(v map[string]string) string {
	switch {
	case v["role_arn"] != "" && v["web_identity_token_file"] != "":
		return "web identity"
	case v["role_arn"] != "":
		return "role"
	case v["login_session"] != "":
		return "login"
	case v["sso_session"] != "" || v["sso_start_url"] != "":
		return "sso"
	case v["credential_process"] != "":
		return "process"
	case v["aws_access_key_id"] != "" && v["aws_session_token"] != "":
		return "session credentials"
	case v["aws_access_key_id"] != "":
		return "access key"
	case v["credential_source"] != "":
		return "credential source"
	default:
		return "unknown"
	}
}
func (c *Config) Resolve(name string) ([]string, error) {
	chain := []string{}
	seen := map[string]bool{}
	for {
		if seen[name] {
			return chain, fmt.Errorf("circular source chain: %s -> %s", strings.Join(chain, " -> "), name)
		}
		chain = append(chain, name)
		p := c.Profiles[name]
		if p == nil {
			return chain, fmt.Errorf("missing profile in chain: %s", strings.Join(chain, " -> "))
		}
		seen[name] = true
		if p.Values["role_arn"] == "" || p.Values["web_identity_token_file"] != "" || p.Source == "" {
			return chain, nil
		}
		if p.Source == name && p.Values["aws_access_key_id"] != "" && p.Values["aws_secret_access_key"] != "" {
			return chain, nil
		}
		name = p.Source
	}
}
func (c *Config) Sorted() []*Profile {
	names := make([]string, 0, len(c.Profiles))
	for n := range c.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]*Profile, 0, len(names))
	for _, n := range names {
		out = append(out, c.Profiles[n])
	}
	return out
}
func (c *Config) Source(name string) (*Profile, error) {
	chain, err := c.Resolve(name)
	if err != nil {
		return nil, err
	}
	for _, n := range chain {
		if len(c.Profiles[n].Warnings) > 0 {
			return nil, fmt.Errorf("profile %s has configuration warnings; run aws-scope profile show %s", n, n)
		}
	}
	return c.Profiles[chain[len(chain)-1]], nil
}
