package scope

import (
	"fmt"
	"strings"
)

// Keys are compared case-insensitively, including on Windows.
func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, s := range env {
		if k, v, ok := strings.Cut(s, "="); ok {
			m[strings.ToUpper(k)] = v
		}
	}
	return m
}
func setEnv(env []string, k, v string) []string {
	out := make([]string, 0, len(env)+1)
	for _, s := range env {
		name, _, _ := strings.Cut(s, "=")
		if !strings.EqualFold(name, k) {
			out = append(out, s)
		}
	}
	return append(out, k+"="+v)
}
func isolatedEnv(in []string, c *Config, name string) ([]string, error) {
	chain, err := c.Resolve(name)
	if err != nil {
		return nil, err
	}
	source := c.Profiles[chain[len(chain)-1]]
	v := source.Values
	m := envMap(in)
	keepKeys := map[string]bool{}
	if strings.EqualFold(v["credential_source"], "Environment") {
		if m["AWS_ACCESS_KEY_ID"] == "" || m["AWS_SECRET_ACCESS_KEY"] == "" {
			return nil, fmt.Errorf("profile %s explicitly requires inherited environment credentials", source.Name)
		}
		for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"} {
			keepKeys[k] = true
		}
	}
	if v["credential_source"] == "EcsContainer" {
		for _, k := range []string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"} {
			keepKeys[k] = true
		}
	}
	remove := map[string]bool{}
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN", "AWS_SESSION_EXPIRATION", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SCOPE", "AWS_VAULT", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"} {
		remove[k] = true
	}
	out := []string{}
	for _, s := range in {
		k, _, _ := strings.Cut(s, "=")
		k = strings.ToUpper(k)
		if !remove[k] || keepKeys[k] {
			out = append(out, s)
		}
	}
	// Normalize the effective region for both AWS CLI (AWS_DEFAULT_REGION) and
	// SDKs. Chained login providers need a region even when the target omits it.
	region := m["AWS_REGION"]
	if region == "" {
		region = m["AWS_DEFAULT_REGION"]
	}
	if region == "" {
		region = c.Profiles[name].Region
	}
	if region == "" {
		region = source.Region
	}
	if region != "" {
		out = setEnv(out, "AWS_DEFAULT_REGION", region)
	}
	return out, nil
}
