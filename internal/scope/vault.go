package scope

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// VaultCredentials describes storage metadata, never credential values or validity.
type VaultCredentials struct {
	Status string `json:"status"`
	Source string `json:"source,omitempty"`
}

func (a *App) discoverVault(c *Config) {
	name := vaultExecutable()
	stored, err := storedVaultNames(name)
	if err != nil {
		fmt.Fprintln(a.Err, "aws-vault: stored credentials unknown; check installation, selected backend and store access with aws-vault list --credentials")
	}
	for _, p := range c.Profiles {
		v := &VaultCredentials{Status: "unknown"}
		p.VaultCredentials = v
		if err != nil {
			continue
		}
		if stored[p.Name] {
			v.Status = "present"
			continue
		}
		chain, resolveErr := c.Resolve(p.Name)
		if resolveErr != nil {
			continue
		}
		v.Status = "absent"
		for _, source := range chain[1:] {
			if stored[source] {
				v.Status = "present"
				v.Source = source
				break
			}
		}
	}
}

func vaultExecutable() string {
	if name := os.Getenv("AWS_SCOPE_AWS_VAULT"); name != "" {
		return name
	}
	return "aws-vault"
}

func removeVaultCredentials(path, name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// AWS Scope already obtained confirmation. Never interpret a profile name as flags.
	cmd := exec.CommandContext(ctx, path, "remove", "--force", "--", name)
	return cmd.Run()
}

func storedVaultNames(path string) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, path, "list", "--credentials").Output()
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, line := range strings.Split(string(output), "\n") {
		if line = strings.TrimSuffix(line, "\r"); line != "" {
			names[line] = true
		}
	}
	return names, nil
}
