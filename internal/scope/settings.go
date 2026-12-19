package scope

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AWS Scope preferences never contain AWS credentials or replace AWS config.
type settings struct{ AWSVault bool }

func loadSettings() (settings, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return settings{}, err
	}
	path := filepath.Join(home, ".aws-scope")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return settings{}, nil
	}
	if err != nil {
		return settings{}, fmt.Errorf("read AWS Scope settings %s: %w", path, err)
	}
	var result settings
	seen := false
	scanner := bufio.NewScanner(strings.NewReader(strings.TrimPrefix(string(data), "\ufeff")))
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") || strings.HasPrefix(text, ";") {
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok || strings.TrimSpace(key) != "aws_vault" || seen {
			return settings{}, fmt.Errorf("invalid AWS Scope setting in %s at line %d; expected aws_vault = true or false", path, line)
		}
		if i := strings.IndexAny(value, "#;"); i >= 0 {
			value = value[:i]
		}
		switch strings.TrimSpace(value) {
		case "true":
			result.AWSVault = true
		case "false":
			result.AWSVault = false
		default:
			return settings{}, fmt.Errorf("invalid aws_vault value in %s at line %d; use true or false", path, line)
		}
		seen = true
	}
	if err := scanner.Err(); err != nil {
		return settings{}, fmt.Errorf("read AWS Scope settings %s: %w", path, err)
	}
	return result, nil
}
