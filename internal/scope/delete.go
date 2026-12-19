package scope

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type profileDeletion struct {
	path     string
	before   fileSnapshot
	after    []byte
	sections map[string]bool
}

// Retain original bytes outside the selected sections, including all comments.
func removeProfileSections(data []byte, sections map[string]bool) []byte {
	var out bytes.Buffer
	removing := false
	for i, line := range strings.SplitAfter(string(data), "\n") {
		text := strings.TrimSpace(line)
		if i == 0 {
			text = strings.TrimPrefix(text, "\ufeff")
		}
		if strings.HasPrefix(text, "[") {
			if end := strings.Index(text, "]"); end > 0 {
				removing = sections[strings.TrimSpace(text[1:end])]
			}
		}
		if !removing || text == "" || strings.HasPrefix(text, "#") || strings.HasPrefix(text, ";") {
			out.WriteString(line)
		} else if i == 0 && strings.HasPrefix(line, "\ufeff") {
			out.WriteString("\ufeff")
		}
	}
	return out.Bytes()
}

func (a *App) deleteProfile(name string, yes, dryRun, removeVault bool) error {
	configPath, credentialsPath, err := configPaths()
	if err != nil {
		return err
	}
	initial := map[string]fileSnapshot{}
	for _, path := range []string{configPath, credentialsPath} {
		absolute, e := filepath.Abs(path)
		if e != nil {
			return e
		}
		before, e := snapshot(absolute)
		if e != nil {
			return e
		}
		initial[absolute] = before
	}
	c, err := ReadConfig(configPath, credentialsPath)
	if err != nil {
		return err
	}
	for path, before := range initial {
		if e := unchanged(path, before); e != nil {
			return e
		}
	}
	if c.Profiles[name] == nil {
		return fmt.Errorf("profile %q not found; run aws-scope list", name)
	}
	var dependents []string
	// Check actual references, including incomplete profiles, rather than only resolved chains.
	for _, p := range c.Sorted() {
		if p.Name == name {
			continue
		}
		seen := map[string]bool{}
		for current := p; current != nil && !seen[current.Name]; current = c.Profiles[current.Source] {
			seen[current.Name] = true
			if current.Source == name {
				dependents = append(dependents, p.Name)
				break
			}
		}
	}
	if len(dependents) > 0 {
		return fmt.Errorf("cannot delete %q: these profiles depend on it:\n  %s", name, strings.Join(dependents, "\n  "))
	}
	plans := map[string]*profileDeletion{}
	for i, path := range []string{c.ConfigPath, c.CredentialsPath} {
		path, err = filepath.Abs(path)
		if err != nil {
			return err
		}
		plan := plans[path]
		if plan == nil {
			before := initial[path]
			plan = &profileDeletion{path: path, before: before, sections: map[string]bool{}}
			plans[path] = plan
		}
		section := name
		if i == 0 && name != "default" {
			section = "profile " + name
		}
		plan.sections[section] = true
		if i == 0 && name == "default" {
			plan.sections["profile default"] = true
		}
	}
	var paths []string
	for path, plan := range plans {
		plan.after = removeProfileSections(plan.before.data, plan.sections)
		if !bytes.Equal(plan.after, plan.before.data) {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	fmt.Fprintf(a.Out, "Remove local profile %q from:\n", name)
	for _, path := range paths {
		fmt.Fprintf(a.Out, "  %s\n", path)
	}
	if removeVault {
		fmt.Fprintf(a.Out, "Also remove aws-vault stored credentials named %q from the selected store. Inherited source credentials remain.\n", name)
	} else {
		fmt.Fprintln(a.Out, "aws-vault stored credentials remain.")
	}
	fmt.Fprintln(a.Out, "Shared SSO sessions and login sessions remain. AWS access is not revoked.")
	if dryRun {
		return nil
	}
	if !yes {
		if !a.Interactive {
			return errors.New("profile delete requires confirmation; use --dry-run to preview or --yes to delete")
		}
		ok, e := a.confirm("Delete this profile?")
		if e != nil {
			return e
		}
		if !ok {
			fmt.Fprintln(a.Out, "Deletion cancelled.")
			return nil
		}
	}
	vaultPath := ""
	vaultHasEntry := false
	if removeVault {
		vaultPath, err = exec.LookPath(vaultExecutable())
		if err != nil {
			return errors.New("aws-vault not found; profile has not been deleted; install aws-vault or set AWS_SCOPE_AWS_VAULT")
		}
	}
	if removeVault {
		names, e := storedVaultNames(vaultPath)
		if e != nil {
			return errors.New("cannot check aws-vault store; profile has not been deleted; check aws-vault list --credentials")
		}
		vaultHasEntry = names[name]
	}

	// Lock both files, even if only one contains the profile, to protect dependencies.
	var allPaths []string
	for path := range plans {
		allPaths = append(allPaths, path)
	}
	sort.Strings(allPaths)
	var locks []string
	defer func() {
		for _, path := range locks {
			os.Remove(path)
		}
	}()
	for _, path := range allPaths {
		if !plans[path].before.exists {
			continue
		}
		lock, e := os.OpenFile(path+".aws-scope.lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return fmt.Errorf("configuration is locked or unavailable: %s", path)
		}
		lock.Close()
		locks = append(locks, path+".aws-scope.lock")
	}
	for _, path := range allPaths {
		if err := unchanged(path, plans[path].before); err != nil {
			return err
		}
	}
	// Stage every replacement before changing either file.
	staged := map[string]string{}
	defer func() {
		for _, path := range staged {
			os.Remove(path)
		}
	}()
	for _, path := range paths {
		temp, e := stageProfileFile(path, plans[path].after, plans[path].before.mode)
		if e != nil {
			return e
		}
		staged[path] = temp
	}
	for _, path := range allPaths {
		if err := unchanged(path, plans[path].before); err != nil {
			return err
		}
	}
	var committed []string
	for _, path := range paths {
		if err := replaceProfileFile(staged[path], path, plans[path].before.mode); err != nil {
			for _, previous := range committed {
				plan := plans[previous]
				expected := fileSnapshot{exists: true, data: plan.after, mode: plan.before.mode}
				if e := unchanged(previous, expected); e != nil {
					return fmt.Errorf("deletion partially completed; inspect %s: %w", previous, err)
				}
				temp, e := stageProfileFile(previous, plan.before.data, plan.before.mode)
				if e == nil {
					e = replaceProfileFile(temp, previous, plan.before.mode)
					os.Remove(temp)
				}
				if e != nil {
					return fmt.Errorf("deletion partially completed; could not restore %s: %w", previous, e)
				}
			}
			return fmt.Errorf("deletion failed; original files restored: %w", err)
		}
		committed = append(committed, path)
	}
	fmt.Fprintf(a.Out, "Deleted local profile %q.\n", name)
	if removeVault && vaultHasEntry {
		if err := removeVaultCredentials(vaultPath, name); err != nil {
			return fmt.Errorf("local profile %q was deleted, but aws-vault credential removal did not complete successfully; credentials may remain; check the selected store and retry aws-vault remove for this name", name)
		}
		fmt.Fprintf(a.Out, "Removed aws-vault stored credentials named %q.\n", name)
	} else if removeVault {
		fmt.Fprintf(a.Out, "No direct aws-vault stored credentials found for %q.\n", name)
	}
	return nil
}

func stageProfileFile(path string, data []byte, mode os.FileMode) (string, error) {
	temp, err := os.CreateTemp(filepath.Dir(path), ".aws-scope-delete-*")
	if err != nil {
		return "", err
	}
	defer temp.Close()
	ok := false
	defer func() {
		if !ok {
			os.Remove(temp.Name())
		}
	}()
	if err = temp.Chmod(mode); err != nil {
		return "", err
	}
	if _, err = temp.Write(data); err != nil {
		return "", err
	}
	if err = temp.Sync(); err != nil {
		return "", err
	}
	if err = temp.Close(); err != nil {
		return "", err
	}
	ok = true
	return temp.Name(), nil
}

// Windows cannot replace a destination with the read-only attribute set.
// The staged replacement already carries the original mode. If the rename
// fails, restore the original destination's mode before returning.
func replaceProfileFile(staged, path string, mode os.FileMode) error {
	if runtime.GOOS != "windows" || mode&0200 != 0 {
		return os.Rename(staged, path)
	}
	if err := os.Chmod(path, mode|0200); err != nil {
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		if restoreErr := os.Chmod(path, mode); restoreErr != nil {
			return fmt.Errorf("replacement failed: %w; could not restore permissions on %s: %v", err, path, restoreErr)
		}
		return err
	}
	return nil
}
