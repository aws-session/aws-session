package scope

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Read one byte at a time so a buffered reader cannot consume input intended for
// a subsequent native AWS CLI prompt on the same terminal.
func (a *App) ask(prompt string) (string, error) {
	fmt.Fprint(a.Err, prompt+" ")
	var line []byte
	var b [1]byte
	for {
		_, err := io.ReadFull(a.In, b[:])
		if err != nil {
			return "", errors.New("input ended; setup cancelled")
		}
		if b[0] == '\n' {
			break
		}
		if b[0] != '\r' {
			line = append(line, b[0])
		}
		if len(line) > 4096 {
			return "", errors.New("input too long")
		}
	}
	return strings.TrimSpace(string(line)), nil
}
func (a *App) confirm(prompt string) (bool, error) {
	v, err := a.ask(prompt + " [y/N]")
	return strings.EqualFold(v, "y") || strings.EqualFold(v, "yes"), err
}

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@+-]*$`)
var roleARN = regexp.MustCompile(`^arn:[a-z0-9-]+:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$`)

func (a *App) create(args []string) error {
	if !a.Interactive {
		return errors.New("profile create requires an interactive terminal; use aws login --profile <name>, aws configure sso --profile <name>, or configure a role in your AWS config")
	}
	c, err := LoadConfig()
	if err != nil {
		return err
	}
	name := ""
	if len(args) > 0 {
		name = args[0]
	} else {
		name, err = a.ask("New profile name:")
		if err != nil {
			return err
		}
	}
	if !profileName.MatchString(name) {
		return errors.New("use a profile name containing letters, numbers, dots, underscores, @, + or -")
	}
	if c.Profiles[name] != nil {
		return fmt.Errorf("profile %q already exists; choose another name", name)
	}
	before, err := snapshot(c.ConfigPath)
	if err != nil {
		return err
	}
	keysBefore, err := snapshot(c.CredentialsPath)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Err, "Choose how you sign in. A profile names access to an account/role; authentication sources and SSO sessions can be shared.")
	method, err := a.ask("Authentication: 1) AWS console login  2) IAM Identity Center (SSO)  3) role through an existing profile:")
	if err != nil {
		return err
	}
	values := map[string]string{}
	native := []string{}
	switch strings.ToLower(method) {
	case "1", "login":
		fmt.Fprintln(a.Err, "AWS CLI will open browser sign-in, request a region and configure the login profile. Your organisation must permit local development sign-in.")
		native = []string{"login", "--profile", name}
	case "2", "sso":
		fmt.Fprintln(a.Err, "AWS CLI will guide SSO setup, account and role selection. Reuse an existing SSO session when prompted.")
		for _, p := range c.Sorted() {
			if p.SSOSession != "" {
				fmt.Fprintf(a.Err, "  Existing SSO session: %s (profile %s)\n", p.SSOSession, p.Name)
			}
		}
		native = []string{"configure", "sso", "--profile", name}
	case "3", "role":
		fmt.Fprintln(a.Err, "A role grants access in the target account. Its source profile provides authentication, and can be shared by other roles.")
		for _, p := range c.Sorted() {
			fmt.Fprintf(a.Err, "  %s: %s, configured account %s\n", p.Name, p.Provider, p.Account)
		}
		source, e := a.ask("Existing source profile:")
		if e != nil {
			return e
		}
		if _, e = c.Source(source); e != nil {
			return e
		}
		values["source_profile"] = source
		arn, e := a.ask("Target role ARN (arn:aws:iam::123456789012:role/RoleName):")
		if e != nil {
			return e
		}
		if !roleARN.MatchString(arn) {
			return errors.New("invalid IAM role ARN")
		}
		values["role_arn"] = arn
		region, e := a.ask("Region (optional; blank uses AWS defaults):")
		if e != nil {
			return e
		}
		if region != "" {
			if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(region) {
				return errors.New("invalid region")
			}
			values["region"] = region
		}
		mfa, e := a.ask("MFA device ARN/serial (optional; leave blank for provider-managed MFA):")
		if e != nil {
			return e
		}
		if mfa != "" {
			if strings.ContainsAny(mfa, "\x00[]\r\n") {
				return errors.New("invalid MFA serial")
			}
			values["mfa_serial"] = mfa
		}
	default:
		return errors.New("choose login, sso or role; no changes made")
	}
	fmt.Fprintf(a.Err, "Create profile %s in %s\n", name, c.ConfigPath)
	if len(native) > 0 {
		fmt.Fprintln(a.Err, "Delegate setup to: aws", strings.Join(native, " "))
		fmt.Fprintf(a.Err, "AWS CLI may also update %s and its native authentication caches. Partial native setup changes are not rolled back.\n", c.CredentialsPath)
	} else {
		for _, k := range []string{"role_arn", "source_profile", "region", "mfa_serial"} {
			if v := values[k]; v != "" {
				fmt.Fprintf(a.Err, "  %s = %s\n", k, v)
			}
		}
	}
	ok, err := a.confirm("Create this profile?")
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("setup cancelled; no changes made")
	}
	if err = unchanged(c.ConfigPath, before); err != nil {
		return err
	}
	if err = unchanged(c.CredentialsPath, keysBefore); err != nil {
		return err
	}
	if len(native) > 0 {
		// New profile has no provider inputs; discard inherited authentication overrides.
		placeholder := &Config{Profiles: map[string]*Profile{name: {Name: name, Values: map[string]string{}}}}
		env, e := isolatedEnv(os.Environ(), placeholder, name)
		if e != nil {
			return e
		}
		if e = a.checkAWS(env); e != nil {
			return e
		}
		if _, e = a.aws(env, true, native...); e != nil {
			return e
		}
	} else {
		if err = appendProfile(c.ConfigPath, name, values, before, func() error { return unchanged(c.CredentialsPath, keysBefore) }); err != nil {
			return err
		}
	}
	updated, err := LoadConfig()
	if err != nil {
		return err
	}
	p := updated.Profiles[name]
	if p == nil {
		return errors.New("native setup did not create the requested profile; inspect your AWS configuration")
	}
	a.show(p)
	fmt.Fprintf(a.Out, "Next: aws-scope status %s (network identity check), then aws-scope exec %s -- <command>\n", name, name)
	return nil
}

type fileSnapshot struct {
	data   []byte
	exists bool
	mode   os.FileMode
}

func snapshot(path string) (fileSnapshot, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return fileSnapshot{}, nil
	}
	if err != nil {
		return fileSnapshot{}, err
	}
	if !st.Mode().IsRegular() {
		return fileSnapshot{}, fmt.Errorf("refusing to edit non-regular configuration file %s", path)
	}
	data, err := os.ReadFile(path)
	return fileSnapshot{data: data, exists: true, mode: st.Mode().Perm()}, err
}
func unchanged(path string, before fileSnapshot) error {
	now, err := snapshot(path)
	if err != nil {
		return err
	}
	if now.exists != before.exists || !bytes.Equal(now.data, before.data) || now.mode != before.mode {
		return fmt.Errorf("configuration changed during operation: %s; rerun the command", path)
	}
	return nil
}
func appendProfile(path, name string, values map[string]string, before fileSnapshot, checkOther func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	// Advisory lock serialises AWS Scope writers; byte comparison detects external edits.
	lock, err := os.OpenFile(path+".aws-scope.lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("configuration is locked; if no setup is running, remove the stale .aws-scope.lock file")
	}
	lock.Close()
	defer os.Remove(path + ".aws-scope.lock")
	if err = unchanged(path, before); err != nil {
		return err
	}
	if err = checkOther(); err != nil {
		return err
	}
	var b strings.Builder
	b.Write(before.data)
	if len(before.data) > 0 && !bytes.HasSuffix(before.data, []byte("\n")) {
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	if name == "default" {
		b.WriteString("[default]\n")
	} else {
		fmt.Fprintf(&b, "[profile %s]\n", name)
	}
	for _, k := range []string{"role_arn", "source_profile", "region", "mfa_serial"} {
		if v := values[k]; v != "" {
			fmt.Fprintf(&b, "%s = %s\n", k, v)
		}
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".aws-scope-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	mode := os.FileMode(0600)
	if before.exists {
		mode = before.mode & 0600
	}
	if err = temp.Chmod(mode); err != nil {
		return err
	}
	if _, err = temp.WriteString(b.String()); err != nil {
		return err
	}
	if err = temp.Sync(); err != nil {
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	if err = unchanged(path, before); err != nil {
		return err
	}
	if err = checkOther(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}
