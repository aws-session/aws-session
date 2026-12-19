package scope

import (
	"net/url"
	"strings"
)

// These are display groups, not profiles or proof of a shared active login.
// Named sessions keep their identity; legacy profiles match portal and region.
func (c *Config) ssoListGroup(p *Profile) (key, label string) {
	if baseProvider(p.Values) != "sso" {
		return "", ""
	}
	if session := p.Values["sso_session"]; session != "" {
		if c.Sessions[session] == nil {
			return "", ""
		}
		return "session\x00" + session, session
	}
	start, region := p.Values["sso_start_url"], p.Values["sso_region"]
	if start == "" || region == "" {
		return "", ""
	}
	portal, err := url.Parse(start)
	if err != nil || portal.Host == "" || (portal.Scheme != "https" && portal.Scheme != "http") {
		return "", ""
	}
	portal.Host = strings.ToLower(portal.Host)
	portal.Path = strings.TrimRight(portal.Path, "/")
	start = portal.String()
	return "legacy\x00" + start + "\x00" + region, start + " (" + region + ")"
}
