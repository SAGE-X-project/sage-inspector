package oracle

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// targetForm is an absolute http or https URI of RFC 3986 without user
// information and fragment, whose authority is a lower-case host and a port
// (03 §2). Its groups are the scheme, the host, the port, the path and the
// query with its question mark.
var targetForm = regexp.MustCompile(`^(https?)://` +
	`(\[[0-9a-f:.]+\]|[a-z0-9._~!$&'()*+,;=-]+)` +
	`(?::([1-9][0-9]{0,4}))?` +
	`(/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*)?` +
	`(\?(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*)?$`)

type targetParts struct{ scheme, authority, query string }

// parseTarget splits a target URI without changing its text.
func parseTarget(uri string) (targetParts, error) {
	m := targetForm.FindStringSubmatch(uri)
	if m == nil {
		return targetParts{}, refuse(MessageCover, "the target %q is not an absolute URI with a lower-case host", uri)
	}
	scheme, host, port, query := m[1], m[2], m[3], m[5]
	if inner, ok := strings.CutPrefix(host, "["); ok {
		if a, err := netip.ParseAddr(strings.TrimSuffix(inner, "]")); err != nil || !a.Is6() {
			return targetParts{}, refuse(MessageCover, "the host of the target is not an IPv6 address")
		}
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n > 65535 || (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			return targetParts{}, refuse(MessageCover, "the port of the target is the default of its scheme, or no port")
		}
		host += ":" + port
	}
	if query == "" {
		query = "?" // RFC 9421 §2.2.7
	}
	return targetParts{scheme, host, query}, nil
}
