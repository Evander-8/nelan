package routing

import (
	"strings"

	"golang.org/x/net/publicsuffix"
)

// InternalZone returns the registrable domain that a gateway resource or DNS
// entry belongs to, such as "example.com" for "*.oa.example.com", or "" when
// domain names no zone that may be handed to the gateway's DNS as a whole.
func InternalZone(domain string) string {
	domain = strings.TrimPrefix(normalize(strings.TrimSpace(domain)), "*.")
	if !ValidDomain(domain) || domain == "local" || strings.HasSuffix(domain, ".local") {
		return "" // .local belongs to multicast DNS.
	}
	zone, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return "" // A public suffix such as "com.cn" is far too wide.
	}
	return zone
}

// ValidDomain reports whether domain is a lowercase host name of at least two
// labels that cannot be mistaken for an IPv4 address.
func ValidDomain(domain string) bool {
	if len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

// ParentZone returns the first of host and its parent domains that has reports
// true for, or "".
func ParentZone(host string, has func(string) bool) string {
	for zone := normalize(host); zone != ""; {
		if has(zone) {
			return zone
		}
		_, parent, found := strings.Cut(zone, ".")
		if !found {
			return ""
		}
		zone = parent
	}
	return ""
}
