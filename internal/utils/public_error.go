package utils

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
)

// PublicError returns the text of err for visitors. Errors from the resolver
// and the dialer name local, proxy and resolver addresses, so their part of the
// text is replaced by a fixed one. The full text goes to the log.
func PublicError(err error) string {
	full := err.Error()
	public := full
	hideNetworkDetail(err, func(detail error, fixed string) {
		if strings.Contains(public, detail.Error()) {
			public = strings.ReplaceAll(public, detail.Error(), fixed)
		} else {
			public = fixed
		}
	})
	if public != full {
		Log.Info("network error", Field("error", full))
	}
	return public
}

func hideNetworkDetail(err error, replace func(detail error, fixed string)) {
	switch e := err.(type) {
	case nil:
		return
	case *url.Error: // names the URL, which is not secret; only its cause can be
		hideNetworkDetail(e.Err, replace)
		return
	case *net.DNSError:
		replace(e, networkErrorText(e))
		return
	case *net.OpError:
		var dnsErr *net.DNSError
		if e.Source == nil && e.Addr == nil && !errors.As(e, &dnsErr) {
			hideNetworkDetail(e.Err, replace) // no address, such as a TLS alert
			return
		}
		replace(e, networkErrorText(e))
		return
	case interface{ Timeout() bool }:
		// The HTTP client flattens the cause of a timeout into plain text.
		if e.Timeout() {
			replace(err, "timed out")
			return
		}
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		hideNetworkDetail(e.Unwrap(), replace)
	case interface{ Unwrap() []error }:
		for _, wrapped := range e.Unwrap() {
			hideNetworkDetail(wrapped, replace)
		}
	}
}

func networkErrorText(err error) string {
	var dnsErr *net.DNSError
	var timeout interface{ Timeout() bool }
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return "host not found"
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timed out"
	case dnsErr != nil:
		return "DNS lookup failed"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "network unreachable"
	default:
		return "connection failed"
	}
}

var (
	// A word before a colon, such as the ip6: of an SPF record, is a match of its
	// own, so it does not become part of the address.
	addressPattern = regexp.MustCompile(`(?i)\w*[g-z_]\w*:|[0-9a-f:.]{3,}(%[\w.-]+)?`)
	ipv4Pattern    = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)
	globalIPv6     = netip.MustParsePrefix("2000::/3")
)

// HideInternalAddresses replaces private, loopback, link-local and
// carrier-grade NAT addresses in text for visitors, such as the gateways in
// ping and traceroute output. The ALLOW_* settings that open these ranges as
// targets also show their addresses.
func HideInternalAddresses(text string) string {
	return addressPattern.ReplaceAllStringFunc(text, func(token string) string {
		rest, zone, _ := strings.Cut(token, "%")
		if zone != "" {
			zone = "%" + zone
		}
		var shown strings.Builder
		for rest != "" {
			addr, end := leadingAddress(rest)
			switch {
			case end > 0 && isInternalAddress(addr):
				shown.WriteString("internal address")
				if end == len(rest) {
					zone = ""
				}
			case end > 0 && (addr.Is4() || addr.IsPrivate() || globalIPv6.Contains(addr)):
				shown.WriteString(rest[:end])
			default:
				// Not an address, or its first group is a word, such as "dc:" in "dc:fd00::1".
				if end = strings.IndexAny(rest, ":.") + 1; end == 0 {
					end = len(rest)
				}
				shown.WriteString(rest[:end])
			}
			rest = rest[end:]
		}
		// An IPv4 address can also follow a letter directly, as in "a10.0.0.1".
		return ipv4Pattern.ReplaceAllStringFunc(shown.String(), func(ipv4 string) string {
			if addr, err := netip.ParseAddr(ipv4); err == nil && isInternalAddress(addr) {
				return "internal address"
			}
			return ipv4
		}) + zone
	})
}

// leadingAddress returns the longest address that text starts with and its
// length, or 0. Only a colon or a full stop can follow the address.
func leadingAddress(text string) (netip.Addr, int) {
	if strings.HasPrefix(text, ":::") {
		return netip.Addr{}, 0
	}
	// An address has at most eight colons and three full stops. Looking no
	// further keeps the time linear for long texts from a DNS server.
	limit, colons, dots := 0, 0, 0
	for ; limit < len(text); limit++ {
		switch text[limit] {
		case ':':
			colons++
		case '.':
			dots++
		}
		if colons > 8 || dots > 3 {
			break
		}
	}
	for end := limit; end > 1; end-- {
		if end < len(text) && text[end] != ':' && text[end] != '.' {
			continue
		}
		if addr, err := netip.ParseAddr(text[:end]); err == nil {
			return addr, end
		}
	}
	return netip.Addr{}, 0
}

func isInternalAddress(addr netip.Addr) bool {
	meta := classifyIP(addr)
	return !addressAllowed(meta) && (meta.IsPrivate || meta.IsLoopback || meta.IsLinkLocal || meta.IsCGNAT)
}
