package utils

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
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

var globalIPv6 = netip.MustParsePrefix("2000::/3")

// HideInternalAddresses replaces private, loopback, link-local and
// carrier-grade NAT addresses in text for visitors, such as the gateways in
// ping and traceroute output. The ALLOW_* settings that open these ranges as
// targets also show their addresses.
//
// It looks for an address at every position, because records put words, numbers
// and punctuation right next to one. A longer dotted number that contains a
// private address, such as a version, is therefore changed too.
func HideInternalAddresses(text string) string {
	var shown strings.Builder
	copied := 0     // text before this index is in shown
	separator := -1 // an address can start here, whatever comes before
	for i := 0; i < len(text); {
		addr, length := addressAt(text, i, i == separator)
		switch {
		case length > 0 && isInternalAddress(addr):
			shown.WriteString(text[copied:i])
			shown.WriteString("internal address")
			i += length
			if addr.Is6() && i < len(text) && text[i] == '%' {
				for i++; i < len(text) && (isWordByte(text[i]) || text[i] == '.' || text[i] == '-'); i++ {
				}
			}
			copied = i
		case length > 0 && addr.Is6() && (addr.IsPrivate() || globalIPv6.Contains(addr)):
			i += length // a part of it, such as the end of 2001:db8:0::1, is not an address
		default:
			i++
			// The digits of an escaped byte, \009 in DNS text or %20 in a URL, do not
			// belong to an address that follows them.
			if escape := escapeLength(text[i-1:]); escape > 0 {
				if addr, length := addressAt(text, i, true); length == 0 || !isInternalAddress(addr) {
					i += escape
					separator = i
				}
			}
		}
	}
	if copied == 0 {
		return text
	}
	return shown.String() + text[copied:]
}

// escapeLength returns the number of characters after the backslash or percent
// sign that text starts with, or 0 when it does not start with an escape.
func escapeLength(text string) int {
	switch {
	case len(text) > 3 && text[0] == '\\' && isDigit(text[1]) && isDigit(text[2]) && isDigit(text[3]):
		return 3
	case len(text) > 2 && text[0] == '%' && isHexByte(text[1]) && isHexByte(text[2]):
		return 2
	}
	return 0
}

// addressAt returns the longest address that starts at index i and its length,
// or 0. An address can follow a letter, as in "a10.0.0.1", but an IPv6 address
// not the letters a to f, because "::1" in "dead::1" is not an address.
func addressAt(text string, i int, separated bool) (netip.Addr, int) {
	c := text[i]
	if !isHexByte(c) && c != ':' {
		return netip.Addr{}, 0
	}
	afterDigit := !separated && i > 0 && isDigit(text[i-1])
	afterHex := !separated && i > 0 && isHexByte(text[i-1])

	// An address has at most eight colons, then at most three full stops with only
	// digits between them. Looking no further limits the time for long texts from a
	// DNS server.
	limit, colons, dots := i, 0, 0
	for ; limit < len(text) && limit-i < 45; limit++ {
		if text[limit] == ':' {
			colons++
		} else if text[limit] == '.' {
			dots++
		} else if !isHexByte(text[limit]) {
			break
		}
		if colons > 8 || dots > 3 || dots > 0 && text[limit] != '.' && !isDigit(text[limit]) {
			break
		}
	}
	if afterDigit || (colons < 2 && dots < 3) || strings.HasPrefix(text[i:], ":::") {
		return netip.Addr{}, 0
	}
	for end := limit; end > i+1; end-- {
		// Only an address that ends in an IPv4 address can have a letter after it.
		if end < len(text) && (isDigit(text[end]) || (dots < 3 || end < limit) && isHexByte(text[end])) {
			continue
		}
		if addr, err := netip.ParseAddr(text[i:end]); err == nil && (addr.Is4() || !afterHex) {
			return addr, end - i
		}
	}
	return netip.Addr{}, 0
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isHexByte(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isWordByte(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func isInternalAddress(addr netip.Addr) bool {
	meta := classifyIP(addr)
	return !addressAllowed(meta) && (meta.IsPrivate || meta.IsLoopback || meta.IsLinkLocal || meta.IsCGNAT)
}
