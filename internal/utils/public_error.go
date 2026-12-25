package utils

import (
	"errors"
	"net"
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
