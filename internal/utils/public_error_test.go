package utils

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPublicErrorHidesNetworkAddresses(t *testing.T) {
	TestInitLogger()
	resolver := "10.0.0.2:53"
	notFound := &net.DNSError{Err: "no such host", Name: "x.example", Server: resolver, IsNotFound: true}
	dial := func(err error) error {
		return &net.OpError{
			Op: "read", Net: "udp", Source: &net.UDPAddr{IP: net.IPv4(172, 18, 0, 3), Port: 4000},
			Addr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 53}, Err: err,
		}
	}
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"own text", errors.New("target resolves to disallowed private address"), "target resolves to disallowed private address"},
		{"canceled", context.Canceled, "context canceled"},
		{"unknown name", fmt.Errorf("resolve target: %w", notFound), "resolve target: host not found"},
		{"resolver timeout", &net.DNSError{Err: "i/o timeout", Name: "x.example", Server: resolver, IsTimeout: true}, "timed out"},
		{"resolver failure", &net.DNSError{Err: "server misbehaving", Name: "x.example", Server: resolver}, "DNS lookup failed"},
		{"dial after lookup", &net.OpError{Op: "dial", Net: "tcp", Err: notFound}, "host not found"},
		{"refused", dial(os.NewSyscallError("connect", syscall.ECONNREFUSED)), "connection refused"},
		{"reset", dial(os.NewSyscallError("read", syscall.ECONNRESET)), "connection reset"},
		{"unreachable", dial(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), "network unreachable"},
		{"timeout", dial(os.ErrDeadlineExceeded), "timed out"},
		{"other", dial(errors.New("broken")), "connection failed"},
		{"TLS alert", &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}, "remote error: tls: handshake failure"},
		{"URL stays", &url.Error{Op: "Get", URL: "https://crt.sh/", Err: dial(errors.New("broken"))}, `Get "https://crt.sh/": connection failed`},
		{"joined", errors.Join(notFound, dial(errors.New("broken"))), "host not found\nconnection failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := PublicError(tt.err); got != tt.want {
				t.Fatalf("PublicError(%q) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

// The HTTP client turns the cause of its own timeout into plain text, so the
// typed dialer error is gone by the time a caller sees it.
func TestPublicErrorHidesFlattenedHTTPTimeout(t *testing.T) {
	TestInitLogger()
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	client := &http.Client{Timeout: 50 * time.Millisecond, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: ctx.Err().Error(), Server: "10.0.0.2:53", IsTimeout: true}}
		},
	}}
	response, err := client.Get(server.URL)
	if err == nil {
		_ = response.Body.Close()
		t.Fatal("request succeeded, want a timeout")
	}
	if got := PublicError(err); strings.Contains(got, "10.0.0.2") || !strings.HasSuffix(got, "timed out") {
		t.Fatalf("PublicError(%q) = %q", err, got)
	}
}

func TestHideInternalAddresses(t *testing.T) {
	for text, want := range map[string]string{
		"From fd00::: icmp_seq=1, gateway fe80::.":            "From internal address: icmp_seq=1, gateway internal address.",
		" 1  192.168.1.1  0.4 ms":                             " 1  internal address  0.4 ms",
		"From 10.0.0.1: icmp_seq=1 (New nexthop: 172.16.0.1)": "From internal address: icmp_seq=1 (New nexthop: internal address)",
		"64 bytes from fe80::1%eth0: icmp_seq=1":              "64 bytes from internal address: icmp_seq=1",
		" 2  100.64.0.1  1.2 ms":                              " 2  internal address  1.2 ms",
		"v=spf1 ip4:10.0.0.0/8 ip6:fd00::1 ip4:8.8.8.8":       "v=spf1 ip4:internal address/8 ip6:internal address ip4:8.8.8.8",
		"ipv6:fd00::1 IP6:fd00::2 gw:fd00::3 node:10.0.0.1":   "ipv6:internal address IP6:internal address gw:internal address node:internal address",
		"::ffff:10.0.0.1":                                     "internal address",
		"64 bytes from 8.8.8.8: icmp_seq=1 ttl=114":           "64 bytes from 8.8.8.8: icmp_seq=1 ttl=114",
		"2606:4700:4700::1111 at 10:00:00, v1.10.0.0":         "2606:4700:4700::1111 at 10:00:00, v1.10.0.0",
		// A longer dotted number is changed too, because a host name can look the same.
		"node-1.10.0.0.1.nip.io v1.10.0.0.1x":                            "node-1.internal address.nip.io v1.internal addressx",
		"8.8.8.8.10.0.0.1 110.0.0.1 10.0.0.1234 ::ffff:10.0.0.1eth0":     "8.8.8.8.internal address 110.0.0.1 10.0.0.1234 internal addresseth0",
		`a\00910.0.0.1 a\009fd00::1 \226\128\15610.0.0.1\226 \\10.0.0.1`: `a\009internal address a\009internal address \226\128\156internal address\226 \\internal address`,
		`\192.168.1.1 %10.0.0.1 a%2010.0.0.1 b%3D10.0.0.1`:               `\internal address %internal address a%20internal address b%3Dinternal address`,
		"fe80::1%eth0-1: x 8.8.8.8%2C10.0.0.1 10.0.0.1:%10.0.0.2":        "internal address: x 8.8.8.8%2Cinternal address internal address:%internal address",
		"2001:db8:0::1 2606:4700:fd00::1 2606:4700::10.0.0.1":            "2001:db8:0::1 2606:4700:fd00::1 2606:4700::10.0.0.1",
		"dead beef cafe dead::1 xfd00::1":                                "dead beef cafe dead::1 xinternal address",
		"fd00::1... fd00::1.: fe80::1:: fd00:::. ::1...":                 "internal address... internal address.: internal address:: internal address:. internal address...",
		"fd00:1:2:3:4:5:6:7... ::ffff:10.0.0.1...":                       "internal address... internal address...",
		"dc:fd00::10 dc:fd00:1:2:3:4:5:6:7 2:fd00::/8":                   "dc:internal address dc:internal address 2:internal address/8",
		":fd00::1 .fd00::1 fd00::1.53 10.0.0.1:53 fd00:1:2:3:4:5:6::.":   ":internal address .internal address internal address.53 internal address:53 internal address.",
		"8.8.8.8:10.0.0.1 a10.0.0.1 fe80::1%eth0.":                       "8.8.8.8:internal address ainternal address internal address",
		"2606:4700::1111... 2606:4700::1%eth0 8.8.8.8...":                "2606:4700::1111... 2606:4700::1%eth0 8.8.8.8...",
		"64:ff9b::808:808 100::1 00:1a:2b:3c:4d:5e 10.0.0.256":           "64:ff9b::808:808 100::1 00:1a:2b:3c:4d:5e 10.0.0.256",
	} {
		if got := HideInternalAddresses(text); got != want {
			t.Errorf("HideInternalAddresses(%q) = %q, want %q", text, got, want)
		}
	}

	// The text can come from a DNS server that wants to keep the filter busy.
	for _, part := range []string{"aaag", ":", "1:", "1.", "fd00::", `\009`, "%20"} {
		start := time.Now()
		HideInternalAddresses(strings.Repeat(part, 64<<10/len(part)))
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("filtering 64 KiB of %q took %v", part, took)
		}
	}

	SetAllowPrivateIPs(true)
	t.Cleanup(func() { SetAllowPrivateIPs(false) })
	if got := HideInternalAddresses("10.0.0.1"); got != "10.0.0.1" {
		t.Errorf("address hidden although private targets are allowed: %q", got)
	}
}
