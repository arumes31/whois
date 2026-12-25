package service

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"whois/internal/model"
	"whois/internal/utils"
)

// CheckDNSSEC verifies that at least one parent DS record matches a DNSKEY
// published by the zone. It reuses the DS/DNSKEY answers already gathered.
func CheckDNSSEC(details model.DNSDetails) model.DNSSECCheck {
	ds, dk := details["DS"], details["DNSKEY"]
	if ds.Status == "error" || dk.Status == "error" || (ds.QueryName == "" && dk.QueryName == "") {
		return model.DNSSECCheck{Status: "incomplete", Detail: "DS or DNSKEY query failed"}
	}
	if len(ds.Records) == 0 {
		if len(dk.Records) > 0 {
			return model.DNSSECCheck{Status: "mismatch", Detail: "zone publishes DNSKEY but the parent has no DS record (island of security)"}
		}
		return model.DNSSECCheck{Status: "unsigned", Detail: "no DS record at the parent; DNSSEC is not enabled"}
	}
	if len(dk.Records) == 0 {
		return model.DNSSECCheck{Status: "mismatch", Detail: "parent has DS records but the zone publishes no DNSKEY; validating resolvers will fail"}
	}
	var keys []*dns.DNSKEY
	for _, r := range dk.Records {
		if rr, err := dns.NewRR(fmt.Sprintf("%s 0 IN DNSKEY %s", dns.Fqdn(r.Name), r.Value)); err == nil {
			if key, ok := rr.(*dns.DNSKEY); ok {
				keys = append(keys, key)
			}
		}
	}
	var matched []uint16
	for _, r := range ds.Records {
		rr, err := dns.NewRR(fmt.Sprintf("%s 0 IN DS %s", dns.Fqdn(r.Name), r.Value))
		if err != nil {
			continue
		}
		want, ok := rr.(*dns.DS)
		if !ok {
			continue
		}
		for _, key := range keys {
			got := key.ToDS(want.DigestType)
			if got != nil && got.KeyTag == want.KeyTag && key.Algorithm == want.Algorithm && strings.EqualFold(got.Digest, want.Digest) {
				matched = append(matched, want.KeyTag)
			}
		}
	}
	if len(matched) == 0 {
		return model.DNSSECCheck{Status: "mismatch", Detail: "no DS record matches a published DNSKEY; the chain of trust is broken"}
	}
	return model.DNSSECCheck{Status: "valid", Detail: "DS at the parent matches a DNSKEY in the zone (signatures not verified)", KeyTags: matched}
}

type blocklistResolver struct{ name, addr string }

// Public filtering resolvers; queried over plain DNS, no API keys.
var blocklistResolvers = []blocklistResolver{
	{"Quad9 (malware)", "9.9.9.9:53"},
	{"Cloudflare (malware)", "1.1.1.2:53"},
	{"Cloudflare Family", "1.1.1.3:53"},
	{"AdGuard (ads & trackers)", "94.140.14.14:53"},
	{"AdGuard Family", "94.140.14.15:53"},
	{"CleanBrowsing Security", "185.228.168.9:53"},
	{"CleanBrowsing Family", "185.228.168.168:53"},
	{"OpenDNS FamilyShield", "208.67.222.123:53"},
	{"DNS4EU Protective", "86.54.11.1:53"},
	{"Control D (malware)", "76.76.2.1:53"},
}

// referenceResolver is unfiltered; it tells "blocked" apart from "does not exist".
const referenceResolver = "1.1.1.1:53"

// blockPageNets are documented block-page/sinkhole answers of the resolvers above.
var blockPageNets = mustCIDRs("0.0.0.0/32", "127.0.0.0/8", "::/128", "146.112.61.104/29", "94.140.14.33/32", "94.140.14.35/32", "185.228.168.10/32", "185.228.168.254/32")

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

func isBlockPage(ip net.IP) bool {
	for _, n := range blockPageNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

type blockQueryFunc func(ctx context.Context, resolver, domain string) (rcode int, ips []net.IP, err error)

func queryA(ctx context.Context, resolver, domain string) (int, []net.IP, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	client := &dns.Client{Timeout: 3 * time.Second}
	reply, err := exchangeDNSContext(ctx, client, msg, resolver)
	if err == nil && reply.Truncated {
		client.Net = "tcp"
		reply, err = exchangeDNSContext(ctx, client, msg, resolver)
	}
	if err != nil {
		return 0, nil, err
	}
	if reply.Truncated {
		return 0, nil, fmt.Errorf("truncated reply")
	}
	var ips []net.IP
	for _, rr := range reply.Answer {
		if a, ok := rr.(*dns.A); ok {
			ips = append(ips, a.A)
		}
	}
	return reply.Rcode, ips, nil
}

// CheckBlocklists asks each filtering resolver for the domain. A domain is
// counted as blocked when the resolver answers with a sinkhole/block-page
// address, or with NXDOMAIN/no address while the unfiltered reference resolves it.
func CheckBlocklists(ctx context.Context, domain string) []model.BlocklistResult {
	return checkBlocklists(ctx, domain, queryA)
}

func checkBlocklists(ctx context.Context, domain string, query blockQueryFunc) []model.BlocklistResult {
	refRcode, refIPs, refErr := query(ctx, referenceResolver, domain)
	refResolves := refErr == nil && refRcode == dns.RcodeSuccess && len(refIPs) > 0
	results := make([]model.BlocklistResult, len(blocklistResolvers))
	var wg sync.WaitGroup
	for i, r := range blocklistResolvers {
		wg.Go(func() {
			res := model.BlocklistResult{Name: r.name, Resolver: strings.TrimSuffix(r.addr, ":53")}
			rcode, ips, err := query(ctx, r.addr, domain)
			switch {
			case err != nil:
				res.Error = utils.PublicError(err)
			case rcode != dns.RcodeSuccess && rcode != dns.RcodeNameError:
				res.Error = "resolver returned " + dns.RcodeToString[rcode]
			case len(ips) > 0:
				parts := make([]string, len(ips))
				for j, ip := range ips {
					parts[j] = ip.String()
					res.Blocked = res.Blocked || (isBlockPage(ip) && !slices.ContainsFunc(refIPs, ip.Equal))
				}
				res.Answer = strings.Join(parts, ", ")
			default:
				res.Answer = dns.RcodeToString[rcode]
				if res.Answer == "NOERROR" {
					res.Answer = "no address"
				}
				res.Blocked = refResolves
			}
			results[i] = res
		})
	}
	wg.Wait()
	return results
}
