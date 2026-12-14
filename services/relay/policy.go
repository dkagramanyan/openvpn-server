package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// policy is the relay-policy service's answer for one credential. Full-access
// clients may reach CIDRs (internet and LAN). Guests reach the internet but
// nothing local (see localForGuests).
type policy struct {
	CredentialID    string   `json:"credential_id"`
	Client          string   `json:"client"`
	CIDRs           []string `json:"allowed_cidrs"`
	BlockedCIDRs    []string `json:"blocked_cidrs"` // guests: the routes the VPN pushes
	URL             string   `json:"url"`
	Guest           bool     `json:"guest"`
	DNSServers      []string `json:"dns_servers"` // OpenVPN's: the relay asks the first one
	compiled        bool
	allowedPrefixes []netip.Prefix
	blockedPrefixes []netip.Prefix
}

// Private, shared and this host's own networks: never reachable for guests.
// The host's networks are read again every half a minute: an interface that
// comes up or is renumbered after the relay started counts too.
var sharedRange = netip.MustParsePrefix("100.64.0.0/10")

var hostNets struct {
	sync.Mutex
	prefixes []netip.Prefix
	read     time.Time
}

func guestBlocked() []netip.Prefix {
	hostNets.Lock()
	defer hostNets.Unlock()
	if time.Since(hostNets.read) > 30*time.Second {
		hostNets.prefixes = append([]netip.Prefix{sharedRange}, hostNetworks()...)
		hostNets.read = time.Now()
	}
	return hostNets.prefixes
}

// Never a destination, for anyone: limited broadcast and the reserved class E
// (a UDP socket would send a LAN broadcast), "this network".
var neverRouted = []netip.Prefix{netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("0.0.0.0/8")}

func hostNetworks() []netip.Prefix {
	var prefixes []netip.Prefix
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if prefix, err := netip.ParsePrefix(n.String()); err == nil {
				prefixes = append(prefixes, prefix.Masked())
			}
		}
	}
	return prefixes
}

func localForGuests(addr netip.Addr, extra []netip.Prefix) bool {
	if addr.IsPrivate() {
		return true
	}
	for _, prefixes := range [][]netip.Prefix{guestBlocked(), extra} {
		for _, prefix := range prefixes {
			if prefix.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// compile parses the policy once per authorization; a malformed policy is an error.
func (p *policy) compile() error {
	for _, value := range p.CIDRs {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return err
		}
		p.allowedPrefixes = append(p.allowedPrefixes, prefix.Masked())
	}
	for _, value := range p.BlockedCIDRs {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return err
		}
		p.blockedPrefixes = append(p.blockedPrefixes, prefix.Masked())
	}
	p.compiled = true
	return nil
}

// upstream is where this client's lookups go: the first of OpenVPN's DNS
// servers, as an OpenVPN phone asks them; without one, this host's resolver
// (the zero value). An address may carry a port (tests); 53 otherwise.
func (p policy) upstream() netip.AddrPort {
	for _, value := range p.DNSServers {
		if server, err := netip.ParseAddrPort(value); err == nil {
			return netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
		}
		if addr, err := netip.ParseAddr(value); err == nil {
			return netip.AddrPortFrom(addr.Unmap(), 53)
		}
	}
	return netip.AddrPort{}
}

// dnsAt is the DNS server a client's own DNS messages go to.
func (p policy) dnsAt() netip.AddrPort {
	if server := p.upstream(); server.IsValid() {
		return server
	}
	return dnsServer()
}

// allows checks a resolved destination address; for a guest, anything local is refused.
func (p policy) allows(addr netip.Addr) bool {
	if !p.compiled {
		if p.compile() != nil {
			return false
		}
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return false
	}
	for _, prefix := range neverRouted {
		if prefix.Contains(addr) {
			return false
		}
	}
	if p.Guest && localForGuests(addr, p.blockedPrefixes) {
		return false
	}
	for _, prefix := range p.allowedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// A page opens many connections to the same few names at once: share one
// lookup between them and keep the answer briefly. Go's resolver exposes no
// TTL, so the lifetime is short; failures are never kept. The policy is
// applied to the cached addresses on every flow.
type dnsCache struct {
	mu      sync.Mutex
	entries map[string]*dnsEntry
	query   func(ctx context.Context, server netip.AddrPort, host string) ([]netip.Addr, error)
}

type dnsEntry struct {
	ready   chan struct{}
	addrs   []netip.Addr
	err     error
	expires time.Time
}

const dnsLifetime, dnsEntries = 20 * time.Second, 4096

// The zero server is this host's resolver.
var lookup = &dnsCache{query: func(ctx context.Context, server netip.AddrPort, host string) ([]netip.Addr, error) {
	if !server.IsValid() {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, server.String())
	}}
	return resolver.LookupNetIP(ctx, "ip", host)
}}

func normalHost(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

func (c *dnsCache) resolve(ctx context.Context, server netip.AddrPort, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	key := normalHost(host)
	if server.IsValid() { // one name asked of two servers: two answers
		key = server.String() + " " + key
	}
	c.mu.Lock()
	entry := c.entries[key]
	if entry == nil || (!entry.expires.IsZero() && time.Now().After(entry.expires)) {
		if c.entries == nil {
			c.entries = make(map[string]*dnsEntry)
		}
		if len(c.entries) >= dnsEntries {
			for name, old := range c.entries {
				if !old.expires.IsZero() && time.Now().After(old.expires) {
					delete(c.entries, name)
				}
			}
			if len(c.entries) >= dnsEntries {
				c.mu.Unlock()
				return c.query(ctx, server, host)
			}
		}
		entry = &dnsEntry{ready: make(chan struct{})}
		c.entries[key] = entry
		// The lookup belongs to every flow waiting for it, not to the first caller.
		go func() {
			lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			addrs, err := c.query(lookupCtx, server, host)
			c.mu.Lock()
			entry.addrs, entry.err, entry.expires = addrs, err, time.Now().Add(dnsLifetime)
			if err != nil && c.entries[key] == entry {
				delete(c.entries, key)
			}
			c.mu.Unlock()
			close(entry.ready)
		}()
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-entry.ready:
		return entry.addrs, entry.err
	}
}

func resolveAll(ctx context.Context, target string, p policy) ([]netip.AddrPort, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, errInvalidTarget
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errInvalidTarget
	}
	if !p.compiled && p.compile() != nil {
		return nil, errDestinationDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := lookup.resolve(ctx, p.upstream(), host)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errDNSFailed, err)
	}
	var allowed []netip.AddrPort
	for _, addr := range addrs {
		if p.allows(addr) {
			allowed = append(allowed, netip.AddrPortFrom(addr.Unmap(), uint16(port)))
			if len(allowed) == 16 {
				break
			}
		}
	}
	if len(allowed) == 0 {
		// A policy without IPv6 (a guest's: OpenVPN carries none either) has no
		// route to an IPv6 destination. "No route" is what OpenVPN's block-ipv6
		// tells an app, which then uses IPv4 at once; "forbidden" is for
		// destinations this client may not reach.
		if !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() }) &&
			!slices.ContainsFunc(p.allowedPrefixes, func(prefix netip.Prefix) bool { return prefix.Addr().Is6() }) {
			return nil, errNoIPv6
		}
		return nil, errDestinationDenied
	}
	return allowed, nil
}

// Race only validated numeric destinations. A broken first address must not
// stall connections when the hostname also has a reachable address.
func dialTCP(ctx context.Context, addresses []netip.AddrPort) (net.Conn, netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	type result struct {
		conn net.Conn
		addr netip.AddrPort
		err  error
	}
	results := make(chan result)
	for i, addr := range addresses {
		go func() {
			timer := time.NewTimer(time.Duration(i) * 200 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			conn, err := (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", addr.String())
			select {
			case results <- result{conn, addr, err}:
			case <-ctx.Done():
				if conn != nil {
					conn.Close()
				}
			}
		}()
	}
	var last error = errors.New("no destination")
	for range addresses {
		select {
		case <-ctx.Done():
			return nil, netip.AddrPort{}, ctx.Err()
		case r := <-results:
			if r.err == nil {
				return r.conn, r.addr, nil
			}
			last = r.err
		}
	}
	return nil, netip.AddrPort{}, last
}
