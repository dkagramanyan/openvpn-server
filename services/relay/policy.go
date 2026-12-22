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

	"golang.org/x/net/dns/dnsmessage"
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

// upstreams are where this client's lookups go: OpenVPN's DNS servers, in the
// order an OpenVPN phone asks them; none means this host's resolver. An address
// may carry a port (tests); 53 otherwise.
func (p policy) upstreams() []netip.AddrPort {
	var servers []netip.AddrPort
	for _, value := range p.DNSServers {
		var server netip.AddrPort
		if found, err := netip.ParseAddrPort(value); err == nil {
			server = netip.AddrPortFrom(found.Addr().Unmap(), found.Port())
		} else if addr, err := netip.ParseAddr(value); err == nil {
			server = netip.AddrPortFrom(addr.Unmap(), 53)
		} else {
			continue
		}
		if !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
	}
	return servers
}

// dnsAt is the DNS server a client's own DNS messages to port 53 go to: the
// first of its servers that has not failed lately, or this host's resolver.
func (p policy) dnsAt() netip.AddrPort {
	if servers := lookup.order(p.upstreams()); len(servers) > 0 {
		return servers[0]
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
//
// A client's DNS servers are asked in their order, as a phone on OpenVPN asks
// them: the next one when a server does not answer within dnsTry, or answers
// with an error. A server that gave no answer dnsStrikes times in a row is
// asked last for dnsDown, so a dead first server costs a few timeouts, not one
// on every lookup; one slow name does not move every client elsewhere.
type dnsCache struct {
	mu      sync.Mutex
	entries map[string]*dnsEntry
	silent  map[netip.AddrPort]*dnsSilence
	query   func(ctx context.Context, server netip.AddrPort, host string) ([]netip.Addr, error)
}

type dnsSilence struct {
	times int       // lookups in a row without an answer
	last  time.Time // the latest of them
}

var dnsTry = 2 * time.Second

const dnsDown, dnsStrikes = 30 * time.Second, 3

// order: the servers that answer first, the silent ones last, each group in the given order.
func (c *dnsCache) order(servers []netip.AddrPort) []netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	var up, down []netip.AddrPort
	for _, server := range servers {
		if s := c.silent[server]; s != nil && s.times >= dnsStrikes && time.Since(s.last) < dnsDown {
			down = append(down, server)
		} else {
			up = append(up, server)
		}
	}
	return append(up, down...)
}

// answered records whether a server answered at all (an error answer is one).
func (c *dnsCache) answered(server netip.AddrPort, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ok {
		delete(c.silent, server)
		return
	}
	if c.silent == nil {
		c.silent = make(map[netip.AddrPort]*dnsSilence)
	}
	s := c.silent[server]
	if s == nil {
		s = &dnsSilence{}
		c.silent[server] = s
	}
	// Names looked up at the same moment fail together: one silence, one strike.
	if time.Since(s.last) >= dnsTry/2 {
		s.times++
		s.last = time.Now()
	}
}

// noAnswer: the server did not answer (a timeout, or nothing listening), as
// opposed to an answer that the name has no address or that it failed.
func noAnswer(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsTimeout || (!dnsErr.IsNotFound && !strings.Contains(dnsErr.Err, "misbehaving"))
	}
	return true
}

// ask looks a name up with the client's servers in turn; "no such name" is an
// answer and is not asked again elsewhere.
func (c *dnsCache) ask(ctx context.Context, servers []netip.AddrPort, host string) ([]netip.Addr, error) {
	if len(servers) == 0 {
		return c.query(ctx, netip.AddrPort{}, host)
	}
	servers = c.order(servers)
	var err error
	for i, server := range servers {
		try, cancel := ctx, context.CancelFunc(func() {})
		if i < len(servers)-1 {
			wait := dnsTry
			if deadline, ok := ctx.Deadline(); ok { // the last of many servers gets its turn too
				wait = min(wait, time.Until(deadline)/time.Duration(len(servers)-i))
			}
			try, cancel = context.WithTimeout(ctx, wait)
		}
		var addrs []netip.Addr
		addrs, err = c.query(try, server, host)
		cancel()
		c.answered(server, err == nil || !noAnswer(err))
		var dnsErr *net.DNSError
		if err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) || ctx.Err() != nil {
			return addrs, err
		}
	}
	return nil, err
}

// exchange sends a client's DNS message to its servers in the same way.
func (c *dnsCache) exchange(query []byte, servers []netip.AddrPort) ([]byte, error) {
	if len(servers) == 0 {
		return dnsExchange(query, dnsServer(), dohTimeout)
	}
	var failed []byte
	var err error
	for i, server := range c.order(servers) {
		wait := dohTimeout
		if i < len(servers)-1 {
			wait = min(wait, dnsTry)
		}
		var answer []byte
		answer, err = dnsExchange(query, server, wait)
		c.answered(server, err == nil || errors.Is(err, errDNSFailed)) // a short message is still an answer
		if err != nil {
			continue
		}
		if code := dnsmessage.RCode(answer[3] & 0x0f); code != dnsmessage.RCodeServerFailure && code != dnsmessage.RCodeRefused {
			return answer, nil
		}
		failed = answer
	}
	if failed != nil { // no server did better: the client gets the error answer itself
		return failed, nil
	}
	return nil, err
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
	if strings.Contains(normalHost(host), ".") {
		return lookupHost(ctx, server, host)
	}
	// A name without a dot ("printer") may need this host's search domain.
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, server.String())
	}}
	return resolver.LookupNetIP(ctx, "ip", host)
}}

func normalHost(host string) string { return strings.ToLower(strings.TrimSuffix(host, ".")) }

func (c *dnsCache) resolve(ctx context.Context, servers []netip.AddrPort, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	key := normalHost(host)
	for _, server := range servers { // one name asked of other servers: other answers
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
				return c.ask(ctx, servers, host)
			}
		}
		entry = &dnsEntry{ready: make(chan struct{})}
		c.entries[key] = entry
		// The lookup belongs to every flow waiting for it, not to the first caller.
		go func() {
			lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			addrs, err := c.ask(lookupCtx, servers, host)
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
	addrs, err := lookup.resolve(ctx, p.upstreams(), host)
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
