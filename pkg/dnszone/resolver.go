package dnszone

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/Crank-Git/cachemoney/pkg/objectstore"
)

// ednsUDPSize is the UDP buffer the resolver advertises: 1232 bytes, the size
// that avoids IP fragmentation on the internet (DNS flag day 2020). Records are
// sized to fit it; anything larger is truncated and retried over TCP.
const ednsUDPSize = 1232

// defaultConcurrency is the number of queries a resolver has in flight at
// once. Chunks are content-addressed, so they can be fetched independently and
// reassembled in any order.
const defaultConcurrency = 16

// queryTries is how many times a query is sent before it fails.
const queryTries = 3

// maxObjectSize and maxManifestSize bound what one object may take in memory.
// A few records are enough to claim any size, since chunks can repeat. The
// manifest of the largest object, at about 59 bytes per chunk, fits.
const (
	maxObjectSize   int64 = 1 << 30
	maxManifestSize int64 = 1 << 27
)

// errNotFound is returned when a query gets NODATA (no records for the name).
var errNotFound = &notFoundErr{}

type notFoundErr struct{}

func (*notFoundErr) Error() string { return "record not found" }

// Resolver queries an authoritative server for one zone and walks the object
// graph: it fetches a manifest, then every chunk, then reassembles and
// verifies the object. All records are fetched with plain DNS.
//
// The suffix selects the label scheme the resolver answers for: "o" for the
// content-addressed manifest scheme (<id>.o.<zone>) and "g" for the git
// scheme (<sha>.g.<zone>). A resolver is dedicated to one scheme.
type Resolver struct {
	server       string
	zone         Zone
	suffix       string
	net          string // "udp" (default), "tcp", "tcp-tls" (DoT), "https" (DoH)
	dohURL       string // endpoint for the "https" network
	timeout      time.Duration
	client       *dns.Client
	dohClient    *http.Client
	tlsConfig    *tls.Config
	concurrency  int
	slots        chan struct{} // one per query in flight; shared by copies
	cache        *Cache
	fallback     objectstore.Transport
	withFallback bool
}

// NewResolver returns a resolver for server (e.g. "127.0.0.1:5300") serving
// zone. timeout overrides the default 5s if > 0. A query is tried three times,
// waiting for a quarter, a half, and all of timeout.
func NewResolver(server string, zone Zone, timeout time.Duration) *Resolver {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	r := &Resolver{
		server:      server,
		zone:        zone,
		suffix:      "o",
		net:         "udp",
		timeout:     timeout,
		concurrency: defaultConcurrency,
		slots:       make(chan struct{}, defaultConcurrency),
	}
	r.client = r.newClient()
	r.dohClient = &http.Client{Timeout: timeout}
	return r
}

// newClient builds the underlying dns.Client for the resolver's configured
// network. For UDP it sizes the read buffer to the advertised EDNS0 size; for
// TCP and DoT the reliable connection is used directly.
func (r *Resolver) newClient() *dns.Client {
	c := &dns.Client{Timeout: r.timeout}
	switch r.net {
	case "tcp-tls":
		c.Net = "tcp-tls"
		if r.tlsConfig != nil {
			c.TLSConfig = r.tlsConfig
		} else {
			c.TLSConfig = systemRootsTLS()
		}
	case "tcp":
		c.Net = "tcp"
	default:
		c.Net = "udp"
		c.UDPSize = ednsUDPSize
	}
	return c
}

// systemRootsTLS returns a *tls.Config that verifies a peer's certificate
// against the host's trusted root certificate pool.
func systemRootsTLS() *tls.Config {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	return &tls.Config{RootCAs: roots}
}

// WithConcurrency sets the maximum number of queries in flight at once. The
// limit covers everything fetched through the returned resolver and resolvers
// derived from it. A value <= 0 resets to the default. The resolver is
// returned for chaining and is otherwise unchanged.
func (r *Resolver) WithConcurrency(n int) *Resolver {
	if n <= 0 {
		n = defaultConcurrency
	}
	c := *r
	c.concurrency = n
	c.slots = make(chan struct{}, n)
	return &c
}

// Concurrency reports how many queries the resolver has in flight at most.
func (r *Resolver) Concurrency() int { return r.concurrency }

// WithCache returns the resolver with an object cache enabled. Cache lookups
// short-circuit a fetch: a reassembled, verified object is returned directly
// when its id is present and unexpired. Objects are cached for the lifetime of
// the manifest record they were fetched from. The resolver is returned for
// chaining and is otherwise unchanged.
func (r *Resolver) WithCache(c *Cache) *Resolver {
	c2 := *r
	c2.cache = c
	return &c2
}

// WithNet selects the transport network for queries: "udp" (default), "tcp",
// "tcp-tls" for DNS over TLS (see WithDoT), or "https" for DNS over HTTPS (see
// WithDoH). With any other value every query fails. The resolver is returned
// for chaining and is otherwise unchanged.
func (r *Resolver) WithNet(net string) *Resolver {
	c := *r
	c.net = net
	c.client = c.newClient()
	return &c
}

// WithDoH configures the resolver to answer queries over DNS over HTTPS at url,
// a public endpoint such as "https://cloudflare-dns.com/dns-query". The packed
// query is POSTed as application/dns-message and the packed response is
// unpacked. HTTPS is a reliable connection, so there is no truncation or TCP
// fallback. The resolver is returned for chaining and is otherwise unchanged.
func (r *Resolver) WithDoH(url string) *Resolver {
	c := *r
	c.net = "https"
	c.dohURL = url
	c.dohClient = &http.Client{Timeout: c.timeout}
	return &c
}

// WithDoT configures the resolver to answer queries over DNS over TLS from
// host (for example "1.1.1.1" or "dns.google"), on port 853 unless host names
// another ("dns.google:8853").
// The host's certificate is verified against the host's root pool. The resolver
// is returned for chaining and is otherwise unchanged.
func (r *Resolver) WithDoT(host string) *Resolver {
	c := *r
	c.net = "tcp-tls"
	c.server = dotAddress(host)
	c.tlsConfig = nil
	c.client = c.newClient()
	return &c
}

// WithDoTConfig is like WithDoT but verifies the server against a custom root
// certificate pool, for a private or corporate DoT server. The resolver is
// returned for chaining and is otherwise unchanged.
func (r *Resolver) WithDoTConfig(host string, rootCAs *x509.CertPool) *Resolver {
	c := *r
	c.net = "tcp-tls"
	c.server = dotAddress(host)
	c.tlsConfig = &tls.Config{RootCAs: rootCAs}
	c.client = c.newClient()
	return &c
}

// dotAddress adds the DNS over TLS port to a host that has none.
func dotAddress(host string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), "853")
}

// WithFallbackTransport configures the resolver to fall back to tr when a query
// on its preferred transport fails -- for example when a record is stored on
// AAAA but the resolver was asked for TXT. Every fetch first tries the
// preferred transport (the tr passed to Fetch/FetchByID/FetchRaw); if that
// fails and a fallback is configured, it retries once on the fallback. A hit on
// either transport is returned, since both are content-verified. The resolver
// is returned for chaining and is otherwise unchanged.
func (r *Resolver) WithFallbackTransport(tr objectstore.Transport) *Resolver {
	c2 := *r
	c2.fallback = tr
	c2.withFallback = true
	return &c2
}

// WithObjectSuffix returns the resolver configured to answer the given label
// scheme. Pass "g" for the git scheme (<sha>.g.<zone>); the default "o" is
// the content-addressed manifest scheme. The resolver is returned for
// chaining and is otherwise unchanged.
func (r *Resolver) WithObjectSuffix(suffix string) *Resolver {
	// Return an independent copy so the original resolver's suffix is left
	// unchanged; a caller may keep both the manifest ("o") and git ("g")
	// resolvers around at once.
	c := *r
	c.suffix = suffix
	return &c
}

// Fetch resolves the object described by m from the server, using tr for every
// record, and returns the reassembled bytes. A missing manifest or chunk
// fails loudly rather than returning truncated data. The passed-in manifest is
// only used for its id: the manifest is re-fetched and re-verified from the
// server so a caller cannot pass a manifest that disagrees with the wire.
func (r *Resolver) Fetch(m *objectstore.Manifest, tr objectstore.Transport) ([]byte, error) {
	// A cache hit short-circuits the whole fetch: neither the manifest nor any
	// chunk is fetched. The manifest is re-verified by its id on store, so a hit
	// is always the correct bytes for m.ID().
	if r.cache != nil {
		if _, obj, ok := r.cache.Get(m.ID()); ok {
			return obj, nil
		}
	}
	ctx := context.Background()
	check, ttl, err := r.resolveManifest(ctx, m.ID(), tr)
	if err != nil {
		return nil, err
	}
	obj, err := r.walk(ctx, check, tr)
	if err != nil {
		return nil, err
	}
	r.store(check, obj, ttl)
	return obj, nil
}

// FetchByID resolves the manifest for id from the server, then walks its chunks
// and returns the reassembled, verified object. It is the entry point when you
// have an object id but not its manifest bytes (as the CLI fetch command does).
func (r *Resolver) FetchByID(id objectstore.ObjectID, tr objectstore.Transport) ([]byte, error) {
	// Object ids are base32, whose alphabet is case-insensitive; accept an id
	// typed or copied in either case.
	id = objectstore.ObjectID(strings.ToUpper(string(id)))
	if r.cache != nil {
		if _, obj, ok := r.cache.Get(id); ok {
			return obj, nil
		}
	}
	ctx := context.Background()
	check, ttl, err := r.resolveManifest(ctx, id, tr)
	if err != nil {
		return nil, err
	}
	obj, err := r.walk(ctx, check, tr)
	if err != nil {
		return nil, err
	}
	r.store(check, obj, ttl)
	return obj, nil
}

// resolveManifest fetches the manifest for the given id from the server and
// verifies it: the object's manifest bytes must hash to id and describe a
// consistent object, or the manifest is rejected before any of the object's
// chunks are fetched.
func (r *Resolver) resolveManifest(ctx context.Context, id objectstore.ObjectID, tr objectstore.Transport) (*objectstore.Manifest, uint32, error) {
	_, raw, ttl, err := r.resolveManifestAt(ctx, r.objectName(string(id)), tr)
	if err != nil {
		return nil, 0, fmt.Errorf("fetch manifest %s: %w", id, err)
	}
	m, err := objectstore.VerifyManifest(id, raw)
	if err != nil {
		return nil, 0, fmt.Errorf("verify manifest %s: %w", id, err)
	}
	return m, ttl, nil
}

// resolveManifestAt fetches the manifest record at name and follows indirect
// manifests (objectstore.IndirectManifest) down to the object's own manifest,
// at most objectstore.MaxIndirection levels. Every inner manifest is
// reassembled from hash-verified chunks. It returns the object's manifest,
// its exact bytes, and the TTL of the record at name. The framing
// (DecodeTXT/DecodeAAAA) returns payloads exactly: the AAAA length prefix
// disambiguates the right-padding of the final record from content.
func (r *Resolver) resolveManifestAt(ctx context.Context, name string, tr objectstore.Transport) (*objectstore.Manifest, []byte, uint32, error) {
	raw, ttl, err := r.fetch(ctx, name, tr)
	if err != nil {
		return nil, nil, 0, err
	}
	for depth := 0; ; depth++ {
		m, err := objectstore.UnmarshalManifest(raw)
		if err != nil {
			return nil, nil, 0, err
		}
		if !m.Indirect {
			return m, raw, ttl, nil
		}
		if depth == objectstore.MaxIndirection {
			return nil, nil, 0, fmt.Errorf("dnszone: %s: more than %d levels of indirect manifests", name, objectstore.MaxIndirection)
		}
		if raw, err = r.walk(ctx, m, tr); err != nil {
			return nil, nil, 0, fmt.Errorf("indirect manifest: %w", err)
		}
	}
}

// objectName is the fully-qualified name of id under the resolver's scheme.
func (r *Resolver) objectName(id string) string {
	return dns.Fqdn(fmt.Sprintf("%s.%s.%s", id, r.suffix, r.zone))
}

// walk fetches every chunk of m, reassembles it, and verifies every hash. A
// missing or tampered chunk fails loudly rather than returning truncated data.
// The first failure ends the walk: no further chunk is asked for.
func (r *Resolver) walk(ctx context.Context, m *objectstore.Manifest, tr objectstore.Transport) ([]byte, error) {
	limit := maxObjectSize
	if m.Indirect {
		limit = maxManifestSize
	}
	if m.TotalSize > limit {
		return nil, fmt.Errorf("dnszone: %d bytes is over the %d-byte limit", m.TotalSize, limit)
	}
	// An object can repeat a chunk; fetch it once.
	seen := make(map[objectstore.ObjectID]bool)
	var ids []objectstore.ObjectID
	for _, id := range m.ChunkIDs {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	results := make([][]byte, len(ids))
	// The resolver limits the queries in flight; this limits the goroutines
	// waiting to send one.
	sem := make(chan struct{}, r.concurrency)
	var wg sync.WaitGroup
	for i, id := range ids {
		sem <- struct{}{}
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			data, _, err := r.fetch(ctx, dns.Fqdn(fmt.Sprintf("%s.c.%s", id, r.zone)), tr)
			if err != nil {
				cancel(fmt.Errorf("fetch chunk %s: %w", id, err))
			}
			results[i] = data
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}

	chunks := make(map[objectstore.ObjectID][]byte, len(ids))
	for i, id := range ids {
		chunks[id] = results[i]
	}
	return objectstore.Reassemble(m, chunks)
}

// query sends m until it is answered: a datagram can be lost and a SERVFAIL
// can be temporary, and one failed query fails the whole object. Each try
// waits twice as long as the one before. The last one uses TCP, which resends
// what the network drops.
func (r *Resolver) query(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	switch r.net {
	case "udp", "tcp", "tcp-tls", "https":
	default:
		return nil, fmt.Errorf("dnszone: unknown network %q (want udp, tcp, tcp-tls, or https)", r.net)
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	case <-ctx.Done():
	}
	for try := 1; ; try++ {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		last := try == queryTries
		send := r.exchange
		if last && r.net == "udp" {
			send = r.exchangeTCP
		}
		tryCtx, cancel := context.WithTimeout(ctx, r.timeout>>(queryTries-try))
		resp, err := send(tryCtx, m)
		if err == nil && resp.Rcode == dns.RcodeServerFailure && !last {
			<-tryCtx.Done() // give the server time to recover
			cancel()
			continue
		}
		cancel()
		if err == nil {
			return resp, nil
		}
		if last {
			return nil, fmt.Errorf("dnszone: no answer after %d tries: %w", queryTries, err)
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			return nil, err
		}
	}
}

// exchange sends m once, falling back to TCP if the UDP answer is truncated
// (which happens for large AAAA sets). UDP is preferred for latency.
func (r *Resolver) exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	// DNS over HTTPS is served over a reliable HTTP connection, so it needs no
	// UDP buffer or truncation handling: the packed query is POSTed and the
	// packed response is unpacked in exchangeDoH.
	if r.net == "https" {
		return r.exchangeDoH(ctx, m)
	}
	resp, _, err := r.client.ExchangeContext(ctx, m, r.server)
	if err != nil {
		// A UDP answer larger than our buffer yields dns.ErrBuf from the
		// partial unpack before the truncation bit can be inspected. Fall
		// back to TCP for the full answer, as RFC 1035 intends.
		if errors.Is(err, dns.ErrBuf) && r.net == "udp" {
			return r.exchangeTCP(ctx, m)
		}
		return nil, err
	}
	// Only a UDP answer has a size limit that TCP lifts, and a query sent over
	// TLS must never be repeated in cleartext.
	if resp.Truncated && r.net == "udp" {
		return r.exchangeTCP(ctx, m)
	}
	return resp, nil
}

// exchangeDoH resolves m over DNS over HTTPS: it POSTs the packed query to the
// configured endpoint and unpacks the packed response. HTTPS is a reliable
// connection, so there is no truncation or TCP fallback.
func (r *Resolver) exchangeDoH(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	wire, err := m.Pack()
	if err != nil {
		return nil, fmt.Errorf("dnszone: pack doh query: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.dohURL, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("dnszone: build doh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.dohClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("dnszone: doh request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dnszone: doh endpoint returned %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, fmt.Errorf("dnszone: read doh response: %w", err)
	}
	if len(body) > dns.MaxMsgSize {
		return nil, fmt.Errorf("dnszone: doh response is larger than a DNS message (%d bytes)", dns.MaxMsgSize)
	}
	var out dns.Msg
	if err := out.Unpack(body); err != nil {
		return nil, fmt.Errorf("dnszone: unpack doh response: %w", err)
	}
	return &out, nil
}

// exchangeTCP re-issues query m over TCP. Used for answers too large for a
// single UDP datagram, and when UDP gets no answer.
func (r *Resolver) exchangeTCP(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	tcp := &dns.Client{Net: "tcp", Timeout: r.client.Timeout}
	resp, _, err := tcp.ExchangeContext(ctx, m, r.server)
	if err != nil {
		return nil, fmt.Errorf("dnszone: tcp fallback failed: %w", err)
	}
	return resp, nil
}

// FetchRaw fetches the object Server.PublishRaw stored under
// <id>.<suffix>.<zone>: it follows the manifest there and reassembles the
// object's chunks, verifying each chunk hash. id is the bare id (e.g. a git
// SHA), not a fully-qualified name. Unlike FetchByID the manifest is not
// addressed by its own hash, so the caller verifies the returned bytes
// against id (the git scheme checks the SHA-1, the mirror scheme the
// sha256).
func (r *Resolver) FetchRaw(id string, tr objectstore.Transport) ([]byte, error) {
	return r.FetchRawContext(context.Background(), id, tr)
}

// FetchRawContext is FetchRaw, sending no more queries once ctx is done. It
// then returns context.Cause(ctx).
func (r *Resolver) FetchRawContext(ctx context.Context, id string, tr objectstore.Transport) ([]byte, error) {
	m, _, _, err := r.resolveManifestAt(ctx, r.objectName(id), tr)
	if err != nil {
		return nil, fmt.Errorf("dnszone: fetch %s: %w", id, err)
	}
	data, err := r.walk(ctx, m, tr)
	if err != nil {
		return nil, fmt.Errorf("dnszone: fetch %s: %w", id, err)
	}
	return data, nil
}

// store records obj in the resolver's cache, if one is configured, for the
// lifetime given by ttl (seconds). A zero ttl -- a record that says "do not
// cache" -- is left uncacheable. The manifest id is the cache key: every fetch
// of that id reassembles the same bytes.
func (r *Resolver) store(manifest *objectstore.Manifest, obj []byte, ttl uint32) {
	if r.cache == nil {
		return
	}
	r.cache.Put(manifest, obj, time.Duration(ttl)*time.Second)
}

// fetch performs one DNS query and decodes the answer. It also returns the
// TTL, in seconds, of the first answer record: the caller caches the object for
// that lifetime. A TTL of zero means the record must not be cached.
//
// If a fallback transport is configured, fetch first tries the preferred tr and
// only falls back to the other transport when that fails -- so a record stored
// on AAAA can still be resolved by a resolver asked for TXT, and vice versa. If
// both fail, the preferred transport's error is returned.
func (r *Resolver) fetch(ctx context.Context, name string, tr objectstore.Transport) ([]byte, uint32, error) {
	data, ttl, err := r.fetchOnce(ctx, name, tr)
	if err != nil && r.withFallback && r.fallback != tr {
		if fdata, fttl, ferr := r.fetchOnce(ctx, name, r.fallback); ferr == nil {
			return fdata, fttl, nil
		}
	}
	return data, ttl, err
}

// fetchOnce performs one DNS query on tr and decodes the answer. It returns
// the decoded payload and the TTL, in seconds, of the first answer record. See
// fetch for the fallback semantics.
func (r *Resolver) fetchOnce(ctx context.Context, name string, tr objectstore.Transport) ([]byte, uint32, error) {
	qtype := dns.TypeTXT
	if tr == objectstore.AAAA {
		qtype = dns.TypeAAAA
	}
	m := new(dns.Msg)
	// SetQuestion leaves RD set. An authoritative server ignores it, and a
	// recursive resolver (the cache this design relies on) only resolves on
	// a client's behalf when it is set.
	m.SetQuestion(name, qtype)
	// Advertise a 1232-byte UDP buffer via EDNS0 so a chunk answer arrives in
	// one unfragmented datagram and, when an answer cannot fit, the server
	// truncates and sets the TC bit that drives the TCP fallback in exchange.
	// Without EDNS0 a query falls back to the 512-byte historic limit.
	m.SetEdns0(ednsUDPSize, false)

	resp, err := r.query(ctx, m)
	if err != nil {
		return nil, 0, err
	}
	if resp.Truncated {
		return nil, 0, fmt.Errorf("dnszone: truncated answer for %s", name)
	}
	if resp.Rcode == dns.RcodeNameError {
		return nil, 0, errNotFound
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, 0, fmt.Errorf("dns: rcode %s for %s", dns.RcodeToString[resp.Rcode], name)
	}
	if len(resp.Answer) == 0 {
		return nil, 0, errNotFound
	}
	ttl := resp.Answer[0].Header().Ttl

	switch tr {
	case objectstore.TXT:
		var pieces []string
		for _, rr := range resp.Answer {
			t, ok := rr.(*dns.TXT)
			if !ok {
				return nil, 0, fmt.Errorf("dnszone: expected TXT, got %T", rr)
			}
			pieces = append(pieces, t.Txt...)
		}
		data, err := objectstore.DecodeTXT(pieces)
		if err != nil {
			return nil, 0, err
		}
		return data, ttl, nil
	case objectstore.AAAA:
		var addrs [][]byte
		for _, rr := range resp.Answer {
			a, ok := rr.(*dns.AAAA)
			if !ok {
				return nil, 0, fmt.Errorf("dnszone: expected AAAA, got %T", rr)
			}
			addrs = append(addrs, a.AAAA)
		}
		data, err := objectstore.DecodeAAAA(addrs)
		if err != nil {
			return nil, 0, err
		}
		return data, ttl, nil
	default:
		return nil, 0, fmt.Errorf("dnszone: unknown transport %d", tr)
	}
}
