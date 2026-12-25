package dnszone

import (
	"bytes"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Crank-Git/cachemoney/pkg/objectstore"
)

// What a faultyServer does with a query, besides answering with an rcode.
const (
	answerQuery = -1
	dropQuery   = -2
)

// faultyServer answers from srv's records over UDP and TCP, except where
// fault says otherwise, and counts the queries for each name.
type faultyServer struct {
	addr string
	mu   sync.Mutex
	seen map[string]int
}

// startFaultyServer calls fault with the network, the name, and how many
// queries for that name came before. It returns answerQuery, dropQuery, or the
// rcode to answer with.
func startFaultyServer(t *testing.T, srv *Server, fault func(network, name string, before int) int) *faultyServer {
	t.Helper()
	f := &faultyServer{seen: map[string]int{}}
	handler := func(network string) dns.Handler {
		return dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			name := q.Question[0].Name
			f.mu.Lock()
			before := f.seen[name]
			f.seen[name]++
			f.mu.Unlock()
			switch code := fault(network, name, before); code {
			case dropQuery:
			case answerQuery:
				_ = w.WriteMsg(srv.answer(q))
			default:
				_ = w.WriteMsg(new(dns.Msg).SetRcode(q, code))
			}
		})
	}
	f.addr = startHandlers(t, handler("tcp"), handler("udp"))
	return f
}

// startHandler answers with h over UDP and TCP on one address, and returns it.
func startHandler(t *testing.T, h dns.Handler) string { return startHandlers(t, h, h) }

// startHandlers is startHandler with a handler for each network.
func startHandlers(t *testing.T, tcp, udp dns.Handler) string {
	t.Helper()
	var ln net.Listener
	var pc net.PacketConn
	for try := 0; ; try++ {
		var err error
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if pc, err = net.ListenPacket("udp", ln.Addr().String()); err == nil {
			break
		}
		ln.Close()
		if try == 10 {
			t.Fatal(err)
		}
	}
	for _, s := range []*dns.Server{{Listener: ln, Handler: tcp}, {PacketConn: pc, Handler: udp}} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func() { _ = s.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	return ln.Addr().String()
}

// queries returns how many queries arrived and how many names they asked for.
func (f *faultyServer) queries() (total, names int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.seen {
		total += n
	}
	return total, len(f.seen)
}

// publishObject stores data on a server that is not listening and returns the
// server and the object's id.
func publishObject(t *testing.T, data []byte) (*Server, objectstore.ObjectID) {
	t.Helper()
	srv := NewServer(Zone("example.com"), DefaultTTL)
	m, chunks := objectstore.Build(data)
	if err := srv.Publish(m, chunks, objectstore.TXT); err != nil {
		t.Fatal(err)
	}
	return srv, m.ID()
}

// TestQueryRetries checks that a lost packet or a temporary SERVFAIL does not
// fail the object, and that a server reachable only over TCP still works.
func TestQueryRetries(t *testing.T) {
	data := randBytes(20 * objectstore.DefaultChunkSize)
	cases := map[string]func(network, name string, before int) int{
		"first query lost": func(_, _ string, before int) int {
			if before == 0 {
				return dropQuery
			}
			return answerQuery
		},
		"first query servfail": func(_, _ string, before int) int {
			if before == 0 {
				return dns.RcodeServerFailure
			}
			return answerQuery
		},
		"udp blocked": func(network, _ string, _ int) int {
			if network == "udp" {
				return dropQuery
			}
			return answerQuery
		},
	}
	for name, fault := range cases {
		t.Run(name, func(t *testing.T) {
			srv, id := publishObject(t, data)
			f := startFaultyServer(t, srv, fault)
			got, err := NewResolver(f.addr, Zone("example.com"), 400*time.Millisecond).FetchByID(id, objectstore.TXT)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Fatal("wrong bytes")
			}
		})
	}
}

// TestQueryGivesUp checks that a failure that lasts is still reported, and
// that an answer that is final is not asked for again.
func TestQueryGivesUp(t *testing.T) {
	cases := []struct {
		name    string
		code    int
		queries int
		want    string
	}{
		{"silent", dropQuery, 3, "after 3 tries"},
		{"servfail", dns.RcodeServerFailure, 3, "SERVFAIL"},
		{"nxdomain", dns.RcodeNameError, 1, "not found"},
		{"refused", dns.RcodeRefused, 1, "REFUSED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, id := publishObject(t, []byte("x"))
			f := startFaultyServer(t, srv, func(string, string, int) int { return tc.code })
			_, err := NewResolver(f.addr, Zone("example.com"), 200*time.Millisecond).FetchByID(id, objectstore.TXT)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			if n, _ := f.queries(); n != tc.queries {
				t.Fatalf("sent %d queries, want %d", n, tc.queries)
			}
		})
	}
}

// TestWalkStopsAfterError has the server go silent for the data of a
// 300-chunk object. The walk used to ask for every chunk, 16 at a time,
// waiting out the timeout for each batch.
func TestWalkStopsAfterError(t *testing.T) {
	data := randBytes(300 * objectstore.DefaultChunkSize)
	srv, id := publishObject(t, data)
	m, _ := objectstore.Build(data)
	var asked sync.Map
	f := startFaultyServer(t, srv, func(_, name string, _ int) int {
		chunk, _, _ := strings.Cut(name, ".")
		if slices.Contains(m.ChunkIDs, objectstore.ObjectID(chunk)) {
			asked.Store(chunk, true)
			return dropQuery
		}
		return answerQuery
	})
	if _, err := NewResolver(f.addr, Zone("example.com"), 100*time.Millisecond).FetchByID(id, objectstore.TXT); err == nil {
		t.Fatal("fetch succeeded from a silent server")
	}
	n := 0
	asked.Range(func(any, any) bool { n++; return true })
	if n > 2*defaultConcurrency {
		t.Fatalf("asked for %d chunks after the server went silent", n)
	}
}

// TestRepeatedChunkFetchedOnce fetches 1 MB of zeros, which is one chunk
// repeated 2,048 times.
func TestRepeatedChunkFetchedOnce(t *testing.T) {
	data := make([]byte, 1<<20)
	srv, id := publishObject(t, data)
	f := startFaultyServer(t, srv, func(string, string, int) int { return answerQuery })
	got, err := NewResolver(f.addr, Zone("example.com"), time.Second).FetchByID(id, objectstore.TXT)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("wrong bytes")
	}
	if total, names := f.queries(); total != names {
		t.Fatalf("sent %d queries for %d distinct records", total, names)
	}
}

// TestOversizedObjectRefused checks that an object or an indirect manifest too
// large to accept is refused before any of its chunks are asked for. The sizes
// are what a hostile server claims; a few records are enough to back them.
func TestOversizedObjectRefused(t *testing.T) {
	for name, m := range map[string]*objectstore.Manifest{
		"object":   {TotalSize: 1<<30 + 1},
		"manifest": {TotalSize: 1<<27 + 1, Indirect: true},
	} {
		t.Run(name, func(t *testing.T) {
			m.Version = objectstore.ManifestVersion
			m.ChunkCount = 1
			m.ChunkIDs = []objectstore.ObjectID{objectstore.ChunkID([]byte("x"))}
			m.ChunkLens = []int64{m.TotalSize}
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			srv := NewServer(Zone("example.com"), DefaultTTL)
			if err := srv.publishManifestBytes(srv.manifestName(m.ID()), raw, objectstore.TXT, DefaultTTL); err != nil {
				t.Fatal(err)
			}
			f := startFaultyServer(t, srv, func(string, string, int) int { return answerQuery })
			_, err = NewResolver(f.addr, Zone("example.com"), time.Second).FetchByID(m.ID(), objectstore.TXT)
			if err == nil || !strings.Contains(err.Error(), "limit") {
				t.Fatalf("err = %v, want a size limit error", err)
			}
			if total, _ := f.queries(); total != 1 {
				t.Fatalf("sent %d queries, want only the manifest", total)
			}
		})
	}
}
