package gitdns

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Crank-Git/cachemoney/pkg/dnszone"
	"github.com/Crank-Git/cachemoney/pkg/gitobj"
	"github.com/Crank-Git/cachemoney/pkg/objectstore"
)

// refHello is git's SHA-1 for the blob content "hello"; asserting it pins the
// test's object construction against real git.
const refHello = "b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0"

// rawBytes wraps content in canonical Git object framing:
// "<kind> <size>\x00<content>".
func rawBytes(kind gitobj.Kind, content []byte) []byte {
	return append([]byte(fmt.Sprintf("%s %d\x00", kind, len(content))), content...)
}

// buildGraph constructs a small git object graph: a blob ("hello"), a tree
// referencing it as hello.txt, and a single-root commit pointing at the tree.
// It returns the objects keyed by SHA plus the individual SHAs.
func buildGraph(t *testing.T) (objects map[string][]byte, commitSHA, treeSHA, blobSHA string) {
	t.Helper()

	blobContent := []byte("hello")
	blobSHA = gitobj.ObjectSHA(gitobj.Blob, blobContent)
	if blobSHA != refHello {
		t.Fatalf("blob sha = %s, want git refHello %s", blobSHA, refHello)
	}
	blobRaw := rawBytes(gitobj.Blob, blobContent)

	entries := []gitobj.Entry{{Mode: "100644", Name: "hello.txt", SHA: blobSHA}}
	gitobj.SortEntries(entries)
	treeContent := gitobj.MarshalTree(entries)
	treeSHA = gitobj.ObjectSHA(gitobj.Tree, treeContent)
	treeRaw := rawBytes(gitobj.Tree, treeContent)

	msg := "Hello\n"
	header := "tree " + treeSHA + "\n" +
		"author Test Author <test@example.com> 1700000000 +0000\n" +
		"committer Test Author <test@example.com> 1700000000 +0000\n\n"
	commitContent := rawBytes(gitobj.Commit, []byte(header+msg))
	commitSHA = gitobj.ObjectSHA(gitobj.Commit, []byte(header+msg))

	objects = map[string][]byte{
		commitSHA: commitContent,
		treeSHA:   treeRaw,
		blobSHA:   blobRaw,
	}
	return objects, commitSHA, treeSHA, blobSHA
}

// gitServer starts a server on an ephemeral port for the test zone and returns
// it with a git-scheme resolver pointed at it.
func gitServer(t *testing.T) (*dnszone.Server, *dnszone.Resolver) {
	t.Helper()
	srv := dnszone.NewServer("example.com", 0)
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(srv.Shutdown)
	rr := dnszone.NewResolver("127.0.0.1:"+strconv.Itoa(srv.Port()), dnszone.Zone("example.com"), 0).WithObjectSuffix("g")
	return srv, rr
}

func TestPublishFetchRoundTrip(t *testing.T) {
	for _, tr := range []objectstore.Transport{objectstore.TXT, objectstore.AAAA} {
		tr := tr
		t.Run("transport="+strconv.Itoa(int(tr)), func(t *testing.T) {
			objects, commitSHA, treeSHA, blobSHA := buildGraph(t)
			fetch := func(sha string) ([]byte, error) {
				b, ok := objects[sha]
				if !ok {
					return nil, fmt.Errorf("no object %s", sha)
				}
				return b, nil
			}

			srv, rr := gitServer(t)
			if err := Publish(srv, commitSHA, fetch, tr); err != nil {
				t.Fatalf("publish: %v", err)
			}

			got, err := Fetch(rr, commitSHA, tr)
			if err != nil {
				t.Fatalf("fetch: %v", err)
			}
			if len(got) != 3 {
				t.Fatalf("fetched %d objects, want 3 (%v)", len(got), got)
			}

			c := got[commitSHA]
			if c == nil {
				t.Fatal("commit not fetched")
			}
			if c.Tree != treeSHA {
				t.Errorf("commit tree = %s, want %s", c.Tree, treeSHA)
			}
			if c.Author != "Test Author <test@example.com> 1700000000 +0000" {
				t.Errorf("commit author = %q", c.Author)
			}
			if c.Message != "Hello\n" {
				t.Errorf("commit message = %q, want %q", c.Message, "Hello\n")
			}

			tree := got[treeSHA]
			if tree == nil || len(tree.Entries) != 1 || tree.Entries[0].SHA != blobSHA {
				t.Fatalf("tree object wrong: %+v", tree)
			}
			if blob := got[blobSHA]; blob == nil || blob.Size != 5 {
				t.Errorf("blob object wrong: %+v", blob)
			}
		})
	}
}

func TestFetchMissingObject(t *testing.T) {
	// The source graph is complete (so Publish succeeds); the server then lacks
	// the blob the tree references, exercising the fetch-side missing-record path.
	for _, tr := range []objectstore.Transport{objectstore.TXT, objectstore.AAAA} {
		tr := tr
		t.Run("transport="+strconv.Itoa(int(tr)), func(t *testing.T) {
			objects, commitSHA, _, blobSHA := buildGraph(t)
			fetch := func(sha string) ([]byte, error) {
				b, ok := objects[sha]
				if !ok {
					return nil, fmt.Errorf("no object %s", sha)
				}
				return b, nil
			}

			srv, rr := gitServer(t)
			if err := Publish(srv, commitSHA, fetch, tr); err != nil {
				t.Fatalf("publish: %v", err)
			}
			srv.Forget(dns.Fqdn(blobSHA + ".g.example.com")) // the tree points at a blob the server no longer has

			if _, err := Fetch(rr, commitSHA, tr); err == nil {
				t.Fatal("fetch succeeded despite missing blob, want error")
			}
		})
	}
}

// TestPublishRejectsCorruptSource ensures Publish fails when the source graph
// is corrupt, so Walk rejects it before publishing a half-built index.
func TestPublishRejectsCorruptSource(t *testing.T) {
	objects, commitSHA, _, _ := buildGraph(t)
	fetch := func(sha string) ([]byte, error) {
		if sha == commitSHA {
			// A blob's bytes presented under the commit's name: ReadObject
			// parses it but its content address will not match the requested
			// SHA, so Walk rejects the corrupt object.
			return rawBytes(gitobj.Blob, []byte("hello")), nil
		}
		return objects[sha], nil
	}
	srv, _ := gitServer(t)
	if err := Publish(srv, commitSHA, fetch, objectstore.TXT); err == nil {
		t.Fatal("Publish succeeded with a corrupt source, want error")
	}
}

func TestFetchDetectsTampering(t *testing.T) {
	// Tampering is exercised over TXT via Server.Corrupt, which flips a byte in
	// a stored record's first piece and is only defined for TXT answers.
	objects, commitSHA, _, blobSHA := buildGraph(t)
	fetch := func(sha string) ([]byte, error) {
		b, ok := objects[sha]
		if !ok {
			return nil, fmt.Errorf("no object %s", sha)
		}
		return b, nil
	}

	srv, rr := gitServer(t)
	if err := Publish(srv, commitSHA, fetch, objectstore.TXT); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if err := srv.CorruptAt(dns.Fqdn(blobSHA + ".g.example.com")); err != nil {
		t.Fatalf("corrupt: %v", err)
	}

	if _, err := Fetch(rr, commitSHA, objectstore.TXT); err == nil {
		t.Fatal("fetch succeeded despite tampered blob, want SHA mismatch")
	}
}

// TestPublishFetchWithGitlink publishes and fetches a graph whose tree holds
// a submodule gitlink. Both used to fail trying to fetch the submodule's
// commit, which is not in this repository.
func TestPublishFetchWithGitlink(t *testing.T) {
	for _, tr := range []objectstore.Transport{objectstore.TXT, objectstore.AAAA} {
		t.Run("transport="+strconv.Itoa(int(tr)), func(t *testing.T) {
			objects := map[string][]byte{}
			blob := []byte("hello")
			blobSHA := gitobj.ObjectSHA(gitobj.Blob, blob)
			objects[blobSHA] = rawBytes(gitobj.Blob, blob)
			const link = "3333333333333333333333333333333333333333"
			entries := []gitobj.Entry{{Mode: "100644", Name: "hello.txt", SHA: blobSHA}, {Mode: gitobj.GitlinkMode, Name: "sub", SHA: link}}
			gitobj.SortEntries(entries)
			tree := gitobj.MarshalTree(entries)
			treeSHA := gitobj.ObjectSHA(gitobj.Tree, tree)
			objects[treeSHA] = rawBytes(gitobj.Tree, tree)
			commit := []byte("tree " + treeSHA + "\nauthor A <a@x> 0 +0000\ncommitter A <a@x> 0 +0000\n\nwith submodule\n")
			commitSHA := gitobj.ObjectSHA(gitobj.Commit, commit)
			objects[commitSHA] = rawBytes(gitobj.Commit, commit)

			srv := dnszone.NewServer(dnszone.Zone("example.com"), 0)
			if err := srv.Start("127.0.0.1:0"); err != nil {
				t.Fatal(err)
			}
			defer srv.Shutdown()
			if err := Publish(srv, commitSHA, func(sha string) ([]byte, error) {
				if raw, ok := objects[sha]; ok {
					return raw, nil
				}
				return nil, fmt.Errorf("%s not in repository", sha)
			}, tr); err != nil {
				t.Fatalf("Publish: %v", err)
			}
			r := dnszone.NewResolver("127.0.0.1:"+strconv.Itoa(srv.Port()), dnszone.Zone("example.com"), 0).WithObjectSuffix("g")
			got, err := Fetch(r, commitSHA, tr)
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if len(got) != 3 {
				t.Fatalf("fetched %d objects, want 3", len(got))
			}
		})
	}
}

// TestPublishFetchLargeBlob round-trips a commit holding a 1 MB blob. Git
// objects used to be published as one record: over TXT anything past ~47 KB
// could not fit a DNS message, and over AAAA anything past ~3.8 KB wrapped
// the sequence byte and came back as a different object.
func TestPublishFetchLargeBlob(t *testing.T) {
	for _, tr := range []objectstore.Transport{objectstore.TXT, objectstore.AAAA} {
		t.Run("transport="+strconv.Itoa(int(tr)), func(t *testing.T) {
			blob := make([]byte, 1<<20)
			for i := range blob {
				blob[i] = byte(i*7 + i/251)
			}
			objects := map[string][]byte{}
			blobSHA := gitobj.ObjectSHA(gitobj.Blob, blob)
			objects[blobSHA] = rawBytes(gitobj.Blob, blob)
			tree := gitobj.MarshalTree([]gitobj.Entry{{Mode: "100644", Name: "big.bin", SHA: blobSHA}})
			treeSHA := gitobj.ObjectSHA(gitobj.Tree, tree)
			objects[treeSHA] = rawBytes(gitobj.Tree, tree)
			commit := []byte("tree " + treeSHA + "\nauthor A <a@x> 0 +0000\ncommitter A <a@x> 0 +0000\n\nbig\n")
			commitSHA := gitobj.ObjectSHA(gitobj.Commit, commit)
			objects[commitSHA] = rawBytes(gitobj.Commit, commit)

			srv := dnszone.NewServer(dnszone.Zone("example.com"), 0)
			if err := srv.Start("127.0.0.1:0"); err != nil {
				t.Fatal(err)
			}
			defer srv.Shutdown()
			if err := Publish(srv, commitSHA, func(sha string) ([]byte, error) {
				return objects[sha], nil
			}, tr); err != nil {
				t.Fatalf("Publish: %v", err)
			}
			r := dnszone.NewResolver("127.0.0.1:"+strconv.Itoa(srv.Port()), dnszone.Zone("example.com"), 0).WithObjectSuffix("g")
			got, err := Fetch(r, commitSHA, tr)
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if o := got[blobSHA]; o == nil || string(o.Raw) != string(objects[blobSHA]) {
				t.Fatal("large blob did not round-trip")
			}
		})
	}
}

// startCountingProxy forwards DNS queries to upstream after a delay and
// records the peak number handled at once, so a test can see whether the
// client overlaps its queries.
func startCountingProxy(t *testing.T, upstream string, delay time.Duration) (string, *atomic.Int64) {
	t.Helper()
	var inflight, peak atomic.Int64
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		n := inflight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(delay)
		resp, _, err := (&dns.Client{Net: "tcp"}).Exchange(req, upstream)
		if err != nil {
			fail := new(dns.Msg)
			fail.SetRcode(req, dns.RcodeServerFailure)
			resp = fail
		}
		resp.Truncate(1232)
		// Before the reply: once it is sent the client may query again.
		inflight.Add(-1)
		_ = w.WriteMsg(resp)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), &peak
}

// TestFetchOverlapsObjectQueries fetches a 30-commit history (10 files per
// commit) through a proxy that adds 10 ms per query. Fetch used to walk one
// object per round trip; it now keeps up to the resolver's concurrency in
// flight. (A chain of commits is still one round trip per commit, since each
// parent is only known once its child arrives; the trees and blobs under
// each commit are what fan out.)
func TestFetchOverlapsObjectQueries(t *testing.T) {
	objects := map[string][]byte{}
	put := func(kind gitobj.Kind, content []byte) string {
		sha := gitobj.ObjectSHA(kind, content)
		objects[sha] = rawBytes(kind, content)
		return sha
	}
	parent := ""
	for i := 0; i < 30; i++ {
		var entries []gitobj.Entry
		for f := 0; f < 10; f++ {
			blob := put(gitobj.Blob, []byte(fmt.Sprintf("commit %d file %d\n", i, f)))
			entries = append(entries, gitobj.Entry{Mode: "100644", Name: fmt.Sprintf("f%02d", f), SHA: blob})
		}
		tree := put(gitobj.Tree, gitobj.MarshalTree(entries))
		c := "tree " + tree + "\n"
		if parent != "" {
			c += "parent " + parent + "\n"
		}
		parent = put(gitobj.Commit, []byte(c+fmt.Sprintf("author A <a@x> %d +0000\ncommitter A <a@x> %d +0000\n\nc%d\n", i, i, i)))
	}
	srv := dnszone.NewServer(dnszone.Zone("example.com"), 0)
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()
	if err := Publish(srv, parent, func(sha string) ([]byte, error) { return objects[sha], nil }, objectstore.TXT); err != nil {
		t.Fatal(err)
	}
	proxy, peak := startCountingProxy(t, "127.0.0.1:"+strconv.Itoa(srv.Port()), 10*time.Millisecond)

	r := dnszone.NewResolver(proxy, dnszone.Zone("example.com"), 2*time.Second).WithObjectSuffix("g").WithConcurrency(16)
	got, err := Fetch(r, parent, objectstore.TXT)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(got) != len(objects) {
		t.Fatalf("fetched %d objects, want %d", len(got), len(objects))
	}
	if p := peak.Load(); p < 4 {
		t.Fatalf("peak concurrent queries %d; Fetch is not overlapping object fetches", p)
	}
}

// TestPublishAllFetchAllWithTagsAndHave publishes two branches and an
// annotated tag in one pass, fetches them all over DNS, then fetches again as
// a client that already has the first branch: only the second branch's new
// objects come over the wire.
func TestPublishAllFetchAllWithTagsAndHave(t *testing.T) {
	for _, tr := range []objectstore.Transport{objectstore.TXT, objectstore.AAAA} {
		t.Run("transport="+strconv.Itoa(int(tr)), func(t *testing.T) {
			objects := map[string][]byte{}
			put := func(kind gitobj.Kind, content string) string {
				sha := gitobj.ObjectSHA(kind, []byte(content))
				objects[sha] = rawBytes(kind, []byte(content))
				return sha
			}
			commit := func(file, msg string, parents ...string) string {
				blob := put(gitobj.Blob, file)
				tree := put(gitobj.Tree, string(gitobj.MarshalTree([]gitobj.Entry{{Mode: "100644", Name: "f", SHA: blob}})))
				c := "tree " + tree + "\n"
				for _, p := range parents {
					c += "parent " + p + "\n"
				}
				return put(gitobj.Commit, c+"author A <a@x> 0 +0000\ncommitter A <a@x> 0 +0000\n\n"+msg+"\n")
			}
			main := commit("main\n", "main")
			dev := commit("dev\n", "dev", main)
			tag := put(gitobj.Tag, "object "+main+"\ntype commit\ntag v1\ntagger A <a@x> 0 +0000\n\nv1\n")

			srv := dnszone.NewServer(dnszone.Zone("example.com"), 0)
			if err := srv.Start("127.0.0.1:0"); err != nil {
				t.Fatal(err)
			}
			defer srv.Shutdown()
			calls := map[string]int{}
			if err := PublishAll(srv, []string{main, dev, tag}, func(sha string) ([]byte, error) {
				calls[sha]++
				return objects[sha], nil
			}, tr); err != nil {
				t.Fatal(err)
			}
			for sha, n := range calls {
				if n != 1 {
					t.Fatalf("PublishAll read %s %d times", sha, n)
				}
			}

			r := dnszone.NewResolver("127.0.0.1:"+strconv.Itoa(srv.Port()), dnszone.Zone("example.com"), 0).WithObjectSuffix("g")
			all, err := FetchAll(r, []string{dev, tag}, tr, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(all) != len(objects) {
				t.Fatalf("FetchAll got %d objects, want %d", len(all), len(objects))
			}

			have, err := FetchAll(r, []string{main}, tr, nil)
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := FetchAll(r, []string{dev, tag}, tr, func(sha string) bool { _, ok := have[sha]; return ok })
			if err != nil {
				t.Fatal(err)
			}
			for sha := range fresh {
				if _, dup := have[sha]; dup {
					t.Fatalf("re-fetched %s the client already had", sha)
				}
			}
			if len(fresh) != 4 { // dev commit, its tree, its blob, the tag
				t.Fatalf("incremental fetch got %d objects, want 4", len(fresh))
			}
		})
	}
}

// TestFetchAllSharesQueryLimit fetches 16 multi-chunk files at once. The
// resolver's concurrency limits queries across all of them; it used to apply
// to each object separately, so 16 allowed 256.
func TestFetchAllSharesQueryLimit(t *testing.T) {
	objects := map[string][]byte{}
	put := func(kind gitobj.Kind, content []byte) string {
		sha := gitobj.ObjectSHA(kind, content)
		objects[sha] = rawBytes(kind, content)
		return sha
	}
	var entries []gitobj.Entry
	for f := 0; f < 16; f++ {
		var content bytes.Buffer
		for content.Len() < 20*objectstore.DefaultChunkSize {
			fmt.Fprintf(&content, "file %d byte %d\n", f, content.Len())
		}
		entries = append(entries, gitobj.Entry{Mode: "100644", Name: fmt.Sprintf("f%02d", f), SHA: put(gitobj.Blob, content.Bytes())})
	}
	tree := put(gitobj.Tree, gitobj.MarshalTree(entries))
	commit := put(gitobj.Commit, []byte("tree "+tree+"\nauthor A <a@x> 0 +0000\ncommitter A <a@x> 0 +0000\n\nc\n"))
	srv := dnszone.NewServer(dnszone.Zone("example.com"), 0)
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()
	if err := Publish(srv, commit, func(sha string) ([]byte, error) { return objects[sha], nil }, objectstore.TXT); err != nil {
		t.Fatal(err)
	}
	proxy, peak := startCountingProxy(t, "127.0.0.1:"+strconv.Itoa(srv.Port()), 10*time.Millisecond)

	const limit = 8
	r := dnszone.NewResolver(proxy, dnszone.Zone("example.com"), 2*time.Second).WithConcurrency(limit).WithObjectSuffix("g")
	got, err := Fetch(r, commit, objectstore.TXT)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(got) != len(objects) {
		t.Fatalf("fetched %d objects, want %d", len(got), len(objects))
	}
	if p := peak.Load(); p > limit || p < limit/2 {
		t.Fatalf("peak concurrent queries %d, want at most %d and close to it", p, limit)
	}
}

// TestFetchAllStopsAfterError fetches 16 multi-chunk files from a server that
// answers only for manifests. The first failure must end every other file's
// download, and be the error reported.
func TestFetchAllStopsAfterError(t *testing.T) {
	objects := map[string][]byte{}
	put := func(kind gitobj.Kind, content []byte) string {
		sha := gitobj.ObjectSHA(kind, content)
		objects[sha] = rawBytes(kind, content)
		return sha
	}
	srv := dnszone.NewServer(dnszone.Zone("example.com"), 0)
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()
	var roots []string
	for f := 0; f < 16; f++ {
		var content bytes.Buffer
		for content.Len() < 6*objectstore.DefaultChunkSize {
			fmt.Fprintf(&content, "file %d byte %d\n", f, content.Len())
		}
		sha := put(gitobj.Blob, content.Bytes())
		roots = append(roots, sha)
		if err := srv.PublishRaw(sha+".g.example.com.", objects[sha], objectstore.TXT); err != nil {
			t.Fatal(err)
		}
	}
	upstream := "127.0.0.1:" + strconv.Itoa(srv.Port())
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if strings.Contains(q.Question[0].Name, ".c.") {
			return
		}
		if resp, _, err := (&dns.Client{Net: "tcp"}).Exchange(q, upstream); err == nil {
			_ = w.WriteMsg(resp)
		}
	})}
	go func() { _ = proxy.ActivateAndServe() }()
	defer proxy.Shutdown()

	const timeout = 400 * time.Millisecond
	r := dnszone.NewResolver(pc.LocalAddr().String(), dnszone.Zone("example.com"), timeout).WithObjectSuffix("g").WithConcurrency(4)
	start := time.Now()
	_, err = FetchAll(r, roots, objectstore.TXT, nil)
	if err == nil || strings.Contains(err.Error(), "canceled") {
		t.Fatalf("err = %v, want the failure that stopped the fetch", err)
	}
	// 96 chunks, 4 at a time, would take 24 timeouts.
	if took := time.Since(start); took > 5*timeout {
		t.Fatalf("took %v to report a silent server (timeout %v)", took, timeout)
	}
}

// TestPublishOverSecondTransport publishes one graph over TXT and then AAAA.
// The second publish saw the first one's records and stored nothing.
func TestPublishOverSecondTransport(t *testing.T) {
	objects, commit, _, _ := buildGraph(t)
	srv, res := gitServer(t)
	fetch := func(sha string) ([]byte, error) { return objects[sha], nil }
	for _, tr := range []objectstore.Transport{objectstore.TXT, objectstore.AAAA} {
		if err := Publish(srv, commit, fetch, tr); err != nil {
			t.Fatal(err)
		}
	}
	for _, tr := range []objectstore.Transport{objectstore.TXT, objectstore.AAAA} {
		if got, err := Fetch(res, commit, tr); err != nil || len(got) != len(objects) {
			t.Fatalf("transport %d: fetched %d of %d objects: %v", tr, len(got), len(objects), err)
		}
	}
}
