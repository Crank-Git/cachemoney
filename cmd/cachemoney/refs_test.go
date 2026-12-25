package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Crank-Git/cachemoney/pkg/dnszone"
	"github.com/Crank-Git/cachemoney/pkg/gitdns"
	"github.com/Crank-Git/cachemoney/pkg/gitobj"
	"github.com/Crank-Git/cachemoney/pkg/objectstore"
)

// refsRepo makes a repository with two branches, an annotated tag, and a
// lightweight tag, with HEAD on main.
func refsRepo(t *testing.T) string {
	t.Helper()
	src := t.TempDir()
	git(t, src, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(src, "f"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, src, "add", "f")
	git(t, src, "commit", "-q", "-m", "one")
	git(t, src, "tag", "-a", "v1", "-m", "release v1")
	git(t, src, "tag", "light")
	git(t, src, "branch", "dev")
	return src
}

// TestReadRefs checks branches, both kinds of tags, and a symbolic HEAD are
// read as git reports them, and a detached HEAD becomes a HEAD ref.
func TestReadRefs(t *testing.T) {
	src := refsRepo(t)
	refs, err := readRefs(filepath.Join(src, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	want := git(t, src, "show-ref", "--heads", "--tags", "--dereference")
	got := strings.TrimSpace(strings.TrimPrefix(string(refs.Marshal()), "@refs/heads/main HEAD\n"))
	if got != want {
		t.Fatalf("refs\n%s\nwant\n%s", got, want)
	}
	if refs.Head != "refs/heads/main" {
		t.Fatalf("HEAD = %q", refs.Head)
	}
	tagSHA, _ := refs.Lookup("refs/tags/v1")
	if tagSHA != git(t, src, "rev-parse", "v1") || tagSHA == git(t, src, "rev-parse", "v1^{commit}") {
		t.Fatal("annotated tag must point at the tag object, not its commit")
	}

	git(t, src, "checkout", "-q", "--detach", "HEAD")
	refs, err = readRefs(filepath.Join(src, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	if sha, ok := refs.Lookup("HEAD"); refs.Head != "" || !ok || sha != git(t, src, "rev-parse", "HEAD") {
		t.Fatalf("detached HEAD read as head=%q HEAD ref %q", refs.Head, sha)
	}
}

// TestDefaultRepoName checks directory names are mapped to a valid label.
func TestDefaultRepoName(t *testing.T) {
	cases := map[string]string{
		"cachemoney":            "cachemoney",
		"My_Project.git":        "my-project-git",
		"--weird  name--":       "weird-name",
		strings.Repeat("a", 80): strings.Repeat("a", 63),
	}
	for dir, want := range cases {
		p := filepath.Join(t.TempDir(), dir)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		git(t, p, "init", "-q")
		got := defaultRepoName(p, filepath.Join(p, ".git"))
		if got != want {
			t.Fatalf("defaultRepoName(%q) = %q, want %q", dir, got, want)
		}
		if !gitdns.ValidRepoName(got) {
			t.Fatalf("%q is not a valid repo name", got)
		}
	}
}

// TestServeGitPublishesAndRefreshesRefs starts serve-git in process, reads
// the refs over DNS, then changes the repository (new commit, new branch,
// deleted branch, new tag) and refreshes: the new refs and their objects are
// served, the deleted branch is gone, and only new objects are read.
func TestServeGitPublishesAndRefreshesRefs(t *testing.T) {
	for _, tr := range []string{"txt", "aaaa"} {
		t.Run(tr, func(t *testing.T) {
			src := refsRepo(t)
			g, err := startGitServer([]string{"-repo", src, "-name", "demo", "-addr", "127.0.0.1:0", "-refresh", "0", "-tr", tr})
			if err != nil {
				t.Fatal(err)
			}
			defer g.srv.Shutdown()
			trv, _ := parseTransport(tr)
			res := dnszone.NewResolver("127.0.0.1:"+strconv.Itoa(g.srv.Port()), dnszone.Zone("example.com"), 2*time.Second)

			refs, err := gitdns.FetchRefs(res, "demo", trv)
			if err != nil {
				t.Fatal(err)
			}
			if string(refs.Marshal()) != string(g.refs.Marshal()) || len(refs.Refs) != 4 {
				t.Fatalf("served refs:\n%s", refs.Marshal())
			}
			// Every ref's objects are served, annotated tag included.
			var roots []string
			for _, r := range refs.Refs {
				roots = append(roots, r.SHA)
			}
			objs, err := gitdns.FetchAll(res.WithObjectSuffix("g"), roots, trv, nil)
			if err != nil {
				t.Fatalf("fetch ref objects: %v", err)
			}
			if objs[mustLookup(t, refs, "refs/tags/v1")].Kind != gitobj.Tag {
				t.Fatal("v1 is not served as a tag object")
			}

			// The refs record is short-lived; the objects are not.
			q := new(dns.Msg)
			qtype := dns.TypeTXT
			if trv == objectstore.AAAA {
				qtype = dns.TypeAAAA
			}
			q.SetQuestion(gitdns.RefsName("demo", "example.com"), qtype)
			resp, _, err := (&dns.Client{Net: "tcp"}).Exchange(q, "127.0.0.1:"+strconv.Itoa(g.srv.Port()))
			if err != nil || len(resp.Answer) == 0 || resp.Answer[0].Header().Ttl != gitdns.RefTTL {
				t.Fatalf("refs record TTL: %v %v", resp, err)
			}
			q.SetQuestion(dns.Fqdn(roots[0]+".g.example.com"), qtype)
			resp, _, err = (&dns.Client{Net: "tcp"}).Exchange(q, "127.0.0.1:"+strconv.Itoa(g.srv.Port()))
			if err != nil || len(resp.Answer) == 0 || resp.Answer[0].Header().Ttl != dnszone.DefaultTTL {
				t.Fatalf("object record TTL: %v %v", resp, err)
			}

			if changed, err := g.refresh(); err != nil || changed {
				t.Fatalf("refresh with no changes: changed=%v err=%v", changed, err)
			}

			if err := os.WriteFile(filepath.Join(src, "f"), []byte("two\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			git(t, src, "commit", "-q", "-am", "two")
			git(t, src, "branch", "-D", "dev")
			git(t, src, "checkout", "-q", "-b", "feature")
			git(t, src, "tag", "-a", "v2", "-m", "release v2")
			before := objectCount(g)
			if changed, err := g.refresh(); err != nil || !changed {
				t.Fatalf("refresh after changes: changed=%v err=%v", changed, err)
			}
			// New commit, its tree, its blob, and the v2 tag object.
			if added := objectCount(g) - before; added != 4 {
				t.Fatalf("refresh published %d new git objects, want 4", added)
			}

			refs, err = gitdns.FetchRefs(res, "demo", trv)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := refs.Lookup("refs/heads/dev"); ok {
				t.Fatal("deleted branch still served")
			}
			newHead := git(t, src, "rev-parse", "HEAD")
			if sha := mustLookup(t, refs, "refs/heads/feature"); sha != newHead || refs.Head != "refs/heads/feature" {
				t.Fatalf("feature=%s head=%s, want %s", sha, refs.Head, newHead)
			}
			if _, err := gitdns.Fetch(res.WithObjectSuffix("g"), newHead, trv); err != nil {
				t.Fatalf("new commit not served: %v", err)
			}
		})
	}
}

// TestServeGitNameserverIP checks -ns-ip gives the nameserver's name an
// address, and is refused for a host this server is not asked about.
func TestServeGitNameserverIP(t *testing.T) {
	args := []string{"-repo", refsRepo(t), "-name", "demo", "-addr", "127.0.0.1:0", "-refresh", "0", "-ns-ip", "192.0.2.1", "-ns-ip", "2001:db8::1"}
	g, err := startGitServer(args)
	if err != nil {
		t.Fatal(err)
	}
	defer g.srv.Shutdown()
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion("ns.example.com.", qtype)
		resp, err := dns.Exchange(q, "127.0.0.1:"+strconv.Itoa(g.srv.Port()))
		if err != nil || len(resp.Answer) != 1 {
			t.Fatalf("%s: %v, %v", dns.TypeToString[qtype], resp, err)
		}
	}
	if _, err := startGitServer(append(args, "-ns", "dns1.provider.net")); err == nil || !strings.Contains(err.Error(), "outside example.com") {
		t.Fatalf("-ns-ip for a host outside the zone: %v", err)
	}
}

func mustLookup(t *testing.T, refs *gitdns.RefList, name string) string {
	t.Helper()
	sha, ok := refs.Lookup(name)
	if !ok {
		t.Fatalf("ref %s missing from\n%s", name, refs.Marshal())
	}
	return sha
}

// objectCount counts git-object records (<sha>.g) the server holds.
func objectCount(g *gitServer) int {
	n := 0
	for _, sha := range strings.Fields(gitOutputMust(g.gitDir)) {
		if g.srv.Has(dns.Fqdn(sha+".g.example.com"), g.cfg.transport) {
			n++
		}
	}
	return n
}

// gitOutputMust lists every object id in the repository.
func gitOutputMust(gitDir string) string {
	out, err := gitOutput("--git-dir", gitDir, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)")
	if err != nil {
		panic(err)
	}
	return out
}

// TestServeGitRefusesEnclosingRepo checks that -repo must name a repository
// itself. Git searches upward, so a directory without a .git used to publish
// whichever repository contained it.
func TestServeGitRefusesEnclosingRepo(t *testing.T) {
	outer := refsRepo(t)
	sub := filepath.Join(outer, "site")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	g, err := startGitServer([]string{"-repo", sub, "-name", "site", "-addr", "127.0.0.1:0", "-refresh", "0"})
	if err == nil {
		g.srv.Shutdown()
		t.Fatal("served the enclosing repository")
	}
	if !strings.Contains(err.Error(), "not the root of a git repository") {
		t.Fatalf("err = %v", err)
	}
}

// TestServeGitIgnoresGitDirEnv checks that git's own environment variables
// cannot redirect serve-git away from -repo.
func TestServeGitIgnoresGitDirEnv(t *testing.T) {
	src, other := refsRepo(t), refsRepo(t)
	git(t, other, "commit", "-q", "--allow-empty", "-m", "private")
	want := git(t, src, "rev-parse", "HEAD")
	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	t.Setenv("GIT_OBJECT_DIRECTORY", filepath.Join(other, ".git", "objects"))

	g, err := startGitServer([]string{"-repo", src, "-name", "demo", "-addr", "127.0.0.1:0", "-refresh", "0"})
	if err != nil {
		t.Fatal(err)
	}
	defer g.srv.Shutdown()
	if got := mustLookup(t, g.refs, "refs/heads/main"); got != want {
		t.Fatalf("main = %s, want %s from -repo", got, want)
	}
}

// TestServeGitRefreshKeepsRepo removes a nested repository's .git while it is
// being served, as a redeploy does. The refresh must fail and keep the refs
// already served, not fall back to the repository around it.
func TestServeGitRefreshKeepsRepo(t *testing.T) {
	outer := refsRepo(t)
	site := filepath.Join(outer, "site")
	if err := os.Mkdir(site, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, site, "init", "-q", "-b", "main")
	git(t, site, "commit", "-q", "--allow-empty", "-m", "site")
	g, err := startGitServer([]string{"-repo", site, "-name", "site", "-addr", "127.0.0.1:0", "-refresh", "0"})
	if err != nil {
		t.Fatal(err)
	}
	defer g.srv.Shutdown()
	served := string(g.refs.Marshal())

	gitDir, away := filepath.Join(site, ".git"), filepath.Join(site, "away")
	if err := os.Rename(gitDir, away); err != nil {
		t.Fatal(err)
	}
	if changed, err := g.refresh(); err == nil || changed {
		t.Fatalf("refresh without .git: changed=%v err=%v", changed, err)
	}
	if got := string(g.refs.Marshal()); got != served {
		t.Fatalf("now serving\n%s\nwant\n%s", got, served)
	}

	if err := os.Rename(away, gitDir); err != nil {
		t.Fatal(err)
	}
	git(t, site, "tag", "back")
	if changed, err := g.refresh(); err != nil || !changed {
		t.Fatalf("refresh after .git returned: changed=%v err=%v", changed, err)
	}
	mustLookup(t, g.refs, "refs/tags/back")
}

// TestServeGitRepoForms checks the other layouts -repo accepts: a bare
// repository, a linked worktree (whose .git is a file), and a symlink.
func TestServeGitRepoForms(t *testing.T) {
	src := refsRepo(t)
	dir := t.TempDir()
	want := git(t, src, "rev-parse", "refs/heads/main")
	git(t, dir, "clone", "-q", "--bare", src, "bare.git")
	git(t, src, "worktree", "add", "-q", filepath.Join(dir, "wt"), "dev")
	if err := os.Symlink(src, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, repo := range []string{"bare.git", "wt", "link"} {
		t.Run(repo, func(t *testing.T) {
			g, err := startGitServer([]string{"-repo", filepath.Join(dir, repo), "-name", "demo", "-addr", "127.0.0.1:0", "-refresh", "0"})
			if err != nil {
				t.Fatal(err)
			}
			defer g.srv.Shutdown()
			if got := mustLookup(t, g.refs, "refs/heads/main"); got != want {
				t.Fatalf("main = %s, want %s", got, want)
			}
		})
	}
}

// TestServeGitNamesBareRepo checks a repository without a working tree gets a
// default name, without the ".git" that bare repositories end in.
func TestServeGitNamesBareRepo(t *testing.T) {
	src := refsRepo(t)
	dir := t.TempDir()
	git(t, dir, "clone", "-q", "--bare", src, "demo.git")
	git(t, dir, "clone", "-q", "--bare", src, "plain")
	git(t, dir, "clone", "-q", src, "work")
	for repo, want := range map[string]string{"demo.git": "demo", "plain": "plain", "work/.git": "work"} {
		t.Run(repo, func(t *testing.T) {
			g, err := startGitServer([]string{"-repo", filepath.Join(dir, repo), "-addr", "127.0.0.1:0", "-refresh", "0"})
			if err != nil {
				t.Fatal(err)
			}
			defer g.srv.Shutdown()
			if g.cfg.name != want {
				t.Fatalf("name = %q, want %q", g.cfg.name, want)
			}
		})
	}
}

// TestServeGitIgnoresReplaceRefs serves a repository with a `git replace`
// entry. Git then returns the replacement's bytes for the original id, which
// failed the hash check and stopped the server.
func TestServeGitIgnoresReplaceRefs(t *testing.T) {
	src := refsRepo(t)
	git(t, src, "commit", "-q", "--allow-empty", "-m", "two")
	git(t, src, "replace", "--graft", "HEAD")
	g, err := startGitServer([]string{"-repo", src, "-name", "demo", "-addr", "127.0.0.1:0", "-refresh", "0"})
	if err != nil {
		t.Fatal(err)
	}
	defer g.srv.Shutdown()
	res := dnszone.NewResolver("127.0.0.1:"+strconv.Itoa(g.srv.Port()), dnszone.Zone("example.com"), 2*time.Second).WithObjectSuffix("g")
	head := git(t, src, "rev-parse", "HEAD")
	objs, err := gitdns.Fetch(res, head, objectstore.TXT)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(objs[head].Parents); n != 1 {
		t.Fatalf("served commit has %d parents, want the original's 1", n)
	}
}

// TestReadRefsUnlistedHead points HEAD at a ref that is neither a branch nor a
// tag. Git advertises the commit, so it is listed the way a detached HEAD is.
func TestReadRefsUnlistedHead(t *testing.T) {
	src := refsRepo(t)
	git(t, src, "commit", "-q", "--allow-empty", "-m", "two")
	git(t, src, "update-ref", "refs/custom/x", "HEAD")
	git(t, src, "symbolic-ref", "HEAD", "refs/custom/x")
	refs, err := readRefs(filepath.Join(src, ".git"))
	if err != nil {
		t.Fatal(err)
	}
	if got := mustLookup(t, refs, "HEAD"); got != git(t, src, "rev-parse", "refs/custom/x") || refs.Head != "" {
		t.Fatalf("HEAD = %s (symbolic %q)", got, refs.Head)
	}

	// A HEAD that names a branch with no commits yet is still left out.
	git(t, src, "symbolic-ref", "HEAD", "refs/heads/unborn")
	if refs, err = readRefs(filepath.Join(src, ".git")); err != nil {
		t.Fatal(err)
	}
	if _, ok := refs.Lookup("HEAD"); ok || refs.Head != "" {
		t.Fatalf("unborn HEAD listed:\n%s", refs.Marshal())
	}
}
