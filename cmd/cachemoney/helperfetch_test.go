package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// dnsClient runs git against a serve-git process through git-remote-dns.
type dnsClient struct {
	t    *testing.T
	port int
	env  []string
}

// newDNSClient builds both binaries, serves src as dns://demo, and returns a
// client for it.
func newDNSClient(t *testing.T, src string) *dnsClient {
	t.Helper()
	bin := t.TempDir()
	cm := buildInto(t, ".", bin, "cachemoney")
	buildInto(t, "../git-remote-dns", bin, "git-remote-dns")
	port := startServeGitProcess(t, cm, "-repo", src, "-name", "demo", "-addr", "127.0.0.1:0", "-refresh", "200ms")
	return &dnsClient{t: t, port: port, env: append(os.Environ(),
		"GIT_REMOTE_DNS_ZONE=example.com",
		"GIT_REMOTE_DNS_SERVER=127.0.0.1:"+strconv.Itoa(port),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)}
}

// git runs a git command in dir and returns its output and error.
func (c *dnsClient) git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = c.env
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// mustGit is git, failing the test on error.
func (c *dnsClient) mustGit(dir string, args ...string) string {
	c.t.Helper()
	out, err := c.git(dir, args...)
	if err != nil {
		c.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// TestPullRecoversFromPartialInstall puts a commit and its tree, but not the
// tree's contents, into a clone, as an interrupted `git unpack-objects` left
// them. The helper took the commit's presence as proof of everything below
// it, so no later pull could succeed.
func TestPullRecoversFromPartialInstall(t *testing.T) {
	src := refsRepo(t)
	c := newDNSClient(t, src)
	parent := t.TempDir()
	c.mustGit(parent, "clone", "-q", "dns://demo", "clone")
	dest := filepath.Join(parent, "clone")

	if err := os.Mkdir(filepath.Join(src, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "dir", "new"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, src, "add", "-A")
	git(t, src, "commit", "-q", "-m", "two")
	head := git(t, src, "rev-parse", "HEAD")
	for _, rev := range []string{"HEAD", "HEAD^{tree}"} {
		sha := git(t, src, "rev-parse", rev)
		b, err := os.ReadFile(filepath.Join(src, ".git", "objects", sha[:2], sha[2:]))
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(dest, ".git", "objects", sha[:2])
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sha[2:]), b, 0o444); err != nil {
			t.Fatal(err)
		}
	}

	waitForRef(t, c.port, "txt", "refs/heads/main", head)
	c.mustGit(dest, "pull", "-q", "--ff-only")
	if got := git(t, dest, "rev-parse", "HEAD"); got != head {
		t.Fatalf("HEAD = %s, want %s", got, head)
	}
	git(t, dest, "fsck", "--full", "--no-dangling")
}

// TestPartialCloneStartsHelperOnce clones with --filter. Asking git about a
// missing object in a partial clone made git fetch it through a second helper,
// which asked again, without end. The wrapper caps the chain at 5 helpers.
func TestPartialCloneStartsHelperOnce(t *testing.T) {
	src := refsRepo(t)
	c := newDNSClient(t, src)
	dir := t.TempDir()
	count := filepath.Join(dir, "count")
	real, err := exec.Command("sh", "-c", c.env[len(c.env)-1]+" command -v git-remote-dns").Output()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := fmt.Sprintf("#!/bin/sh\necho x >>'%s'\n[ $(wc -l <'%s') -gt 5 ] && exit 1\nexec '%s' \"$@\"\n", count, count, strings.TrimSpace(string(real)))
	if err := os.WriteFile(filepath.Join(dir, "git-remote-dns"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	c.env = append(c.env, "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, cloneErr := c.git(dir, "clone", "-q", "--filter=blob:none", "dns://demo", "clone")
	started, err := os.ReadFile(count)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(started), "x"); n != 1 || cloneErr != nil {
		t.Fatalf("clone started %d helpers, want 1 (err %v)\n%s", n, cloneErr, out)
	}
	git(t, filepath.Join(dir, "clone"), "fsck", "--full", "--no-dangling")
}

// TestCloneWithSHA256Default clones with git configured to create SHA-256
// repositories, which the helper's temporary repository must not be.
func TestCloneWithSHA256Default(t *testing.T) {
	src := refsRepo(t)
	c := newDNSClient(t, src)
	// The helper drops GIT_* variables for its temporary repository, so the
	// setting has to come from the user's config file.
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[init]\n\tdefaultObjectFormat = sha256\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.env = append(c.env, "HOME="+home, "XDG_CONFIG_HOME="+home)
	parent := t.TempDir()
	c.mustGit(parent, "clone", "-q", "dns://demo", "clone")
	if a, b := git(t, src, "rev-parse", "HEAD"), git(t, filepath.Join(parent, "clone"), "rev-parse", "HEAD"); a != b {
		t.Fatalf("HEAD = %s, want %s", b, a)
	}
}

// TestCloneHonorsFsckObjects serves a tree with a ".git" entry, which git
// refuses from any transport when fetch.fsckObjects, or else
// transfer.fsckObjects, is true.
func TestCloneHonorsFsckObjects(t *testing.T) {
	src := refsRepo(t)
	raw := []byte("100644 .git\x00")
	blob := git(t, src, "rev-parse", "HEAD:f")
	for i := 0; i < len(blob); i += 2 {
		b, err := strconv.ParseUint(blob[i:i+2], 16, 8)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, byte(b))
	}
	file := filepath.Join(t.TempDir(), "tree")
	if err := os.WriteFile(file, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	tree := git(t, src, "hash-object", "-t", "tree", "-w", "--literally", file)
	git(t, src, "update-ref", "refs/heads/bad", git(t, src, "commit-tree", "-m", "bad", tree))
	c := newDNSClient(t, src)

	cases := []struct {
		name   string
		config []string
		refuse bool
	}{
		{"unset", nil, false},
		{"transfer", []string{"-c", "transfer.fsckObjects=true"}, true},
		{"fetch", []string{"-c", "fetch.fsckObjects=true"}, true},
		{"fetch overrides transfer", []string{"-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=false"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := c.git(t.TempDir(), append(tc.config, "clone", "-q", "--no-checkout", "dns://demo", "clone")...)
			if !tc.refuse && err != nil {
				t.Fatalf("clone: %v\n%s", err, out)
			}
			if tc.refuse && (err == nil || !strings.Contains(out, "hasDotgit")) {
				t.Fatalf("clone accepted a tree with a .git entry: err=%v\n%s", err, out)
			}
		})
	}
}

// TestCloneWithReference checks that objects borrowed from a --reference
// repository are not downloaded again.
func TestCloneWithReference(t *testing.T) {
	src := refsRepo(t)
	c := newDNSClient(t, src)
	c.env = append(c.env, "GIT_REMOTE_DNS_TRACE=1")
	parent := t.TempDir()
	out := c.mustGit(parent, "clone", "-q", "--reference", src, "dns://demo", "clone")
	if strings.Contains(out, ">> fetched") && !strings.Contains(out, ">> fetched 0 objects") {
		t.Fatalf("downloaded objects the reference repository has:\n%s", out)
	}
	git(t, filepath.Join(parent, "clone"), "fsck", "--full", "--no-dangling")
}

// TestUnsupportedOptionsWarn checks that flags the helper cannot honor are
// reported once, and that the full history still arrives. Git itself does not
// say when a helper ignores them.
func TestUnsupportedOptionsWarn(t *testing.T) {
	src := refsRepo(t)
	git(t, src, "commit", "-q", "--allow-empty", "-m", "two")
	c := newDNSClient(t, src)
	cases := map[string]struct {
		args []string
		warn string
	}{
		"plain":         {nil, ""},
		"depth":         {[]string{"--depth", "1"}, "--depth"},
		"shallow since": {[]string{"--shallow-since", "2019-01-01"}, "--shallow-since"},
		"filter":        {[]string{"--filter", "blob:none"}, "--filter"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			out := c.mustGit(dir, append(append([]string{"clone", "-q"}, tc.args...), "dns://demo", "clone")...)
			if tc.warn == "" && out != "" {
				t.Fatalf("plain clone printed %q", out)
			}
			if tc.warn != "" && (strings.Count(out, "warning") != 1 || !strings.Contains(out, tc.warn+" is not supported")) {
				t.Fatalf("clone printed %q, want one warning about %s", out, tc.warn)
			}
			clone := filepath.Join(dir, "clone")
			if n := git(t, clone, "rev-list", "--count", "HEAD"); n != "2" {
				t.Fatalf("clone has %s commits, want 2", n)
			}
			if out := c.mustGit(clone, "fetch", "-q", "--depth", "1"); !strings.Contains(out, "--depth is not supported") {
				t.Fatalf("fetch --depth printed %q, want a warning", out)
			}
		})
	}
}

// TestCloneWithEmptyTree clones a commit with no files. Git answers for the
// empty tree whether it is stored or not, so the helper used to skip it and
// git fsck reported it missing.
func TestCloneWithEmptyTree(t *testing.T) {
	src := t.TempDir()
	git(t, src, "init", "-q", "-b", "main")
	git(t, src, "commit", "-q", "--allow-empty", "-m", "empty")
	c := newDNSClient(t, src)
	parent := t.TempDir()
	c.mustGit(parent, "clone", "-q", "dns://demo", "clone")
	git(t, filepath.Join(parent, "clone"), "fsck", "--full", "--no-dangling")
}
