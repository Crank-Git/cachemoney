package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Crank-Git/cachemoney/pkg/dnszone"
	"github.com/Crank-Git/cachemoney/pkg/gitdns"
	"github.com/Crank-Git/cachemoney/pkg/objectstore"
)

// serveGit publishes a local git repository's branches, tags, and HEAD, with
// every object they reach, and serves them over DNS until interrupted, so the
// repository can be cloned with `git clone dns://<name>` (or by commit SHA)
// through git-remote-dns. The repository is re-read every -refresh interval
// and changed refs are republished.
func serveGit(args []string) error {
	g, err := startGitServer(args)
	if err != nil {
		return err
	}
	defer g.srv.Shutdown()
	port := g.srv.Port()
	head, _ := g.refs.Lookup(g.refs.Head)
	if g.refs.Head == "" {
		head, _ = g.refs.Lookup("HEAD")
	}
	fmt.Printf("cachemoney: serving %s as %s (%d refs, HEAD %s) for %s on %s (port %d), transport=%s\n", g.cfg.repo, g.cfg.name, len(g.refs.Refs), head, g.cfg.zone, g.cfg.addr, port, g.cfg.tr)
	fmt.Printf("cachemoney: clone with\n  GIT_REMOTE_DNS_ZONE=%s GIT_REMOTE_DNS_SERVER=127.0.0.1:%d GIT_REMOTE_DNS_TRANSPORT=%s git clone dns://%s\n", g.cfg.zone, port, g.cfg.tr, g.cfg.name)
	fmt.Println("cachemoney: press Ctrl-C to stop")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	var tick <-chan time.Time
	if g.cfg.refresh > 0 {
		t := time.NewTicker(g.cfg.refresh)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-sig:
			return nil
		case err := <-g.srv.Failed():
			return fmt.Errorf("serve-git: %w", err)
		case <-tick:
			changed, err := g.refresh()
			if err != nil {
				fmt.Fprintln(os.Stderr, "cachemoney: refresh:", err)
			} else if changed {
				fmt.Printf("cachemoney: refs updated (%d refs)\n", len(g.refs.Refs))
			}
		}
	}
}

// gitServeConfig is the parsed serve-git command line.
type gitServeConfig struct {
	repo, name, zone, addr, tr string
	ns                         nameserver
	refresh                    time.Duration
	transport                  objectstore.Transport
}

// gitServer is a running serve-git: the DNS server, the git directory it
// publishes, and the refs it last published.
type gitServer struct {
	cfg    gitServeConfig
	gitDir string
	srv    *dnszone.Server
	refs   *gitdns.RefList
}

// startGitServer parses the serve-git flags, publishes the repository's refs
// and objects into a new server, and starts it.
func startGitServer(args []string) (*gitServer, error) {
	var cfg gitServeConfig
	fs := flag.NewFlagSet("serve-git", flag.ContinueOnError)
	fs.StringVar(&cfg.repo, "repo", ".", "path to the git repository to serve")
	fs.StringVar(&cfg.name, "name", "", "repository name clients clone by (default: the repository directory name)")
	fs.StringVar(&cfg.zone, "zone", "example.com", "zone apex to serve")
	fs.StringVar(&cfg.addr, "addr", "127.0.0.1:5300", "listen address (host:port)")
	fs.StringVar(&cfg.tr, "tr", "txt", "transport: txt or aaaa")
	cfg.ns.addFlags(fs)
	fs.DurationVar(&cfg.refresh, "refresh", 30*time.Second, "how often to re-read the repository and republish changed refs (0 disables)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("serve-git: unexpected argument %q (use -repo to name the repository)", fs.Arg(0))
	}
	var err error
	if cfg.transport, err = parseTransport(cfg.tr); err != nil {
		return nil, err
	}
	gitDir, err := resolveGitDir(cfg.repo)
	if err != nil {
		return nil, err
	}
	if cfg.name == "" {
		cfg.name = defaultRepoName(cfg.repo, gitDir)
	}
	if !gitdns.ValidRepoName(cfg.name) {
		return nil, fmt.Errorf("serve-git: %q is not a valid repository name (one lowercase DNS label: a-z, 0-9, inner hyphens; not a 40-hex SHA)", cfg.name)
	}
	g := &gitServer{cfg: cfg, gitDir: gitDir, srv: dnszone.NewServer(dnszone.Zone(cfg.zone), 0)}
	if err := cfg.ns.apply(g.srv); err != nil {
		return nil, fmt.Errorf("serve-git: %w", err)
	}
	if _, err := g.refresh(); err != nil {
		return nil, err
	}
	if len(g.refs.Refs) == 0 {
		return nil, fmt.Errorf("serve-git: %s has no branches or tags to serve", cfg.repo)
	}
	if err := g.srv.Start(cfg.addr); err != nil {
		return nil, fmt.Errorf("serve-git: start: %w", err)
	}
	return g, nil
}

// refresh re-reads the repository's refs and, if they changed, publishes any
// new objects and then the new ref list. It reports whether the refs changed.
func (g *gitServer) refresh() (bool, error) {
	refs, err := readRefs(g.gitDir)
	if err != nil {
		return false, err
	}
	if g.refs != nil && bytes.Equal(refs.Marshal(), g.refs.Marshal()) {
		return false, nil
	}
	roots := make([]string, 0, len(refs.Refs))
	for _, r := range refs.Refs {
		roots = append(roots, r.SHA)
	}
	cf, err := openCatFile(g.gitDir)
	if err != nil {
		return false, err
	}
	pubErr := gitdns.PublishAll(g.srv, roots, cf.read, g.cfg.transport)
	if err := cf.Close(); pubErr == nil && err != nil {
		pubErr = fmt.Errorf("git cat-file: %w", err)
	}
	if pubErr != nil {
		return false, fmt.Errorf("serve-git: publish objects: %w", pubErr)
	}
	// Objects first, then the refs that point at them.
	if err := gitdns.PublishRefs(g.srv, g.cfg.name, refs, g.cfg.transport); err != nil {
		return false, fmt.Errorf("serve-git: publish refs: %w", err)
	}
	g.refs = refs
	return true, nil
}

// resolveGitDir returns the absolute git directory of the repository at repo.
// Git searches parent directories, so a repo without a .git of its own would
// otherwise select, and publish, whichever repository contains it.
func resolveGitDir(repo string) (string, error) {
	found, err := gitOutput("-C", repo, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", err
	}
	// An explicit --git-dir turns the search off: ".git" matches a working
	// tree's root and "." a bare repository.
	for _, own := range []string{".git", "."} {
		dir, err := gitOutput("-C", repo, "--git-dir", own, "rev-parse", "--absolute-git-dir")
		if err == nil && dir == found {
			return found, nil
		}
	}
	return "", fmt.Errorf("serve-git: %s is not the root of a git repository (it is inside %s)", repo, found)
}

// readRefs lists the branches and tags in gitDir and its HEAD: symbolic when
// it names one of them, otherwise (detached, or on some other ref) the commit
// it is at.
func readRefs(gitDir string) (*gitdns.RefList, error) {
	out, err := gitOutput("--git-dir", gitDir, "for-each-ref", "--format=%(objectname) %(refname) %(*objectname)", "refs/heads", "refs/tags")
	if err != nil {
		return nil, err
	}
	refs := &gitdns.RefList{}
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("serve-git: unexpected for-each-ref line %q", line)
		}
		ref := gitdns.Ref{Name: fields[1], SHA: fields[0]}
		if len(fields) > 2 { // an annotated tag
			ref.Peeled = fields[2]
		}
		refs.Refs = append(refs.Refs, ref)
	}
	target, _ := gitOutput("--git-dir", gitDir, "symbolic-ref", "-q", "HEAD") // fails when detached
	if _, ok := refs.Lookup(target); ok {
		refs.Head = target
	} else if sha, err := gitOutput("--git-dir", gitDir, "rev-parse", "--verify", "-q", "HEAD^{commit}"); err == nil {
		refs.Refs = append(refs.Refs, gitdns.Ref{Name: "HEAD", SHA: sha})
	}
	if err := refs.Validate(); err != nil {
		return nil, fmt.Errorf("serve-git: %w", err)
	}
	return refs, nil
}

// defaultRepoName derives a repository name from the repository's directory:
// lowercased, with runs of other characters turned into hyphens.
func defaultRepoName(repo, gitDir string) string {
	top, err := gitOutput("-C", repo, "rev-parse", "--show-toplevel")
	if err != nil {
		// No working tree: a bare repository, or a .git directory itself.
		top = strings.TrimSuffix(gitDir, ".git")
	}
	var b strings.Builder
	for _, c := range strings.ToLower(filepath.Base(top)) {
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
			b.WriteRune(c)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	name := strings.TrimRight(b.String(), "-")
	if len(name) > 63 {
		name = strings.TrimRight(name[:63], "-")
	}
	return name
}

// repoEnvVars are the environment variables that make git read a repository
// other than the one named on its command line.
var repoEnvVars = []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"}

// gitCommand prepares a git command that repoEnvVars cannot redirect and that
// reads objects as they are stored, whatever `git replace` says.
func gitCommand(args ...string) *exec.Cmd {
	cmd := exec.Command("git", args...)
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.Contains(repoEnvVars, name)
	})
	cmd.Env = append(cmd.Env, "GIT_NO_REPLACE_OBJECTS=1")
	return cmd
}

// gitOutput runs git and returns its trimmed stdout.
func gitOutput(args ...string) (string, error) {
	cmd := gitCommand(args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("serve-git: git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// catFile reads raw git objects, loose or packed, through one long-running
// `git cat-file --batch` process. It is not safe for concurrent use.
type catFile struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

// openCatFile starts `git cat-file --batch` on gitDir.
func openCatFile(gitDir string) (*catFile, error) {
	cmd := gitCommand("--git-dir", gitDir, "cat-file", "--batch")
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("serve-git: start git cat-file: %w", err)
	}
	return &catFile{cmd: cmd, in: in, out: bufio.NewReader(out)}, nil
}

// read returns the canonical raw bytes of object sha: "<type> <size>\x00"
// followed by its content, the form gitobj.ReadObject hashes.
func (c *catFile) read(sha string) ([]byte, error) {
	if !isHexSHA1(sha) {
		return nil, fmt.Errorf("invalid object id %q", sha)
	}
	if _, err := fmt.Fprintf(c.in, "%s\n", sha); err != nil {
		return nil, err
	}
	header, err := c.out.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("read cat-file header: %w", err)
	}
	fields := strings.Fields(header)
	if len(fields) == 2 && fields[1] == "missing" {
		return nil, fmt.Errorf("object %s missing from repository", sha)
	}
	if len(fields) != 3 || fields[0] != sha {
		return nil, fmt.Errorf("unexpected cat-file header %q", strings.TrimSpace(header))
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil || size < 0 {
		return nil, fmt.Errorf("bad size in cat-file header %q", strings.TrimSpace(header))
	}
	prefix := fmt.Sprintf("%s %d\x00", fields[1], size)
	raw := make([]byte, len(prefix)+size+1)
	copy(raw, prefix)
	if _, err := io.ReadFull(c.out, raw[len(prefix):]); err != nil {
		return nil, fmt.Errorf("read object %s: %w", sha, err)
	}
	if raw[len(raw)-1] != '\n' {
		return nil, errors.New("cat-file output not newline-terminated")
	}
	return raw[:len(raw)-1], nil
}

// Close ends the cat-file process.
func (c *catFile) Close() error {
	_ = c.in.Close()
	return c.cmd.Wait()
}

// isHexSHA1 reports whether s is a 40-character lowercase hex SHA-1.
func isHexSHA1(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
