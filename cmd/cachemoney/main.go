// Command cachemoney is a local content-addressed store built on the objectstore
// package. It demonstrates the full put/resolve round-trip without a DNS layer:
// objects are addressed by their manifest hash and every chunk is verified on
// the way out.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/miekg/dns"

	"github.com/Crank-Git/cachemoney/pkg/dnszone"
	"github.com/Crank-Git/cachemoney/pkg/objectstore"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cachemoney:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: cachemoney <put|get|serve|serve-git|fetch> [flags]")
	}
	cmd, rest := args[0], args[1:]

	switch cmd {
	case "put":
		return put(rest)
	case "get":
		return get(rest)
	case "serve":
		return serve(rest)
	case "serve-git":
		return serveGit(rest)
	case "fetch":
		return fetch(rest)
	default:
		return fmt.Errorf("unknown command %q (want put, get, serve, serve-git, or fetch)", cmd)
	}
}

func storePaths(store string) (manifests, chunks string) {
	return filepath.Join(store, "manifests"), filepath.Join(store, "chunks")
}

// rejectExtraArgs returns an error if more than max arguments follow the
// flags. The flag package stops at the first argument that is not a flag, so
// without this check any flag after it would be silently ignored.
func rejectExtraArgs(fs *flag.FlagSet, max int) error {
	if fs.NArg() > max {
		return fmt.Errorf("%s: unexpected argument %q (flags go before other arguments)", fs.Name(), fs.Arg(max))
	}
	return nil
}

func put(args []string) error {
	fs := flag.NewFlagSet("put", flag.ExitOnError)
	store := fs.String("store", ".cachemoney", "store directory")
	out := fs.String("out", "", "write the object id here instead of stdout")
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("put: requires a file to store")
	}
	if err := rejectExtraArgs(fs, 1); err != nil {
		return err
	}
	path := fs.Arg(0)

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	m, chunks := objectstore.Build(data)

	mDir, cDir := storePaths(*store)
	if err := os.MkdirAll(mDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(cDir, 0o755); err != nil {
		return err
	}
	mj, err := json.Marshal(m)
	if err != nil {
		return err
	}
	// The manifest goes last: once it is there, every chunk it names is too.
	for i, id := range m.ChunkIDs {
		if err := replaceFile(filepath.Join(cDir, string(id)), chunks[i]); err != nil {
			return err
		}
	}
	if err := replaceFile(filepath.Join(mDir, string(m.ID())+".json"), mj); err != nil {
		return err
	}

	fmt.Printf("object  %s\n", m.ID())
	fmt.Printf("chunks  %d\n", m.ChunkCount)
	fmt.Printf("bytes   %d\n", m.TotalSize)
	fmt.Printf("store   %s\n", *store)
	if *out != "" {
		return os.WriteFile(*out, []byte(m.ID()), 0o644)
	}
	return nil
}

// replaceFile writes data under a temporary name and renames it to path, so
// path never holds part of it, even if put is interrupted.
func replaceFile(path string, data []byte) error {
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	err := os.WriteFile(tmp, data, 0o644)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func get(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	store := fs.String("store", ".cachemoney", "store directory")
	out := fs.String("out", "", "write reassembled bytes here (default stdout)")
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("get: requires an object id")
	}
	if err := rejectExtraArgs(fs, 1); err != nil {
		return err
	}
	id := objectstore.ObjectID(fs.Arg(0))

	mDir, cDir := storePaths(*store)
	// Ids are base32, which is accepted in either case.
	id = objectstore.ObjectID(strings.ToUpper(string(id)))
	raw, err := os.ReadFile(filepath.Join(mDir, string(id)+".json"))
	if err != nil {
		return fmt.Errorf("manifest %s: %w", id, err)
	}
	m, err := objectstore.VerifyManifest(id, raw)
	if err != nil {
		return err
	}

	chunks := make(map[objectstore.ObjectID][]byte, len(m.ChunkIDs))
	for _, cid := range m.ChunkIDs {
		b, err := os.ReadFile(filepath.Join(cDir, string(cid)))
		if err != nil {
			return fmt.Errorf("chunk %s: %w", cid, err)
		}
		chunks[cid] = b
	}
	got, err := objectstore.Reassemble(m, chunks)
	if err != nil {
		return err
	}

	if *out == "" {
		_, err = os.Stdout.Write(got)
		return err
	}
	return os.WriteFile(*out, got, 0o644)
}

// serve loads a local store into an authoritative DNS server and serves it
// until interrupted. It is the bridge between the on-disk store and the wire:
// objects written with `put` become resolvable over DNS here.
func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	store := fs.String("store", ".cachemoney", "local store directory to load")
	zone := fs.String("zone", "example.com", "zone apex to serve")
	addr := fs.String("addr", "127.0.0.1:5300", "listen address (host:port)")
	tr := fs.String("tr", "txt", "transport: txt or aaaa")
	var ns nameserver
	ns.addFlags(fs)
	fs.Parse(args)
	if err := rejectExtraArgs(fs, 0); err != nil {
		return err
	}

	srv := dnszone.NewServer(dnszone.Zone(*zone), 0)
	if err := ns.apply(srv); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	trv, err := parseTransport(*tr)
	if err != nil {
		return err
	}
	if err := srv.LoadStore(*store, trv); err != nil {
		return fmt.Errorf("serve: load %s: %w", *store, err)
	}
	if err := srv.Start(*addr); err != nil {
		return fmt.Errorf("serve: start: %w", err)
	}
	defer srv.Shutdown()
	fmt.Printf("cachemoney: serving %s on %s (port %d), transport=%s\n", *zone, *addr, srv.Port(), *tr)
	fmt.Println("cachemoney: press Ctrl-C to stop")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
		return nil
	case err := <-srv.Failed():
		return fmt.Errorf("serve: %w", err)
	}
}

// nameserver holds the flags that describe the zone's nameserver.
type nameserver struct {
	host string
	ips  []net.IP
}

// addFlags defines the nameserver flags on fs.
func (n *nameserver) addFlags(fs *flag.FlagSet) {
	fs.StringVar(&n.host, "ns", "", "nameserver host for the zone's NS and SOA records (default ns.<zone>)")
	fs.Func("ns-ip", "address of the nameserver host, for a host inside the zone (repeat for more than one)", func(s string) error {
		ip := net.ParseIP(s)
		if ip == nil {
			return errors.New("not an IP address")
		}
		n.ips = append(n.ips, ip)
		return nil
	})
}

// apply configures srv with the flags' values.
func (n *nameserver) apply(srv *dnszone.Server) error {
	host := n.host
	if host == "" {
		host = "ns." + srv.ZoneName()
	}
	if len(n.ips) > 0 && !dns.IsSubDomain(dns.Fqdn(srv.ZoneName()), dns.Fqdn(host)) {
		return fmt.Errorf("-ns-ip: %s is outside %s, so its address belongs in its own zone", host, srv.ZoneName())
	}
	srv.SetNameserver(host, n.ips...)
	return nil
}

// fetch resolves an object from a DNS server over the wire. Only the object id
// is needed; the manifest and every chunk are fetched and verified by the
// resolver.
func fetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	zone := fs.String("zone", "example.com", "zone apex to query")
	addr := fs.String("addr", "127.0.0.1:5300", "server address (host:port)")
	tr := fs.String("tr", "txt", "transport: txt or aaaa")
	out := fs.String("out", "", "write reassembled bytes here (default stdout)")
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("fetch: requires an object id")
	}
	if err := rejectExtraArgs(fs, 1); err != nil {
		return err
	}
	id := objectstore.ObjectID(fs.Arg(0))

	res := dnszone.NewResolver(*addr, dnszone.Zone(*zone), 0)
	trv, err := parseTransport(*tr)
	if err != nil {
		return err
	}
	got, err := res.FetchByID(id, trv)
	if err != nil {
		return err
	}

	if *out == "" {
		_, err = os.Stdout.Write(got)
		return err
	}
	return os.WriteFile(*out, got, 0o644)
}

// parseTransport maps a CLI flag value to an objectstore.Transport.
func parseTransport(s string) (objectstore.Transport, error) {
	switch strings.ToLower(s) {
	case "", "txt":
		return objectstore.TXT, nil
	case "aaaa":
		return objectstore.AAAA, nil
	default:
		return 0, fmt.Errorf("unknown transport %q (want txt or aaaa)", s)
	}
}
