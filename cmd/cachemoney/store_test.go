package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Crank-Git/cachemoney/pkg/dnszone"
	"github.com/Crank-Git/cachemoney/pkg/objectstore"
)

// putObject stores data with the put command and returns its id.
func putObject(t *testing.T, store string, data []byte) objectstore.ObjectID {
	t.Helper()
	in := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(in, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"put", "-store", store, in}); err != nil {
		t.Fatal(err)
	}
	m, _ := objectstore.Build(data)
	return m.ID()
}

// TestFailedPutLeavesStoreServable makes put fail partway through an object.
// The manifest used to be written first, so serve then refused the whole
// store over chunks that were never written.
func TestFailedPutLeavesStoreServable(t *testing.T) {
	store := t.TempDir()
	putObject(t, store, []byte("intact"))
	var data []byte
	for i := range 3 {
		data = append(data, bytes.Repeat([]byte{byte(i)}, objectstore.DefaultChunkSize)...)
	}
	m, _ := objectstore.Build(data)
	// A directory in the way of the second chunk.
	blocker := filepath.Join(store, "chunks", string(m.ChunkIDs[1]))
	if err := os.Mkdir(blocker, 0o755); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(in, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"put", "-store", store, in}); err == nil {
		t.Fatal("put succeeded with a chunk it could not write")
	}
	if err := dnszone.NewServer("example.com", 0).LoadStore(store, objectstore.TXT); err != nil {
		t.Fatalf("store does not load after a failed put: %v", err)
	}

	// Trying again repairs it, and no temporary files are left.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"put", "-store", store, in}); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]int{"manifests": 2, "chunks": 4} {
		entries, err := os.ReadDir(filepath.Join(store, dir))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != want {
			t.Fatalf("%d files in %s, want %d: %v", len(entries), dir, want, entries)
		}
	}
}

// TestPutReplacesFiles checks that put renames a complete file into place
// instead of truncating the one that is there, which a server may be loading.
func TestPutReplacesFiles(t *testing.T) {
	store := t.TempDir()
	id := putObject(t, store, []byte("same"))
	chunk := filepath.Join(store, "chunks", string(objectstore.ChunkID([]byte("same"))))
	for _, path := range []string{chunk, filepath.Join(store, "manifests", string(id)+".json")} {
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		putObject(t, store, []byte("same"))
		after, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if os.SameFile(before, after) {
			t.Fatalf("put rewrote %s in place", filepath.Base(path))
		}
	}
}

// TestGetVerifiesManifest puts another object's manifest under an id. Its
// chunks match it, so get used to print the wrong object and succeed.
func TestGetVerifiesManifest(t *testing.T) {
	store := t.TempDir()
	a, b := putObject(t, store, []byte("object a")), putObject(t, store, []byte("object b"))
	out := filepath.Join(t.TempDir(), "out")

	// An id is accepted in either case, as fetch accepts it.
	if err := run([]string{"get", "-store", store, "-out", out, strings.ToLower(string(a))}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != "object a" {
		t.Fatalf("got %q, %v", got, err)
	}

	raw, err := os.ReadFile(filepath.Join(store, "manifests", string(b)+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "manifests", string(a)+".json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	err = run([]string{"get", "-store", store, "-out", out, string(a)})
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("get returned another object under the id: err = %v", err)
	}
}
