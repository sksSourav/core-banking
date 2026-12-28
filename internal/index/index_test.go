package index

import (
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	. "corebank/internal/format"
	"corebank/internal/store"
)

func TestIndex(t *testing.T) {
	dir := t.TempDir()
	x, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(3, 4))
	all := map[ID]Row{}
	var end store.Cursor
	seen := map[*file]bool{}
	for part := range 100 {
		var rows []Row
		for i := range 1 + r.IntN(200) {
			// Most numbers follow the time; a few finish long after they were made.
			ms := int64(1_000_000_000 + part*1000 + i - r.IntN(50)*r.IntN(2)*1000)
			w := Row{NewID(ms), Short{byte(i), byte(part)}, end.Offset + int64(i)}
			rows = append(rows, w)
			all[w.ID] = w
		}
		end = store.Cursor{Offset: end.Offset + 1000, Seq: end.Seq + 1, UTCms: int64(part), Hash: Hash{byte(part)}}
		if err := x.Add(rows, end); err != nil {
			t.Fatal(err)
		}
		for _, f := range *x.files.Load() {
			seen[f] = true
		}
	}
	for _, f := range *x.files.Load() {
		delete(seen, f)
	}
	for f := range seen { // Windows cannot delete a file that is still open
		if _, err := f.f.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatal("a joined file was left open:", err)
		}
	}
	if names, _ := filepath.Glob(filepath.Join(dir, "*")); len(names) != x.Files() || len(seen) == 0 {
		t.Fatal("old index files are left on disk", len(names), x.Files())
	}
	check := func(x *Index) {
		t.Helper()
		if x.End() != end || x.Files() > 20 {
			t.Fatal("cover", x.End(), x.Files())
		}
		for id, w := range all {
			if g, ok, err := x.Find(id); !ok || err != nil || g != w {
				t.Fatal("a number is missing", ok, err)
			}
		}
		for range 1000 {
			if _, ok, _ := x.Find(NewID(1_000_000_000 + r.Int64N(100_000))); ok {
				t.Fatal("found a number that does not exist")
			}
		}
	}
	check(x)
	x.Close()
	// A crash can leave a half file behind, or parts of a joined file.
	os.WriteFile(filepath.Join(dir, "000-111.index.new"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "000-111.index"), []byte("x"), 0o600)
	if x, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	check(x)
	x.Close()
	// Without its first file nothing fits, so everything is built again.
	names, _ := filepath.Glob(filepath.Join(dir, "*.index"))
	os.Remove(names[0])
	x, _ = Open(dir)
	if x.Files() != 0 || x.End() != (store.Cursor{}) {
		t.Fatal("an index with a hole was used")
	}
}
