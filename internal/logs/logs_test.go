package logs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogs(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, "database", "s4")
	if err != nil {
		t.Fatal(err)
	}
	w.Write(Info, "D2007", "", map[string]any{"batches": 3})
	w.Write(Warning, "D2009", "ab", nil)
	w.Close()
	path := filepath.Join(dir, "database.log")
	// A crash leaves half a line; the chain goes on after it.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"code":"D20`)
	f.Close()
	w, _ = Open(dir, "database", "s4")
	w.Write(Warning, "D2009", "", nil)
	w.Close()

	k, _ := Open(dir, "kernel", "s4")
	in := `{"MESSAGE":"Out of memory: Killed process 77 (anna-app)","PRIORITY":"3","__REALTIME_TIMESTAMP":"1798329600000000"}
{"MESSAGE":"hello","PRIORITY":"6","__REALTIME_TIMESTAMP":"1798329600001000"}
`
	if n, err := ImportJournal(strings.NewReader(in), k); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	k.Close()
	kb, _ := os.ReadFile(filepath.Join(dir, "kernel.log"))
	if bytes.Contains(kb, []byte("anna")) {
		t.Fatal("free text reached the log")
	}

	r, err := Scan(dir)
	if err != nil || len(r.Broken) != 0 || len(r.Missing) != 2 || len(r.Findings) != 2 || r.Lines["database"] != 3 {
		t.Fatalf("%+v %v", r, err)
	}
	if r.Findings[0].Code != "K1007" || r.Findings[1].Count != 2 || r.Findings[1].Line != 2 || r.Findings[1].Tx != "ab" {
		t.Fatalf("%+v", r.Findings)
	}

	// The format as written in the book: keys sorted, no spaces, hash without the hash field.
	b, _ := os.ReadFile(path)
	line := strings.SplitN(string(b), "\n", 2)[0]
	var m map[string]any
	json.Unmarshal([]byte(line), &m)
	want := m["hash"]
	delete(m, "hash")
	c, _ := json.Marshal(m)
	if h := sha256.Sum256(c); hex.EncodeToString(h[:]) != want || len(m) != 8 {
		t.Fatal("line format differs from the book:", line)
	}

	for name, change := range map[string]func(string) string{
		"changed": func(s string) string { return strings.Replace(s, `"batches":3`, `"batches":4`, 1) },
		"removed": func(s string) string { return s[strings.Index(s, "\n")+1:] },
	} {
		os.WriteFile(path, []byte(change(string(b))), 0o600)
		if r, _ := Scan(dir); len(r.Broken) == 0 {
			t.Fatal(name, "line not noticed")
		}
	}
}
