// Package logs writes and reads the four standard logs: kernel, os, database
// and application (application and interface together).
//
// Every line is one JSON object with the same nine fields. Each line holds the
// hash of the line before it. A line never holds names, account numbers,
// balances, keys, narration or any text typed by a user.
package logs

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Level string

const (
	Info     Level = "info"
	Warning  Level = "warning"
	Error    Level = "error"
	Critical Level = "critical"
)

// Names are the four logs and the letter of their codes.
var Names = map[string]byte{"kernel": 'K', "os": 'O', "database": 'D', "application": 'A'}

// Order is the order in which the logs are shown.
var Order = []string{"kernel", "os", "database", "application"}

// Line is one log line.
type Line struct {
	T      int64          `json:"t"`
	Log    string         `json:"log"`
	Server string         `json:"server"`
	Level  Level          `json:"level"`
	Code   string         `json:"code"`
	Tx     *string        `json:"tx"`
	Data   map[string]any `json:"data"`
	Prev   string         `json:"prev"`
	Hash   string         `json:"hash"`
}

// body gives the line without its hash, keys sorted, no spaces.
func (l *Line) body() []byte {
	b, _ := json.Marshal(map[string]any{"t": l.T, "log": l.Log, "server": l.Server, "level": l.Level,
		"code": l.Code, "tx": l.Tx, "data": l.Data, "prev": l.Prev})
	return b
}

// Writer adds lines to one log file.
type Writer struct {
	mu     sync.Mutex
	f      *os.File
	name   string
	server string
	prev   string
	Now    func() int64
}

var zeros = strings.Repeat("0", 64)

// Open opens dir/<name>.log and continues its chain.
func Open(dir, name, server string) (*Writer, error) {
	if Names[name] == 0 {
		return nil, fmt.Errorf("there are only four logs: %s", strings.Join(Order, ", "))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name+".log")
	w := &Writer{name: name, server: server, prev: zeros, Now: func() int64 { return time.Now().UnixMilli() }}
	good := int64(0)
	if old, err := os.Open(path); err == nil {
		r := bufio.NewReader(old)
		for {
			b, err := r.ReadBytes('\n')
			if err != nil {
				break // the last line has no end: a crash cut it off
			}
			good += int64(len(b))
			var l Line
			if json.Unmarshal(b, &l) == nil && len(l.Hash) == 64 {
				w.prev = l.Hash
			}
		}
		old.Close()
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Truncate(good); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(good, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	w.f = f
	return w, nil
}

// Write adds a line. data must hold only numbers, true/false and fixed words.
func (w *Writer) Write(level Level, code, tx string, data map[string]any) {
	if w != nil {
		w.WriteAt(w.Now(), level, code, tx, data)
	}
}

// WriteAt is Write with the time of the original event.
func (w *Writer) WriteAt(t int64, level Level, code, tx string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	l := Line{T: t, Log: w.name, Server: w.server, Level: level, Code: code, Data: data, Prev: w.prev}
	if tx != "" {
		l.Tx = &tx
	}
	b := l.body()
	h := sha256.Sum256(b)
	l.Hash = hex.EncodeToString(h[:])
	line := append(b[:len(b)-1], `,"hash":"`+l.Hash+"\"}\n"...)
	if _, err := w.f.Write(line); err != nil {
		fmt.Fprintln(os.Stderr, "cannot write the", w.name, "log:", err)
		return
	}
	w.prev = l.Hash
}

func (w *Writer) Close() error {
	if w == nil {
		return nil
	}
	return w.f.Close()
}

// Finding is something the scanner wants a person, or an AI tool, to look at.
// It always points to a line that can be checked.
type Finding struct {
	Log     string `json:"log"`
	Line    int    `json:"line"`
	Level   Level  `json:"level"`
	Code    string `json:"code"`
	Meaning string `json:"meaning"`
	Tx      string `json:"tx,omitempty"`
	Count   int    `json:"count"` // how often this code appears in this log
}

// Report is the result of scanning a folder with the four logs.
type Report struct {
	Lines    map[string]int `json:"lines"`
	Missing  []string       `json:"missing"`
	Broken   []Finding      `json:"broken_chain"`
	Findings []Finding      `json:"findings"`
}

// Scan checks the chain of each log and lists every code above "info" once,
// with its first line. It is a fixed program: the same logs give the same answer.
func Scan(dir string) (*Report, error) {
	rep := &Report{Lines: map[string]int{}, Missing: []string{}, Broken: []Finding{}, Findings: []Finding{}}
	for _, name := range Order {
		f, err := os.Open(filepath.Join(dir, name+".log"))
		if errors.Is(err, os.ErrNotExist) {
			rep.Missing = append(rep.Missing, name)
			continue
		}
		if err != nil {
			return nil, err
		}
		scanOne(rep, name, f)
		f.Close()
	}
	return rep, nil
}

func scanOne(rep *Report, name string, r io.Reader) {
	prev, n, first := zeros, 0, map[string]int{}
	s := bufio.NewScanner(r)
	s.Buffer(nil, 1<<20)
	broken := func(why string) {
		rep.Broken = append(rep.Broken, Finding{Log: name, Line: n, Level: Critical, Meaning: why, Count: 1})
	}
	for s.Scan() {
		n++
		var l Line
		d := json.NewDecoder(bytes.NewReader(s.Bytes()))
		d.UseNumber()
		if d.Decode(&l) != nil {
			broken("the line is not valid")
			continue
		}
		h := sha256.Sum256(l.body())
		if hex.EncodeToString(h[:]) != l.Hash {
			broken("the line was changed")
		}
		if l.Prev != prev {
			broken("a line before this one was removed, changed or reordered")
		}
		prev = l.Hash
		meaning, known := Codes[l.Code]
		if !known || l.Log != name || l.Code[0] != Names[name] {
			broken("the code does not belong in this log")
			continue
		}
		if l.Level == Info {
			continue
		}
		if i, seen := first[l.Code]; seen {
			rep.Findings[i].Count++
			continue
		}
		first[l.Code] = len(rep.Findings)
		x := Finding{Log: name, Line: n, Level: l.Level, Code: l.Code, Meaning: meaning, Count: 1}
		if l.Tx != nil {
			x.Tx = *l.Tx
		}
		rep.Findings = append(rep.Findings, x)
	}
	if s.Err() != nil {
		n++
		broken("the line is too long")
	}
	rep.Lines[name] = n
}

// ImportJournal reads the output of "journalctl -o json" and writes it as the
// kernel or os log. Free text can hold names, so only a fixed code is kept.
func ImportJournal(r io.Reader, w *Writer) (int, error) {
	s := bufio.NewScanner(r)
	s.Buffer(nil, 16<<20)
	n := 0
	for s.Scan() {
		var j map[string]any
		if json.Unmarshal(s.Bytes(), &j) != nil {
			return n, fmt.Errorf("line %d is not journalctl JSON", n+1)
		}
		text, _ := j["MESSAGE"].(string)
		var us, pri int64
		fmt.Sscan(fmt.Sprint(j["__REALTIME_TIMESTAMP"]), &us)
		pri = 6
		fmt.Sscan(fmt.Sprint(j["PRIORITY"]), &pri)
		level, code := classify(w.name, strings.ToLower(text), pri)
		w.WriteAt(us/1000, level, code, "", map[string]any{"priority": pri})
		n++
	}
	return n, s.Err()
}

type rule struct {
	code  string
	level Level
	words []string
}

var rules = map[string][]rule{
	"kernel": {
		{"K1003", Critical, []string{"i/o error", "ext4-fs error", "xfs error", "remounting filesystem read-only"}},
		{"K1007", Critical, []string{"out of memory", "oom-kill"}},
		{"K1002", Error, []string{"memory error", "machine check", "hardware error", "edac"}},
		{"K1005", Warning, []string{"temperature above threshold", "thermal throttling"}},
		{"K1004", Error, []string{"link is down", "nic link down"}},
		{"K1001", Warning, []string{"blocked for more than"}},
		{"K1008", Error, []string{"segfault", "general protection"}},
		{"K1006", Info, []string{"linux version"}},
	},
	"os": {
		{"O1001", Error, []string{"failed with result", "failed to start", "scheduled restart job"}},
		{"O1004", Warning, []string{"failed password", "authentication failure", "invalid user"}},
		{"O1003", Info, []string{"accepted password", "accepted publickey", "session opened"}},
		{"O1002", Critical, []string{"time jumped", "clock change detected", "clock is not synchronized"}},
	},
}

func classify(log, text string, priority int64) (Level, string) {
	for _, r := range rules[log] {
		for _, w := range r.words {
			if strings.Contains(text, w) {
				return r.level, r.code
			}
		}
	}
	letter := string(Names[log])
	switch {
	case priority <= 2:
		return Critical, letter + "1009"
	case priority == 3:
		return Error, letter + "1009"
	case priority == 4:
		return Warning, letter + "1009"
	}
	return Info, letter + "1000"
}
