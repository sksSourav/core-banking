// Package customers is layer 2: it knows who owns which account. The core does
// not know that, and this layer sees no payments.
//
// It keeps three SQLite files, so that a person can be forgotten:
//
//	customers.sqlite  the customer ledger; customer IDs are random numbers
//	people.sqlite     names and contacts, encrypted
//	keys.sqlite       the key for each person's data
package customers

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	. "corebank/internal/format"

	_ "modernc.org/sqlite" // SQLite in plain Go
)

//go:embed schema.sql
var schema string

// The people and key files.
const (
	peopleSchema = `CREATE TABLE IF NOT EXISTS profile (customer_id BLOB PRIMARY KEY, sealed BLOB NOT NULL) STRICT`
	keysSchema   = `CREATE TABLE IF NOT EXISTS profile_key (customer_id BLOB PRIMARY KEY, key BLOB NOT NULL) STRICT`
)

type files struct{ ledger, people, keys *sql.DB }

func open(path, schema string) (*sql.DB, error) {
	q := url.Values{"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(FULL)", "foreign_keys(ON)", "secure_delete(ON)"},
		"_txlock": {"immediate"}}
	u := url.URL{Scheme: "file", Opaque: (&url.URL{Path: filepath.ToSlash(path)}).EscapedPath(), RawQuery: q.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite has one writer anyway, and this layer is not on the fast path
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return db, os.Chmod(path, 0o600)
}

func openFiles(dir string) (f files, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return f, err
	}
	if f.ledger, err = open(LedgerPath(dir), schema); err != nil {
		return f, err
	}
	if f.people, err = open(filepath.Join(dir, "people.sqlite"), peopleSchema); err != nil {
		f.close()
		return f, err
	}
	if f.keys, err = open(filepath.Join(dir, "keys.sqlite"), keysSchema); err != nil {
		f.close()
	}
	return f, err
}

func (f *files) close() {
	for _, db := range []*sql.DB{f.ledger, f.people, f.keys} {
		if db != nil {
			db.Close()
		}
	}
}

// LedgerPath is the file with the customer ledger.
func LedgerPath(dir string) string { return filepath.Join(dir, "customers.sqlite") }

// --- Names and contacts ---

// Profile is what a person tells about themselves. It is never in a ledger.
type Profile struct {
	Name    string `json:"name"`
	Contact string `json:"contact,omitempty"`
}

func (f *files) seal(id ID, p Profile) error {
	key, nonce := make([]byte, 32), make([]byte, 12)
	rand.Read(key)
	rand.Read(nonce)
	text, err := json.Marshal(p)
	if err != nil {
		return err
	}
	g, err := gcm(key)
	if err != nil {
		return err
	}
	if _, err := f.keys.Exec(`INSERT OR REPLACE INTO profile_key VALUES (?, ?)`, id[:], key); err != nil {
		return err
	}
	_, err = f.people.Exec(`INSERT OR REPLACE INTO profile VALUES (?, ?)`, id[:], g.Seal(nonce, nonce, text, id[:]))
	return err
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// profile gives an empty profile when there is none any more.
func (f *files) profile(id ID) (p Profile, err error) {
	var key, sealed []byte
	err = f.keys.QueryRow(`SELECT key FROM profile_key WHERE customer_id = ?`, id[:]).Scan(&key)
	if err == nil {
		err = f.people.QueryRow(`SELECT sealed FROM profile WHERE customer_id = ?`, id[:]).Scan(&sealed)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	g, err := gcm(key)
	if err != nil || len(sealed) < 12 {
		return p, errors.New("a profile is damaged")
	}
	text, err := g.Open(nil, sealed[:12], sealed[12:], id[:])
	if err != nil {
		return p, errors.New("a profile is damaged")
	}
	return p, json.Unmarshal(text, &p)
}

// forget deletes the key and the data. The files are cleaned too: SQLite writes
// zeros over deleted rows, and the write-ahead file is emptied.
func (f *files) forget(id ID) error {
	for _, x := range []struct {
		db  *sql.DB
		del string
	}{{f.keys, `DELETE FROM profile_key WHERE customer_id = ?`}, {f.people, `DELETE FROM profile WHERE customer_id = ?`},
		{f.ledger, `DELETE FROM invitation WHERE actor_id = ?`}} { // the last one also cleans the person's key out of the file
		if _, err := x.db.Exec(x.del, id[:]); err != nil {
			return err
		}
		var busy, a, b int
		if err := x.db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &a, &b); err != nil {
			return err
		}
		if busy != 0 {
			return errors.New("the deleted data is still in a file; try again")
		}
	}
	return nil
}

// --- The customer ledger ---

// Line is one line of the customer ledger.
type Line struct {
	Position  int64     `json:"position"`
	Account   AccountNo `json:"account"`
	Customer  ID        `json:"customer"`
	UTCms     int64     `json:"utc_ms"`
	Code      uint32    `json:"code"`
	Narration Hash      `json:"narration"`
	Previous  Hash      `json:"previous"`
}

// Hash chains the lines.
func (l *Line) Hash() Hash {
	b := []byte("CBCL1")
	u64 := binary.BigEndian.AppendUint64
	b = u64(b, uint64(l.Position))
	b = append(b, l.Account.String()...)
	b = append(b, l.Customer[:]...)
	b = u64(b, uint64(l.UTCms))
	b = binary.BigEndian.AppendUint32(b, l.Code)
	b = append(b, l.Narration[:]...)
	b = append(b, l.Previous[:]...)
	return sha256.Sum256(b)
}

// detailHash and markHash mix in the secret random number, so nobody can guess
// a customer by trying.
func detailHash(salt []byte, detail string) Hash {
	return sha256.Sum256(append(append([]byte("CBCD1"), salt...), detail...))
}

func markHash(salt []byte, line Hash) Hash {
	return sha256.Sum256(append(append([]byte("CBCM1"), salt...), line[:]...))
}
