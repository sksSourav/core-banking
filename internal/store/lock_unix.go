//go:build unix

package store

import (
	"errors"
	"os"
	"syscall"
)

// Lock makes sure only one server uses a data folder.
func Lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another server is using this data folder")
	}
	return f, nil
}
