package store

import (
	"errors"
	"os"
	"syscall"
)

// Lock makes sure only one server uses a data folder. The file is opened
// without sharing, so a second open fails until this process ends.
func Lock(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, errors.New("another server is using this data folder")
	}
	return os.NewFile(uintptr(h), path), nil
}
