package store

import "os"

// Lock only opens the file. In a web page there is one program and no other
// server that could use the same folder.
func Lock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
}
