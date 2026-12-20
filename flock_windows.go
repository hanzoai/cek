//go:build windows

package cek

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// flock takes an exclusive lock beside the database via LockFileEx, so two
// processes cannot convert the same file at once. The lock file is its own path
// and is never the database, so a lost lock cannot damage anything.
func flock(path string) (func(), error) {
	lockPath := path + lockSuffix
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("cek: make room for the lock beside %q: %w", path, err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cek: open the lock beside %q: %w", path, err)
	}
	h := windows.Handle(f.Fd())
	var ol windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("cek: take the lock beside %q: %w", path, err)
	}
	return func() {
		var unlockOl windows.Overlapped
		_ = windows.UnlockFileEx(h, 0, 1, 0, &unlockOl)
		_ = f.Close()
	}, nil
}
