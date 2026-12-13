package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDirectoryLockIsExclusiveAndReleases(t *testing.T) {
	dir := t.TempDir()
	release, err := lockDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(release)
	second, err := lockDirectory(dir)
	if err == nil {
		second()
		t.Fatal("second receiver acquired an already locked directory")
	}
	lockPath := filepath.Join(dir, "receiver.lock")
	before, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	release()
	release() // Cleanup can be called more than once without affecting other owners.
	after, err := os.Stat(lockPath)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("release removed or replaced lock inode", err)
	}
	reacquired, err := lockDirectory(dir)
	if err != nil {
		t.Fatalf("released lock was not available: %v", err)
	}
	defer reacquired()
	release() // A stale owner's release must not unlock the new owner.
	third, err := lockDirectory(dir)
	if err == nil {
		third()
		t.Fatal("stale release unlocked another receiver")
	}
}
