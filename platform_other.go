//go:build !windows

package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// lockDirectory holds a nonblocking OS lock for the receiver's lifetime. The
// filename must remain in place after release so competing opens use one inode.
func lockDirectory(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "receiver.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open receiver lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("receiver directory is already in use or cannot be locked: %w", err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}, nil
}

func openBrowser(address string) error {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("invalid browser URL")
	}
	return openDesktopTarget(address)
}

func openFolder(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("folder does not exist")
	}
	return openDesktopTarget(absolute)
}

func defaultPaths() (dataDir, saveDir string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return "", "", err
	}
	return filepath.Join(config, "FastikDrop"), filepath.Join(home, "Downloads", "FastikDrop"), nil
}

// A hard link publishes verified bytes atomically and fails if dest exists.
// Staging must be on the destination volume. Remove only the private staging
// name after the exclusive publication succeeds.
func publishNoReplace(part, dest string) error {
	if err := os.Link(part, dest); err != nil {
		return err
	}
	if err := os.Remove(part); err != nil {
		return fmt.Errorf("file published but staging cleanup failed: %w", err)
	}
	return nil
}
