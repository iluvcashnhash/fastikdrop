//go:build windows

package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// Lock one byte, even for an empty file, and keep its handle alive until release.
// Do not delete receiver.lock: replacing the pathname would split lock owners.
func lockDirectory(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "receiver.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open receiver lock: %w", err)
	}
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	lock := kernel32.NewProc("LockFileEx")
	unlock := kernel32.NewProc("UnlockFileEx")
	overlapped := new(syscall.Overlapped)
	const lockFailImmediately = 0x00000001
	const lockExclusive = 0x00000002
	result, _, callErr := lock.Call(f.Fd(), lockFailImmediately|lockExclusive, 0, 1, 0, uintptr(unsafe.Pointer(overlapped)))
	if result == 0 {
		_ = f.Close()
		return nil, fmt.Errorf("receiver directory is already in use or cannot be locked: %w", callErr)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_, _, _ = unlock.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(overlapped)))
			_ = f.Close()
		})
	}, nil
}

func openBrowser(address string) error {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("invalid browser URL")
	}
	// Direct argv avoids cmd.exe expansion of URL characters or the admin token.
	return startWindowsProcess("rundll32.exe", "url.dll,FileProtocolHandler", address)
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
	return startWindowsProcess("explorer.exe", absolute)
}

func startWindowsProcess(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func chooseFolder(current string) (string, error) {
	// The command is constant. No path, URL, or other user input is interpolated
	// into PowerShell code. EncodedCommand preserves Unicode and argument syntax.
	const script = `[Console]::OutputEncoding = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = 'Выберите папку для файлов FastikDrop'
$dialog.ShowNewFolderButton = $true
try {
  if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Write($dialog.SelectedPath)
  }
} finally { $dialog.Dispose() }
`
	units := utf16.Encode([]rune(script))
	encoded := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(encoded[i*2:], unit)
	}
	cmd := exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-STA", "-EncodedCommand", base64.StdEncoding.EncodeToString(encoded))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("open Windows folder chooser: %w", err)
	}
	return strings.TrimSpace(strings.TrimPrefix(string(output), "\ufeff")), nil
}

func defaultPaths() (dataDir, saveDir string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		local = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(local, "FastikDrop"), filepath.Join(home, "Downloads", "FastikDrop"), nil
}

var moveFileExW = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

// MOVEFILE_WRITE_THROUGH without REPLACE_EXISTING atomically publishes on the
// same volume and never overwrites a previously received file. The W API keeps
// Cyrillic and other Unicode filenames intact.
func publishNoReplace(part, dest string) error {
	from, err := syscall.UTF16PtrFromString(part)
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(dest)
	if err != nil {
		return err
	}
	const moveFileWriteThrough = 0x00000008
	result, _, callErr := moveFileExW.Call(uintptr(unsafe.Pointer(from)), uintptr(unsafe.Pointer(to)), moveFileWriteThrough)
	if result != 0 {
		return nil
	}
	if errors.Is(callErr, fs.ErrExist) {
		return fmt.Errorf("destination already exists: %w", fs.ErrExist)
	}
	if _, statErr := os.Lstat(dest); statErr == nil {
		return fmt.Errorf("destination already exists: %w", fs.ErrExist)
	}
	return &os.LinkError{Op: "MoveFileExW", Old: part, New: dest, Err: callErr}
}
