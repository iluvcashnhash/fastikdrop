//go:build darwin || linux

// FastikDrop's small native app launcher exits after starting the receiver so a
// second Finder launch can reopen the existing dashboard through --desktop.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

func startEngine(launcherPath string, args []string) error {
	engine := filepath.Join(filepath.Dir(launcherPath), "FastikDrop-engine")
	engineArgs := append([]string{"--desktop"}, args...)
	cmd := exec.Command(engine, engineArgs...)
	// Nil standard streams attach to the null device. Starting a new session
	// keeps the receiver independent of the short-lived launch process.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func main() {
	path, err := os.Executable()
	if err == nil {
		err = startEngine(path, os.Args[1:])
	}
	if err == nil {
		return
	}
	// A constant diagnostic avoids putting paths, command-line arguments or
	// session capabilities into dialogs or launch-system logs.
	fmt.Fprintln(os.Stderr, "FastikDrop could not start its receiver.")
	if runtime.GOOS == "darwin" {
		const script = `display alert "FastikDrop" message "Не удалось запустить FastikDrop. Распакуйте приложение полностью и попробуйте открыть его снова." as critical buttons {"OK"} default button "OK"`
		_ = exec.Command("/usr/bin/osascript", "-e", script).Run()
	}
	os.Exit(1)
}
