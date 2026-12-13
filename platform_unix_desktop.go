//go:build !windows && !darwin

package main

import (
	"errors"
	"os/exec"
)

func openDesktopTarget(target string) error {
	cmd := exec.Command("xdg-open", target)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func chooseFolder(current string) (string, error) {
	return "", errors.New("native folder selection is available on Windows and macOS; enter the folder path instead")
}
