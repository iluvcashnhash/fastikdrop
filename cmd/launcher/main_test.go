//go:build darwin || linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if path := os.Getenv("FASTIKDROP_LAUNCHER_TEST_OUTPUT"); path != "" {
		b, err := json.Marshal(os.Args[1:])
		if err != nil || os.WriteFile(path, b, 0600) != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestLauncherStartsSiblingAndPreservesArguments(t *testing.T) {
	dir := filepath.Join(t.TempDir(), `Приложение "quoted" with spaces`)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(testBinary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "FastikDrop-engine"), b, 0700); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "args.json")
	t.Setenv("FASTIKDROP_LAUNCHER_TEST_OUTPUT", output)
	args := []string{"--dir", `Фото "quoted"; $(unwanted-command)`, "--name", "Два слова"}
	if err := startEngine(filepath.Join(dir, "FastikDrop"), args); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, err = os.ReadFile(output)
		if err == nil {
			var got []string
			if json.Unmarshal(b, &got) == nil {
				want := []string{"--desktop", "--dir", `Фото "quoted"; $(unwanted-command)`, "--name", "Два слова"}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("child arguments changed: %q", got)
				}
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("launched child did not receive the arguments")
}

func TestLauncherReportsMissingEngine(t *testing.T) {
	if err := startEngine(filepath.Join(t.TempDir(), "FastikDrop"), nil); err == nil {
		t.Fatal("missing engine was reported as a successful launch")
	}
}
