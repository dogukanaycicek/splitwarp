package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestApplyResolvers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "resolver")

	// Creates the directory and one file per domain.
	if err := applyResolvers(dir, []string{"discord.com", "discord.gg"}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"discord.com", "discord.gg"} {
		data, err := os.ReadFile(filepath.Join(dir, d))
		if err != nil || string(data) != resolverContent() {
			t.Fatalf("%s: %q, %v", d, data, err)
		}
	}
	if plan, _ := planResolvers(dir, []string{"discord.com", "discord.gg"}); !plan.empty() {
		t.Fatalf("not in sync after apply: %+v", plan)
	}

	// Someone else's file is never touched, ours are removed when no longer listed.
	foreign := filepath.Join(dir, "corp.example")
	if err := os.WriteFile(foreign, []byte("nameserver 10.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	plan, _ := planResolvers(dir, []string{"discord.com", "corp.example"})
	want := resolverPlan{write: nil, remove: []string{"discord.gg"}, foreign: []string{"corp.example"}}
	if !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan = %+v, want %+v", plan, want)
	}
	if err := applyResolvers(dir, nil); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "corp.example" {
		t.Fatalf("left behind: %v", entries)
	}
}

func TestApplyResolversRejectsBadNames(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"../etc/passwd", "localhost", "a/b.com", "-x.com", ""} {
		if err := applyResolvers(dir, []string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
