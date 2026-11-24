// Copyright (c) 2026, NOFire AI
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseUlimits(t *testing.T) {
	got, err := parseUlimits([]string{"nofile=65536:65536", "core=unlimited", "nproc=1024:-1", "stack=8388608"})
	if err != nil {
		t.Fatal(err)
	}
	want := "RLIMIT_NOFILE 65536 65536\n" +
		"RLIMIT_CORE unlimited unlimited\n" +
		"RLIMIT_NPROC 1024 unlimited\n" +
		"RLIMIT_STACK 8388608 8388608\n"
	if f := rlimitsFile(got); f != want {
		t.Errorf("rlimitsFile = %q, want %q", f, want)
	}
}

func TestParseUlimitsNone(t *testing.T) {
	got, err := parseUlimits(nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("parseUlimits(nil) = %v, %v; want nothing, so no /urunc-rlimits is written", got, err)
	}
	if f := rlimitsFile(got); f != "" {
		t.Errorf("rlimitsFile of no limits = %q, want empty", f)
	}
}

// Each of these must be refused at hull run, not turned into a line urunit
// would log and skip at boot, leaving the guest at the kernel's limits.
func TestParseUlimitsRefuses(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"nofile", "want NAME=SOFT[:HARD]"},
		{"=1024", "want NAME=SOFT[:HARD]"},
		{"nofile=", "want NAME=SOFT[:HARD]"},
		{"files=1024", "unknown limit"},
		{"NOFILE=1024", "unknown limit"},
		{"RLIMIT_NOFILE=1024", "unknown limit"},
		{"nofile=4096:1024", "soft limit is above the hard one"},
		{"nofile=unlimited:1024", "soft limit is above the hard one"},
		{"nofile=1k", "not a number"},
		{"nofile=1024:x", "hard limit"},
		{"nofile=-2", "not a number"},
		{"nofile=0x10", "not a number"},
		{"nofile=1024:2048:4096", "hard limit"},
		{"as=18446744073709551615", "not a number"},
		{"nofile=1048577", "fs.nr_open"},
		{"nofile=1024:unlimited", "fs.nr_open"},
	} {
		if _, err := parseUlimits([]string{tc.value}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseUlimits(%q) error = %v, want one containing %q", tc.value, err, tc.want)
		}
	}
	if _, err := parseUlimits([]string{"nofile=1024", "nofile=2048"}); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Errorf("a repeated limit: error = %v, want one naming the repeat", err)
	}
	if _, err := parseUlimits([]string{"nofile=1048576"}); err != nil {
		t.Errorf("nofile at fs.nr_open itself: %v", err)
	}
}

func TestInitrdReadsRlimits(t *testing.T) {
	if !initrdReadsRlimits([]byte("...\x00/urunc-rlimits\x00...")) {
		t.Error("an initrd whose urunit names /urunc-rlimits was not recognised")
	}
	if initrdReadsRlimits([]byte("...\x00/urunc-epoch\x00...")) {
		t.Error("an initrd without /urunc-rlimits was taken as reading it")
	}
}

func TestCheckInitrdRlimits(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	if err := checkInitrdRlimits(write("new", "...\x00/urunc-rlimits\x00...")); err != nil {
		t.Errorf("an initrd whose urunit reads /urunc-rlimits: %v", err)
	}
	err := checkInitrdRlimits(write("old", "...\x00/urunc-epoch\x00..."))
	if err == nil || !strings.Contains(err.Error(), "predates /urunc-rlimits") {
		t.Errorf("an initrd whose urunit predates /urunc-rlimits: error = %v, want a refusal naming the file", err)
	}
	if err := checkInitrdRlimits(filepath.Join(dir, "missing")); err == nil {
		t.Error("an initrd that cannot be read was accepted")
	}
}
