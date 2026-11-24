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
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
)

// A container boot's guest starts with the kernel's resource limits: an
// open-file limit of 1024 soft and 4096 hard, among others. --ulimit raises or
// lowers one of them. hull writes the values into the boot initrd as
// /urunc-rlimits, and urunit sets them on PID 1 before it starts the exec agent
// and the application, so both inherit them. With no --ulimit the file is not
// written and the kernel's limits stand.

// rlimitNames maps the names --ulimit takes, Docker's, to the OCI rlimit types
// urunit reads. They are the Linux resources setrlimit(2) knows.
var rlimitNames = map[string]string{
	"as":         "RLIMIT_AS",
	"core":       "RLIMIT_CORE",
	"cpu":        "RLIMIT_CPU",
	"data":       "RLIMIT_DATA",
	"fsize":      "RLIMIT_FSIZE",
	"locks":      "RLIMIT_LOCKS",
	"memlock":    "RLIMIT_MEMLOCK",
	"msgqueue":   "RLIMIT_MSGQUEUE",
	"nice":       "RLIMIT_NICE",
	"nofile":     "RLIMIT_NOFILE",
	"nproc":      "RLIMIT_NPROC",
	"rss":        "RLIMIT_RSS",
	"rtprio":     "RLIMIT_RTPRIO",
	"rttime":     "RLIMIT_RTTIME",
	"sigpending": "RLIMIT_SIGPENDING",
	"stack":      "RLIMIT_STACK",
}

// nofileMax is the guest kernel's fs.nr_open, the ceiling of RLIMIT_NOFILE.
// The kernel refuses a higher limit, and urunit then logs the refusal and the
// guest keeps 1024/4096: refused here instead, so the run says so.
const nofileMax = 1 << 20

// rlimUnlimited is RLIM_INFINITY, spelled "unlimited" in /urunc-rlimits.
const rlimUnlimited = math.MaxUint64

type ulimit struct {
	name       string // the --ulimit name, e.g. nofile
	soft, hard uint64
}

// parseUlimits parses --ulimit values: NAME=SOFT[:HARD], where a value is a
// number, unlimited or -1 (Docker's unlimited), and a missing HARD is SOFT.
func parseUlimits(values []string) ([]ulimit, error) {
	var out []ulimit
	seen := map[string]bool{}
	for _, v := range values {
		name, limits, ok := strings.Cut(v, "=")
		if !ok || name == "" || limits == "" {
			return nil, fmt.Errorf("--ulimit %q: want NAME=SOFT[:HARD], e.g. nofile=65536:65536", v)
		}
		if _, known := rlimitNames[name]; !known {
			return nil, fmt.Errorf("--ulimit %q: unknown limit %q (one of %s)", v, name, strings.Join(ulimitNameList(), ", "))
		}
		if seen[name] {
			return nil, fmt.Errorf("--ulimit %q: %s is given more than once", v, name)
		}
		seen[name] = true
		softText, hardText, hasHard := strings.Cut(limits, ":")
		soft, err := parseRlimValue(softText)
		if err != nil {
			return nil, fmt.Errorf("--ulimit %q: soft limit: %w", v, err)
		}
		hard := soft
		if hasHard {
			if hard, err = parseRlimValue(hardText); err != nil {
				return nil, fmt.Errorf("--ulimit %q: hard limit: %w", v, err)
			}
		}
		if soft > hard {
			return nil, fmt.Errorf("--ulimit %q: the soft limit is above the hard one", v)
		}
		if name == "nofile" && hard > nofileMax {
			return nil, fmt.Errorf("--ulimit %q: nofile cannot exceed %d, the guest kernel's fs.nr_open", v, nofileMax)
		}
		out = append(out, ulimit{name: name, soft: soft, hard: hard})
	}
	return out, nil
}

func parseRlimValue(s string) (uint64, error) {
	if s == "unlimited" || s == "-1" {
		return rlimUnlimited, nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == rlimUnlimited {
		return 0, fmt.Errorf("%q is not a number or unlimited", s)
	}
	return n, nil
}

func ulimitNameList() []string {
	names := make([]string, 0, len(rlimitNames))
	for n := range rlimitNames {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// rlimitsFile renders /urunc-rlimits: one "<RLIMIT_NAME> <soft> <hard>" line
// per limit, in the order given.
func rlimitsFile(limits []ulimit) string {
	var b strings.Builder
	for _, l := range limits {
		fmt.Fprintf(&b, "%s %s %s\n", rlimitNames[l.name], rlimText(l.soft), rlimText(l.hard))
	}
	return b.String()
}

func rlimText(v uint64) string {
	if v == rlimUnlimited {
		return "unlimited"
	}
	return strconv.FormatUint(v, 10)
}

// initrdReadsRlimits reports whether a boot initrd's urunit knows
// /urunc-rlimits. An older one never opens the file, so --ulimit would have no
// effect; the name appears in the binary of every urunit that reads it.
func initrdReadsRlimits(initrd []byte) bool {
	return bytes.Contains(initrd, []byte("/urunc-rlimits"))
}

// checkInitrdRlimits refuses --ulimit with a boot initrd whose urunit predates
// /urunc-rlimits. Such a guest boots with the kernel's limits, and a warning
// would not say so: brig, like any caller that keeps hull's output only when a
// run fails, never shows it. Run it before the file is added to the initrd.
func checkInitrdRlimits(initrdPath string) error {
	data, err := os.ReadFile(initrdPath)
	if err != nil {
		return fmt.Errorf("--ulimit: read the boot initrd to check its urunit: %w", err)
	}
	if !initrdReadsRlimits(data) {
		return errors.New("--ulimit: this boot initrd's urunit predates /urunc-rlimits, so the guest would keep the kernel's limits; " +
			"boot with an initrd whose urunit reads /urunc-rlimits, or drop --ulimit")
	}
	return nil
}
