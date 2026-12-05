// Package sys is the one seam for privileged side effects: running commands
// and writing or removing files outside the relay's own state. Everything that
// changes the host (nft, sysctl, systemd, ufw) goes through a Runner, so it
// can be dry-run, recorded for uninstall, and replaced by Fake in tests.
package sys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/payam-foundation/dotvpn-wire/atomicfile"
)

// Cmd is one command. ReadOnly commands (nft list, systemctl is-active) still
// run in dry-run mode; everything else is only recorded.
type Cmd struct {
	Name     string
	Args     []string
	Stdin    string
	ReadOnly bool
}

// String renders the command for logs and plans.
func (c Cmd) String() string { return strings.Join(append([]string{c.Name}, c.Args...), " ") }

// Runner performs privileged actions.
type Runner interface {
	Run(ctx context.Context, c Cmd) ([]byte, error)
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm os.FileMode) error
	Remove(path string) error
	// RemoveAll deletes path and everything under it; a missing path is fine.
	RemoveAll(path string) error
}

// Action is one recorded side effect.
type Action struct {
	Kind   string // "exec", "write", "remove"
	Detail string
}

// Real runs commands on the host.
type Real struct {
	// DryRun records mutating actions without performing them.
	DryRun bool
	// Timeout bounds one command (default 15s).
	Timeout time.Duration

	mu      sync.Mutex
	actions []Action
}

// Actions returns what was done (or would be, in dry-run), oldest first.
func (r *Real) Actions() []Action {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Action(nil), r.actions...)
}

func (r *Real) record(kind, detail string) {
	r.mu.Lock()
	r.actions = append(r.actions, Action{kind, detail})
	r.mu.Unlock()
}

// Run executes c. A non-zero exit returns the combined output in the error.
func (r *Real) Run(ctx context.Context, c Cmd) ([]byte, error) {
	if !c.ReadOnly {
		r.record("exec", c.String())
		if r.DryRun {
			return nil, nil
		}
	}
	d := r.Timeout
	if d <= 0 {
		d = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Name, c.Args...) // #nosec G204 -- callers pass fixed binaries
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("%s: %w: %s", c.Name, err, strings.TrimSpace(out.String()))
	}
	return out.Bytes(), nil
}

// ReadFile reads path.
func (r *Real) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// WriteFile writes data atomically with perm.
func (r *Real) WriteFile(path string, data []byte, perm os.FileMode) error {
	r.record("write", path)
	if r.DryRun {
		return nil
	}
	if err := atomicfile.Write(path, data, 0o755); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}

// Remove deletes path; a missing file is not an error.
func (r *Real) Remove(path string) error {
	r.record("remove", path)
	if r.DryRun {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RemoveAll deletes path recursively; a missing path is not an error.
func (r *Real) RemoveAll(path string) error {
	r.record("remove", path)
	if r.DryRun {
		return nil
	}
	return os.RemoveAll(path)
}

// Fake is a Runner for tests: it records everything and answers commands from
// Out and Err, keyed by the command's String().
type Fake struct {
	Out map[string]string
	Err map[string]error

	mu    sync.Mutex
	Cmds  []Cmd
	Files map[string][]byte
}

// Run records c and returns the canned answer.
func (f *Fake) Run(_ context.Context, c Cmd) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Cmds = append(f.Cmds, c)
	k := c.String()
	return []byte(f.Out[k]), f.Err[k]
}

// ReadFile returns the in-memory file, or os.ErrNotExist.
func (f *Fake) ReadFile(path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.Files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}

// WriteFile stores data in memory.
func (f *Fake) WriteFile(path string, data []byte, _ os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Files == nil {
		f.Files = map[string][]byte{}
	}
	f.Files[path] = append([]byte(nil), data...)
	return nil
}

// Remove deletes path from memory.
func (f *Fake) Remove(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.Files, path)
	return nil
}

// RemoveAll deletes path and every in-memory file below it.
func (f *Fake) RemoveAll(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.Files {
		if k == path || strings.HasPrefix(k, strings.TrimSuffix(path, "/")+"/") {
			delete(f.Files, k)
		}
	}
	return nil
}

// Ran returns the executed commands as strings.
func (f *Fake) Ran() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.Cmds))
	for i, c := range f.Cmds {
		out[i] = c.String()
	}
	return out
}

// Calls returns a copy of the recorded commands, safe while other goroutines run.
func (f *Fake) Calls() []Cmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Cmd(nil), f.Cmds...)
}
