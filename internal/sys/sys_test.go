package sys

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRealDryRunRecordsWithoutActing(t *testing.T) {
	r := &Real{DryRun: true}
	p := filepath.Join(t.TempDir(), "x", "f")
	if _, err := r.Run(context.Background(), Cmd{Name: "false"}); err != nil {
		t.Fatalf("dry-run must not exec: %v", err)
	}
	if err := r.WriteFile(p, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("dry-run wrote a file")
	}
	got := r.Actions()
	if len(got) != 2 || got[0].Kind != "exec" || got[1].Kind != "write" {
		t.Fatalf("actions = %+v", got)
	}
}

func TestRealReadOnlyRunsInDryRun(t *testing.T) {
	r := &Real{DryRun: true}
	out, err := r.Run(context.Background(), Cmd{Name: "echo", Args: []string{"hi"}, ReadOnly: true})
	if err != nil || strings.TrimSpace(string(out)) != "hi" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if len(r.Actions()) != 0 {
		t.Fatal("read-only command was recorded as a mutation")
	}
}

func TestRealWriteRemove(t *testing.T) {
	r := &Real{}
	p := filepath.Join(t.TempDir(), "d", "f")
	if err := r.WriteFile(p, []byte("a"), 0o640); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("stat %v %v", st, err)
	}
	if err := r.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove(p); err != nil {
		t.Fatalf("removing a missing file must be fine: %v", err)
	}
}

func TestRealRunErrorCarriesOutput(t *testing.T) {
	r := &Real{}
	_, err := r.Run(context.Background(), Cmd{Name: "sh", Args: []string{"-c", "echo boom >&2; exit 3"}})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
}

func TestFake(t *testing.T) {
	f := &Fake{Out: map[string]string{"nft list": "ok"}}
	out, _ := f.Run(context.Background(), Cmd{Name: "nft", Args: []string{"list"}})
	if string(out) != "ok" || f.Ran()[0] != "nft list" {
		t.Fatalf("out=%q ran=%v", out, f.Ran())
	}
	_ = f.WriteFile("/a", []byte("x"), 0o600)
	_ = f.Remove("/a")
	if len(f.Files) != 0 {
		t.Fatal("remove failed")
	}
}
