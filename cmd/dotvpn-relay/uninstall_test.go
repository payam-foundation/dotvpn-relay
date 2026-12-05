package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/payam-foundation/dotvpn-relay/internal/sys"
	"github.com/payam-foundation/dotvpn-relay/internal/tune"
)

func installedFake(name string) *sys.Fake {
	p := tune.PathsFor(name)
	return &sys.Fake{Files: map[string][]byte{
		"/etc/systemd/system/" + name + ".service":             []byte("u"),
		"/etc/systemd/system/" + name + ".service.d/tune.conf": []byte("d"),
		"/usr/local/bin/" + name:                               []byte("b"),
		"/usr/local/bin/" + name + ".prev":                     []byte("b"),
		"/etc/" + name + "/config.yaml":                        []byte("c"),
		"/etc/" + name + "/firewall.ports":                     []byte("443/tcp\n53/udp\n"),
		p.State:                                                []byte(`{"sysctl":{"net.core.somaxconn":{"want":"4096","prev":"128"}},"nofile":"1048576"}`),
		p.Sysctl:                                               []byte("x"), p.DropIn: []byte("x"),
	}}
}

func TestUninstallPlanAndRun(t *testing.T) {
	name := "dotvpn-relay"
	f := installedFake(name)
	steps := uninstallPlan(f, name)
	var plan []string
	for _, s := range steps {
		plan = append(plan, s.Desc)
	}
	joined := strings.Join(plan, "\n")
	for _, want := range []string{"nft table inet dotvpn_relay", "revert recorded tuning", "close firewall port 443/tcp", "close firewall port 53/udp", "dvrelay", "user and group"} {
		if !strings.Contains(joined, want) {
			t.Errorf("plan lacks %q:\n%s", want, joined)
		}
	}
	var out bytes.Buffer
	if err := execPlan(context.Background(), &out, steps); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(f.Files) != 0 {
		t.Fatalf("files left behind: %v", f.Files)
	}
	ran := strings.Join(f.Ran(), "\n")
	for _, want := range []string{"sysctl -q -w net.core.somaxconn=128", "systemctl disable --now dotvpn-relay.service", "userdel dotvpn-relay", "ufw delete allow 443/tcp"} {
		if !strings.Contains(ran, want) {
			t.Errorf("did not run %q:\n%s", want, ran)
		}
	}
}

func TestUninstallLowkeyKeepsNoProjectName(t *testing.T) {
	f := installedFake("zq7")
	var out bytes.Buffer
	steps := uninstallPlan(f, "zq7")
	if err := execPlan(context.Background(), &out, steps); err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		if strings.Contains(s.Desc, "dvrelay") || strings.Contains(s.Desc, "dotvpn") {
			t.Errorf("lowkey plan names the project: %q", s.Desc)
		}
	}
	for _, c := range f.Ran() {
		if strings.Contains(c, "dotvpn") {
			t.Errorf("lowkey uninstall ran %q", c)
		}
	}
}

func TestUninstallFinishesAfterFailure(t *testing.T) {
	f := installedFake("zq7")
	f.Err = map[string]error{"userdel zq7": context.DeadlineExceeded}
	var out bytes.Buffer
	if err := execPlan(context.Background(), &out, uninstallPlan(f, "zq7")); err != nil {
		t.Fatalf("best-effort failure must not fail the uninstall: %v", err)
	}
	if len(f.Files) != 0 {
		t.Fatal("later steps must still run")
	}
}

func TestConfirm(t *testing.T) {
	var w bytes.Buffer
	if !confirm(strings.NewReader("dotvpn-relay\n"), &w, "dotvpn-relay") {
		t.Fatal("exact name should confirm")
	}
	if confirm(strings.NewReader("yes\n"), &w, "dotvpn-relay") {
		t.Fatal("a bare yes must not confirm")
	}
}
