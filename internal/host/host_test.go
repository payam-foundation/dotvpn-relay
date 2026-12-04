package host

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"
)

func fixture() fstest.MapFS {
	return fstest.MapFS{
		"proc/sys/kernel/osrelease":                 {Data: []byte("6.8.0-45-generic\n")},
		"proc/sys/net/ipv4/ip_forward":              {Data: []byte("1\n")},
		"proc/sys/net/ipv6/conf/all/forwarding":     {Data: []byte("0\n")},
		"proc/sys/net/netfilter/nf_conntrack_max":   {Data: []byte("262144\n")},
		"proc/sys/net/netfilter/nf_conntrack_count": {Data: []byte("1200\n")},
		"proc/sys/net/core/somaxconn":               {Data: []byte("4096\n")},
		"proc/sys/net/core/rmem_max":                {Data: []byte("212992\n")},
		"proc/self/status":                          {Data: []byte("Name:\tx\nCapEff:\t0000000000001000\n")},
		"proc/meminfo":                              {Data: []byte("MemTotal:        2048000 kB\nMemFree: 1 kB\n")},
		"proc/net/sockstat":                         {Data: []byte("sockets: used 100\nTCP: inuse 5 orphan 0 tw 321 alloc 9 mem 1\n")},
		"proc/1/cgroup":                             {Data: []byte("0::/init.scope\n")},
		"proc/net/route":                            {Data: []byte("Iface\tDestination\tGateway\neth0\t00000000\t0100000A\neth0\t0000000A\t00000000\n")},
		"sys/class/net/lo/speed":                    {Data: []byte("-1\n")},
		"sys/class/net/eth0/speed":                  {Data: []byte("10000\n")},
		"sys/class/net/eth0/queues/rx-0/rps_cpus":   {Data: []byte("0\n")},
		"sys/class/net/eth0/queues/rx-1/rps_cpus":   {Data: []byte("0\n")},
		"sys/class/net/eth1/queues/rx-0/rps_cpus":   {Data: []byte("f\n")},
		"sys/class/net/eth1/speed":                  {Data: []byte("-1\n")},
		"sys/class/net/eth1/queues/tx-0/xps_cpus":   {Data: []byte("0\n")},
	}
}

func run(known map[string]string) func(context.Context, string, ...string) ([]byte, error) {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		k := name
		for _, a := range args {
			k += " " + a
		}
		if v, ok := known[k]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("not found")
	}
}

func TestProbeFixture(t *testing.T) {
	f := Probe(context.Background(), Source{
		FS: fixture(), CPUs: 2,
		Nofile:     func() int64 { return 1024 },
		DiskFreeKB: func() int64 { return 9999 },
		Run: run(map[string]string{
			"nft --version": "nftables v1.0.9 (Old Doger)\n",
			"timedatectl show -p NTPSynchronized --value": "yes\n",
			"systemctl is-active ufw":                     "active\n",
			"systemctl is-active firewalld":               "inactive\n",
		}),
	})
	if !f.Linux || f.Kernel != "6.8.0-45-generic" || f.KernelMajor != 6 || f.KernelMinor != 8 {
		t.Fatalf("kernel: %+v", f)
	}
	if !f.KernelAtLeast(5, 4) || f.KernelAtLeast(6, 9) {
		t.Fatal("KernelAtLeast")
	}
	if f.Container || !f.NetAdmin || !f.Nft || !f.IPForward4 || f.IPForward6 || !f.ClockSynced {
		t.Fatalf("flags: %+v", f)
	}
	if f.ConntrackMax != 262144 || f.ConntrackCnt != 1200 || f.Somaxconn != 4096 || f.RmemMax != 212992 {
		t.Fatalf("numbers: %+v", f)
	}
	if f.TimeWait != 321 {
		t.Fatalf("timewait %d", f.TimeWait)
	}
	if f.WmemMax != -1 || f.TCPSynBacklog != -1 {
		t.Fatalf("absent files must be -1: %+v", f)
	}
	if f.MemKB != 2048000 || f.Nofile != 1024 || f.DiskFreeKB != 9999 || f.CPUs != 2 {
		t.Fatalf("resources: %+v", f)
	}
	if len(f.Firewalls) != 1 || f.Firewalls[0] != "ufw" {
		t.Fatalf("firewalls: %v", f.Firewalls)
	}
	if len(f.NICs) != 2 {
		t.Fatalf("nics: %+v", f.NICs)
	}
	e0, e1 := f.NICs[0], f.NICs[1]
	if e0.Name != "eth0" || !e0.Default || e0.SpeedMbps != 10000 || e0.RxQueues != 2 || e0.RPS {
		t.Fatalf("eth0: %+v", e0)
	}
	if e1.Name != "eth1" || e1.Default || e1.SpeedMbps != -1 || !e1.RPS {
		t.Fatalf("eth1: %+v", e1)
	}
	if n, ok := f.DefaultNIC(); !ok || n.Name != "eth0" {
		t.Fatalf("default nic: %+v", n)
	}
}

func TestProbeContainerAndNoLinux(t *testing.T) {
	m := fixture()
	m[".dockerenv"] = &fstest.MapFile{}
	m["proc/self/status"] = &fstest.MapFile{Data: []byte("CapEff:\t0000000000000000\n")}
	f := Probe(context.Background(), Source{FS: m})
	if !f.Container || f.NetAdmin || f.Nft {
		t.Fatalf("%+v", f)
	}
	g := Probe(context.Background(), Source{FS: fstest.MapFS{}})
	if g.Linux || g.Kernel != "" {
		t.Fatalf("non-linux: %+v", g)
	}
}

func TestParseKernel(t *testing.T) {
	for in, want := range map[string][2]int{
		"6.8.0-45-generic": {6, 8}, "5.15.0": {5, 15}, "4.19.1-rc2": {4, 19}, "6.1": {6, 1}, "x": {0, 0}, "": {0, 0},
	} {
		if a, b := parseKernel(in); a != want[0] || b != want[1] {
			t.Errorf("%q = %d.%d, want %v", in, a, b, want)
		}
	}
}

func TestContainerByCgroup(t *testing.T) {
	m := fixture()
	m["proc/1/cgroup"] = &fstest.MapFile{Data: []byte("0::/docker/abc\n")}
	if !Probe(context.Background(), Source{FS: m}).Container {
		t.Fatal("cgroup docker not detected")
	}
}

func TestListening(t *testing.T) {
	m := fstest.MapFS{
		"proc/net/tcp":  {Data: []byte("  sl  local_address rem_address   st\n   0: 00000000:01BB 00000000:0000 0A 0:0\n   1: 0100007F:2385 00000000:0000 01 0:0\n")},
		"proc/net/udp6": {Data: []byte("  sl  local_address rem_address   st\n   0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 0:0\n")},
	}
	s := Source{FS: m}
	for _, tc := range []struct {
		proto string
		port  int
		want  bool
	}{
		{"tcp", 443, true}, {"tcp", 9093, false}, {"udp", 53, true}, {"udp", 443, false}, {"tcp", 53, false},
	} {
		if got := s.Listening(tc.proto, tc.port); got != tc.want {
			t.Errorf("%s/%d = %v, want %v", tc.proto, tc.port, got, tc.want)
		}
	}
}
