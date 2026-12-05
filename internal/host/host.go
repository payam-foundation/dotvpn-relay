// Package host is a read-only probe of the machine the relay runs on. It reads
// /proc and /sys through an injected fs.FS and asks a few read-only commands
// through an injected function, so tests use a fixture tree and never touch the
// real host. Unknown values are -1 (numbers) or false (flags) and never an error:
// a missing file means "not available here", which is itself a fact.
package host

import (
	"bufio"
	"bytes"
	"context"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Source is where Probe reads from.
type Source struct {
	// FS is rooted at "/" (use os.DirFS("/") on a real host).
	FS fs.FS
	// Run executes a read-only command and returns its stdout.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Nofile returns the soft RLIMIT_NOFILE, or -1.
	Nofile func() int64
	// DiskFreeKB returns free kilobytes on the root filesystem, or -1.
	DiskFreeKB func() int64
	// CPUs is the logical CPU count.
	CPUs int
}

// Real returns a Source for the running host.
func Real() Source {
	return Source{
		FS: os.DirFS("/"),
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, name, args...).Output() // #nosec G204 -- fixed read-only binaries
		},
		Nofile: func() int64 {
			var l syscall.Rlimit
			if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &l) != nil {
				return -1
			}
			return int64(l.Cur) // #nosec G115 -- rlimit fits int64
		},
		DiskFreeKB: func() int64 {
			var st syscall.Statfs_t
			if syscall.Statfs("/", &st) != nil {
				return -1
			}
			return int64(st.Bavail) * int64(st.Bsize) / 1024 // #nosec G115 -- sizes fit int64
		},
		CPUs: runtime.NumCPU(),
	}
}

// NIC is one network interface.
type NIC struct {
	Name      string
	SpeedMbps int  // -1 when the driver does not report one (most virtio NICs)
	RxQueues  int  // number of rx queues
	RPS       bool // rps_cpus is non-zero on every rx queue
	Default   bool // carries the default route
}

// Facts is everything the other packages decide on.
type Facts struct {
	Linux         bool
	Kernel        string
	KernelMajor   int
	KernelMinor   int
	Container     bool
	NetAdmin      bool // CAP_NET_ADMIN in the effective set
	Nft           bool
	NftVersion    string
	IPForward4    bool
	IPForward6    bool
	ConntrackMax  int64
	ConntrackCnt  int64
	TimeWait      int64 // TCP sockets in TIME_WAIT, -1 unknown
	Somaxconn     int64
	TCPSynBacklog int64
	NetdevBacklog int64
	RmemMax       int64
	WmemMax       int64
	Nofile        int64
	MemKB         int64
	DiskFreeKB    int64
	CPUs          int
	ClockSynced   bool
	Firewalls     []string // active conflicting managers: ufw, firewalld, docker
	NICs          []NIC
}

// DefaultNIC returns the interface that carries the default route.
func (f Facts) DefaultNIC() (NIC, bool) {
	for _, n := range f.NICs {
		if n.Default {
			return n, true
		}
	}
	return NIC{}, false
}

// KernelAtLeast reports whether the running kernel is major.minor or newer.
func (f Facts) KernelAtLeast(major, minor int) bool {
	return f.KernelMajor > major || (f.KernelMajor == major && f.KernelMinor >= minor)
}

// Probe gathers Facts. It never fails: what cannot be read stays unknown.
func Probe(ctx context.Context, s Source) Facts {
	f := Facts{
		Linux: s.exists("proc/sys/kernel/osrelease"), ConntrackMax: -1, ConntrackCnt: -1, TimeWait: -1,
		Somaxconn: -1, TCPSynBacklog: -1, NetdevBacklog: -1, RmemMax: -1, WmemMax: -1,
		Nofile: -1, MemKB: -1, DiskFreeKB: -1, CPUs: s.CPUs,
	}
	if s.Nofile != nil {
		f.Nofile = s.Nofile()
	}
	if s.DiskFreeKB != nil {
		f.DiskFreeKB = s.DiskFreeKB()
	}
	if !f.Linux {
		return f
	}
	f.Kernel = s.text("proc/sys/kernel/osrelease")
	f.KernelMajor, f.KernelMinor = parseKernel(f.Kernel)
	f.Container = s.container()
	f.NetAdmin = s.capEff()&(1<<12) != 0 // CAP_NET_ADMIN
	f.IPForward4 = s.num("proc/sys/net/ipv4/ip_forward") == 1
	f.IPForward6 = s.num("proc/sys/net/ipv6/conf/all/forwarding") == 1
	f.ConntrackMax = s.num("proc/sys/net/netfilter/nf_conntrack_max")
	f.ConntrackCnt = s.num("proc/sys/net/netfilter/nf_conntrack_count")
	f.TimeWait = s.sockstat("TCP:", "tw")
	f.Somaxconn = s.num("proc/sys/net/core/somaxconn")
	f.TCPSynBacklog = s.num("proc/sys/net/ipv4/tcp_max_syn_backlog")
	f.NetdevBacklog = s.num("proc/sys/net/core/netdev_max_backlog")
	f.RmemMax = s.num("proc/sys/net/core/rmem_max")
	f.WmemMax = s.num("proc/sys/net/core/wmem_max")
	f.MemKB = s.memTotalKB()
	f.NICs = s.nics()
	if out, err := s.run(ctx, "nft", "--version"); err == nil {
		f.Nft = true
		f.NftVersion = strings.TrimSpace(string(out))
	}
	if out, err := s.run(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value"); err == nil {
		f.ClockSynced = strings.TrimSpace(string(out)) == "yes"
	}
	for _, u := range []string{"ufw", "firewalld", "docker"} {
		if out, err := s.run(ctx, "systemctl", "is-active", u); err == nil && strings.TrimSpace(string(out)) == "active" {
			f.Firewalls = append(f.Firewalls, u)
		}
	}
	return f
}

func (s Source) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.Run == nil {
		return nil, fs.ErrNotExist
	}
	return s.Run(ctx, name, args...)
}

func (s Source) exists(p string) bool {
	_, err := fs.Stat(s.FS, p)
	return err == nil
}

func (s Source) text(p string) string {
	b, err := fs.ReadFile(s.FS, p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// num reads a single integer file, -1 when absent or not a number.
func (s Source) num(p string) int64 {
	f := strings.Fields(s.text(p))
	if len(f) == 0 {
		return -1
	}
	v, err := strconv.ParseInt(f[0], 10, 64)
	if err != nil {
		return -1
	}
	return v
}

func (s Source) container() bool {
	if s.exists(".dockerenv") || s.exists("run/.containerenv") {
		return true
	}
	cg := s.text("proc/1/cgroup")
	for _, m := range []string{"docker", "kubepods", "lxc", "containerd"} {
		if strings.Contains(cg, m) {
			return true
		}
	}
	return false
}

func (s Source) capEff() uint64 {
	sc := bufio.NewScanner(bytes.NewReader([]byte(s.text("proc/self/status"))))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CapEff:"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return n
		}
	}
	return 0
}

func (s Source) memTotalKB() int64 {
	sc := bufio.NewScanner(bytes.NewReader([]byte(s.text("proc/meminfo"))))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "MemTotal:"); ok {
			n, err := strconv.ParseInt(strings.Fields(v)[0], 10, 64)
			if err != nil {
				return -1
			}
			return n
		}
	}
	return -1
}

func (s Source) nics() []NIC {
	ents, err := fs.ReadDir(s.FS, "sys/class/net")
	if err != nil {
		return nil
	}
	def := s.defaultIface()
	var out []NIC
	for _, e := range ents {
		name := e.Name()
		if name == "lo" {
			continue
		}
		base := path.Join("sys/class/net", name)
		n := NIC{Name: name, SpeedMbps: -1, Default: name == def}
		if sp := s.num(path.Join(base, "speed")); sp > 0 && sp <= math.MaxInt32 {
			n.SpeedMbps = int(sp)
		}
		qs, _ := fs.Glob(s.FS, path.Join(base, "queues/rx-*"))
		n.RxQueues = len(qs)
		n.RPS = len(qs) > 0
		for _, q := range qs {
			if strings.Trim(s.text(path.Join(q, "rps_cpus")), "0,") == "" {
				n.RPS = false
			}
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// defaultIface reads the IPv4 default route from /proc/net/route.
func (s Source) defaultIface() string {
	sc := bufio.NewScanner(bytes.NewReader([]byte(s.text("proc/net/route"))))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 2 && f[1] == "00000000" && f[0] != "Iface" {
			return f[0]
		}
	}
	return ""
}

func parseKernel(r string) (major, minor int) {
	parts := strings.SplitN(r, ".", 3)
	if len(parts) < 2 {
		return 0, 0
	}
	major, _ = strconv.Atoi(parts[0])
	digits := parts[1]
	for i, c := range digits {
		if c < '0' || c > '9' {
			digits = digits[:i]
			break
		}
	}
	minor, _ = strconv.Atoi(digits)
	return major, minor
}

// Listening reports whether something on this host listens on port: a TCP
// socket in LISTEN state, or any bound UDP socket. It reads /proc/net so no
// ss binary is needed.
func (s Source) Listening(proto string, port int) bool {
	state := "0A" // TCP_LISTEN
	if proto == "udp" {
		state = "07" // UDP sockets are "close" while bound
	}
	for _, t := range []string{proto, proto + "6"} {
		sc := bufio.NewScanner(bytes.NewReader([]byte(s.text("proc/net/" + t))))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 4 || f[3] != state {
				continue
			}
			i := strings.LastIndexByte(f[1], ':')
			if i < 0 {
				continue
			}
			if p, err := strconv.ParseUint(f[1][i+1:], 16, 16); err == nil && int(p) == port {
				return true
			}
		}
	}
	return false
}

// sockstat reads one counter from /proc/net/sockstat, e.g. ("TCP:", "tw").
func (s Source) sockstat(line, key string) int64 {
	sc := bufio.NewScanner(bytes.NewReader([]byte(s.text("proc/net/sockstat"))))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || f[0] != line {
			continue
		}
		for i := 1; i+1 < len(f); i += 2 {
			if f[i] == key {
				if n, err := strconv.ParseInt(f[i+1], 10, 64); err == nil {
					return n
				}
			}
		}
	}
	return -1
}
