package relay

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// endless is a net.Conn whose Read always returns a full buffer.
type endless struct{ net.Conn }

func (endless) Read(p []byte) (int, error)  { return len(p), nil }
func (endless) Write(p []byte) (int, error) { return len(p), nil }
func (endless) Close() error                { return nil }

// TestBandwidthRatesAggregateAcrossSessions pins the aggregate rate: N
// concurrent sessions moving 1000 B each in one tick are N*1000 B/s, not the
// last session's 1000 B/s. The sampler is the only writer of the rates.
func TestBandwidthRatesAggregateAcrossSessions(t *testing.T) {
	const sessions, chunk = 8, 1000
	bw := newBandwidth(BandwidthOpts{})
	var in, out atomic.Uint64
	var wg sync.WaitGroup
	for i := 0; i < sessions; i++ {
		c := &throttledConn{Conn: endless{}, bw: bw, read: &in, written: &out, ctx: context.Background()}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.Read(make([]byte, chunk))
		}()
	}
	wg.Wait()
	now := time.Now()
	bw.sample(now, 0, 0)
	bw.sample(now.Add(time.Second), in.Load(), out.Load())
	if gotIn, _ := bw.Rates(); gotIn != sessions*chunk {
		t.Fatalf("ingress rate = %d B/s, want %d (sum over %d sessions)", gotIn, sessions*chunk, sessions)
	}
}

// BenchmarkBandwidthSample measures one sampler tick with a full window.
func BenchmarkBandwidthSample(b *testing.B) {
	bw := newBandwidth(BandwidthOpts{AvgWindow: 10 * time.Minute, AvgCapMbps: 1, ThrottleMbps: 1})
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bw.sample(now.Add(time.Duration(i)*time.Second), uint64(i), uint64(i))
	}
}

// BenchmarkPump measures the allocations of relaying parked-tunnel reads.
func BenchmarkPump(b *testing.B) {
	p := newParked(endless{})
	defer p.Close()
	buf := make([]byte, 32<<10)
	b.ReportAllocs()
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.Read(buf); err != nil {
			b.Fatal(err)
		}
	}
}
