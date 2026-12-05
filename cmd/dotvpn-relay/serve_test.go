package main

import (
	"strings"
	"testing"

	"github.com/payam-foundation/dotvpn-wire/gate"
)

func TestBeatMessageModeSuffix(t *testing.T) {
	gs := gate.State{Open: true, Members: 2, Mbps: 3, Load: 0.5}
	l7 := beatMessage("r", 1, 2, 3, 4, 5, 6, gs, "l7")
	if strings.Contains(l7, "mode") || !strings.HasSuffix(l7, "|gate|true||2|3|500") {
		t.Fatalf("l7 must keep the pre-mode format: %s", l7)
	}
	if got := beatMessage("r", 1, 2, 3, 4, 5, 6, gs, "l4"); got != l7+"|mode|l4" {
		t.Fatalf("%s", got)
	}
}

func TestMergeSources(t *testing.T) {
	a := func() snapshot { return snapshot{Parked: 1, BytesIn: 10, Gate: gate.State{Open: false, Reason: "cpu"}} }
	b := func() snapshot { return snapshot{BytesIn: 5, Gate: gate.State{Open: true, Mbps: 2}} }
	got := mergeSources([]source{a, b})()
	if got.BytesIn != 15 || got.Parked != 1 || got.Gate.Open || got.Gate.Mbps != 2 {
		t.Fatalf("%+v", got)
	}
}
