package main

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestVoWiFiDirectPCSCFTargetsUsesMatchingInnerIPFamily(t *testing.T) {
	servers := []string{
		"10.203.65.1",
		"10.203.65.1",
		"2001:db8::5060",
		"198.18.0.1",
		"not-an-ip",
	}
	if got, want := voWiFiDirectPCSCFTargets(servers, netip.MustParseAddr("10.4.93.71")), []string{"10.203.65.1:5060"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("IPv4 targets=%v, want %v", got, want)
	}
	if got, want := voWiFiDirectPCSCFTargets(servers, netip.MustParseAddr("2001:db8::10")), []string{"[2001:db8::5060]:5060"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("IPv6 targets=%v, want %v", got, want)
	}
}
