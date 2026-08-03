//go:build darwin

package main

import (
	"context"
	"os"
	"testing"
)

func TestOpenMacUTUNDeviceIntegration(t *testing.T) {
	if os.Getenv("DJONEHUB_TEST_UTUN") != "1" {
		t.Skip("set DJONEHUB_TEST_UTUN=1 to exercise the host utun kernel control")
	}
	if os.Geteuid() != 0 {
		t.Skip("direct utun creation is intentionally restricted to the privileged helper")
	}
	device, err := openMacUTUNDevice()
	if err != nil {
		t.Fatal(err)
	}
	if !validVoWiFiUTUNName(device.Name()) {
		t.Fatalf("unexpected utun name %q", device.Name())
	}
	if err := device.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
