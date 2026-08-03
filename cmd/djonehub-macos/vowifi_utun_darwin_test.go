//go:build darwin

package main

import (
	"context"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVoWiFiHelperCleanupClosesRetainedUTUN(t *testing.T) {
	fds := make([]int, 2)
	if err := unix.Pipe(fds); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	device, err := newMacUTUNDeviceFromFD(fds[0], "utun999")
	if err != nil {
		t.Fatal(err)
	}
	server := &voWiFiHelperServer{utunOpened: true, utun: device}
	if err := server.cleanupAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if server.utun != nil {
		t.Fatal("cleanup retained the utun device")
	}
	if err := unix.Close(fds[0]); !errors.Is(err, unix.EBADF) {
		t.Fatalf("retained utun descriptor close error=%v, want EBADF", err)
	}
}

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
