//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMacUTUNStripsAndRestoresAddressFamilyHeader(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	device, err := newMacUTUNDeviceFromFD(fds[0], "utun999")
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close(context.Background())

	packet := testMacUTUNIPv4Packet()
	wire := make([]byte, 4+len(packet))
	binary.BigEndian.PutUint32(wire[:4], unix.AF_INET)
	copy(wire[4:], packet)
	if _, err := unix.Write(fds[1], wire); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	read, err := device.ReadInnerPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read, packet) {
		t.Fatalf("read=%x want=%x", read, packet)
	}

	if err := device.WriteInnerPacket(ctx, packet); err != nil {
		t.Fatal(err)
	}
	restored := make([]byte, len(wire))
	n, err := unix.Read(fds[1], restored)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored[:n], wire) {
		t.Fatalf("restored=%x want=%x", restored[:n], wire)
	}
}

func TestMacUTUNSkipsIGMPControlPacket(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	device, err := newMacUTUNDeviceFromFD(fds[0], "utun999")
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close(context.Background())

	udpPacket := testMacUTUNIPv4Packet()
	igmpPacket := append([]byte(nil), udpPacket...)
	igmpPacket[9] = 2
	copy(igmpPacket[16:20], net.IPv4(224, 0, 0, 22).To4())
	binary.BigEndian.PutUint16(igmpPacket[10:12], 0)
	binary.BigEndian.PutUint16(igmpPacket[10:12], macIPv4HeaderChecksum(igmpPacket[:20]))
	for _, packet := range [][]byte{igmpPacket, udpPacket} {
		wire := make([]byte, 4+len(packet))
		binary.BigEndian.PutUint32(wire[:4], unix.AF_INET)
		copy(wire[4:], packet)
		if _, err := unix.Write(fds[1], wire); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	read, err := device.ReadInnerPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read, udpPacket) {
		t.Fatalf("read=%x want UDP packet=%x", read, udpPacket)
	}
}

func testMacUTUNIPv4Packet() []byte {
	packet := make([]byte, 28)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], net.IPv4(10, 4, 93, 71).To4())
	copy(packet[16:20], net.IPv4(10, 203, 64, 1).To4())
	binary.BigEndian.PutUint16(packet[20:22], 5062)
	binary.BigEndian.PutUint16(packet[22:24], 53)
	binary.BigEndian.PutUint16(packet[24:26], 8)
	pseudoHeader := make([]byte, 20)
	copy(pseudoHeader[0:4], packet[12:16])
	copy(pseudoHeader[4:8], packet[16:20])
	pseudoHeader[9] = 17
	binary.BigEndian.PutUint16(pseudoHeader[10:12], 8)
	copy(pseudoHeader[12:], packet[20:28])
	binary.BigEndian.PutUint16(packet[26:28], macInternetChecksum(pseudoHeader))
	binary.BigEndian.PutUint16(packet[10:12], macIPv4HeaderChecksum(packet[:20]))
	return packet
}

func TestInspectMacUTUNIPv4UDPMetadataAndChecksum(t *testing.T) {
	packet := testMacUTUNIPv4Packet()
	metadata, err := inspectMacUTUNInnerPacket(unix.AF_INET, packet)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.SourcePort != 5062 || metadata.DestinationPort != 53 || metadata.TransportLength != 8 || metadata.TransportChecksum != "valid" {
		t.Fatalf("metadata=%+v", metadata)
	}

	packet[len(packet)-1] ^= 0xff
	if _, err := inspectMacUTUNInnerPacket(unix.AF_INET, packet); err == nil || !strings.Contains(err.Error(), "UDP checksum") {
		t.Fatalf("invalid UDP checksum error=%v", err)
	}
}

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
