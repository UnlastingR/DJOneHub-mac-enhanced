//go:build darwin

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	macSystemControlProtocol = 2
	macUTUNInterfaceNameOpt  = 2
)

type macUTUNDevice struct {
	fd        int
	name      string
	closeOnce sync.Once
}

func openMacUTUNDevice() (*macUTUNDevice, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, macSystemControlProtocol)
	if err != nil {
		return nil, fmt.Errorf("open utun control socket: %w", err)
	}
	failed := true
	defer func() {
		if failed {
			_ = unix.Close(fd)
		}
	}()

	var info unix.CtlInfo
	copy(info.Name[:], "com.apple.net.utun_control")
	if err := unix.IoctlCtlInfo(fd, &info); err != nil {
		return nil, fmt.Errorf("resolve utun control: %w", err)
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: 0}); err != nil {
		return nil, fmt.Errorf("connect utun control: %w", err)
	}
	name, err := unix.GetsockoptString(fd, macSystemControlProtocol, macUTUNInterfaceNameOpt)
	if err != nil {
		return nil, fmt.Errorf("read utun interface name: %w", err)
	}
	name = strings.TrimRight(name, "\x00")
	if !validVoWiFiUTUNName(name) {
		return nil, fmt.Errorf("kernel returned invalid utun interface name %q", name)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("set utun nonblocking: %w", err)
	}
	failed = false
	return &macUTUNDevice{fd: fd, name: name}, nil
}

func newMacUTUNDeviceFromFD(fd int, name string) (*macUTUNDevice, error) {
	name = strings.TrimRight(strings.TrimSpace(name), "\x00")
	if fd < 0 || !validVoWiFiUTUNName(name) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return nil, errors.New("privileged helper returned an invalid utun device")
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &macUTUNDevice{fd: fd, name: name}, nil
}

func (d *macUTUNDevice) Name() string {
	if d == nil {
		return ""
	}
	return d.name
}

func (d *macUTUNDevice) ReadInnerPacket(ctx context.Context) ([]byte, error) {
	if d == nil || d.fd < 0 {
		return nil, errors.New("utun device is closed")
	}
	buffer := make([]byte, 65539)
	for {
		if err := waitVoWiFiFD(ctx, d.fd, unix.POLLIN); err != nil {
			return nil, err
		}
		n, err := unix.Read(d.fd, buffer)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read utun packet: %w", err)
		}
		if n < 5 {
			continue
		}
		family := binary.BigEndian.Uint32(buffer[:4])
		if family != unix.AF_INET && family != unix.AF_INET6 {
			continue
		}
		return append([]byte(nil), buffer[4:n]...), nil
	}
}

func (d *macUTUNDevice) WriteInnerPacket(ctx context.Context, packet []byte) error {
	if d == nil || d.fd < 0 {
		return errors.New("utun device is closed")
	}
	if len(packet) == 0 {
		return errors.New("cannot write an empty utun packet")
	}
	family := uint32(unix.AF_INET)
	switch packet[0] >> 4 {
	case 4:
	case 6:
		family = unix.AF_INET6
	default:
		return fmt.Errorf("unsupported inner IP version %d", packet[0]>>4)
	}
	wire := make([]byte, 4+len(packet))
	binary.BigEndian.PutUint32(wire[:4], family)
	copy(wire[4:], packet)
	for offset := 0; offset < len(wire); {
		if err := waitVoWiFiFD(ctx, d.fd, unix.POLLOUT); err != nil {
			return err
		}
		n, err := unix.Write(d.fd, wire[offset:])
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("write utun packet: %w", err)
		}
		offset += n
	}
	return nil
}

func (d *macUTUNDevice) Close(context.Context) error {
	if d == nil {
		return nil
	}
	var closeErr error
	d.closeOnce.Do(func() {
		if d.fd >= 0 {
			closeErr = unix.Close(d.fd)
			d.fd = -1
		}
	})
	return closeErr
}

func waitVoWiFiFD(ctx context.Context, fd int, events int16) error {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: events}}
		n, err := unix.Poll(poll, 250)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return net.ErrClosed
		}
		if poll[0].Revents&events != 0 {
			return nil
		}
	}
}
