//go:build darwin

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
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
	readLog   sync.Once
}

type macUTUNPacketMetadata struct {
	Version           uint8
	TotalLength       int
	Source            string
	Destination       string
	Protocol          uint8
	SourcePort        uint16
	DestinationPort   uint16
	TransportLength   int
	TransportChecksum string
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
			return nil, fmt.Errorf("read utun packet: length %d is shorter than the address-family header", n)
		}
		family := binary.BigEndian.Uint32(buffer[:4])
		if family != unix.AF_INET && family != unix.AF_INET6 {
			return nil, fmt.Errorf("read utun packet: unsupported address family %d", family)
		}
		packet := append([]byte(nil), buffer[4:n]...)
		metadata, err := inspectMacUTUNInnerPacket(family, packet)
		if err != nil {
			return nil, fmt.Errorf("read utun packet: %w", err)
		}
		if family == unix.AF_INET && metadata.Protocol == 2 {
			continue
		}
		d.readLog.Do(func() {
			log.Printf("VoWiFi first utun packet: utun_read_len=%d stripped_len=%d inner_version=%d inner_total_length=%d inner_src=%s inner_dst=%s inner_protocol=%d inner_src_port=%d inner_dst_port=%d transport_length=%d transport_checksum=%s",
				n, len(packet), metadata.Version, metadata.TotalLength, metadata.Source, metadata.Destination, metadata.Protocol,
				metadata.SourcePort, metadata.DestinationPort, metadata.TransportLength, metadata.TransportChecksum)
		})
		return packet, nil
	}
}

func inspectMacUTUNInnerPacket(family uint32, packet []byte) (macUTUNPacketMetadata, error) {
	if len(packet) == 0 {
		return macUTUNPacketMetadata{}, errors.New("inner packet is empty")
	}
	version := packet[0] >> 4
	switch family {
	case unix.AF_INET:
		if version != 4 {
			return macUTUNPacketMetadata{}, fmt.Errorf("AF_INET packet has IP version %d", version)
		}
		if len(packet) < 20 {
			return macUTUNPacketMetadata{}, fmt.Errorf("IPv4 packet length %d is shorter than 20", len(packet))
		}
		headerLength := int(packet[0]&0x0f) * 4
		if headerLength < 20 || headerLength > len(packet) {
			return macUTUNPacketMetadata{}, fmt.Errorf("invalid IPv4 header length %d", headerLength)
		}
		totalLength := int(binary.BigEndian.Uint16(packet[2:4]))
		if totalLength != len(packet) {
			return macUTUNPacketMetadata{}, fmt.Errorf("IPv4 total length %d does not match packet length %d", totalLength, len(packet))
		}
		if macIPv4HeaderChecksum(packet[:headerLength]) != 0 {
			return macUTUNPacketMetadata{}, errors.New("IPv4 header checksum is invalid")
		}
		metadata := macUTUNPacketMetadata{
			Version:     version,
			TotalLength: totalLength,
			Source:      net.IP(packet[12:16]).String(),
			Destination: net.IP(packet[16:20]).String(),
			Protocol:    packet[9],
		}
		if metadata.Protocol == 17 {
			if err := inspectMacIPv4UDP(packet, headerLength, &metadata); err != nil {
				return macUTUNPacketMetadata{}, err
			}
		}
		return metadata, nil
	case unix.AF_INET6:
		if version != 6 {
			return macUTUNPacketMetadata{}, fmt.Errorf("AF_INET6 packet has IP version %d", version)
		}
		if len(packet) < 40 {
			return macUTUNPacketMetadata{}, fmt.Errorf("IPv6 packet length %d is shorter than 40", len(packet))
		}
		totalLength := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if totalLength != len(packet) {
			return macUTUNPacketMetadata{}, fmt.Errorf("IPv6 total length %d does not match packet length %d", totalLength, len(packet))
		}
		return macUTUNPacketMetadata{
			Version:     version,
			TotalLength: totalLength,
			Source:      net.IP(packet[8:24]).String(),
			Destination: net.IP(packet[24:40]).String(),
			Protocol:    packet[6],
		}, nil
	default:
		return macUTUNPacketMetadata{}, fmt.Errorf("unsupported address family %d", family)
	}
}

func macIPv4HeaderChecksum(header []byte) uint16 {
	return macInternetChecksum(header)
}

func inspectMacIPv4UDP(packet []byte, headerLength int, metadata *macUTUNPacketMetadata) error {
	fragment := binary.BigEndian.Uint16(packet[6:8])
	if fragment&0x3fff != 0 {
		metadata.TransportChecksum = "not-checked-fragment"
		return nil
	}
	udp := packet[headerLength:]
	if len(udp) < 8 {
		return fmt.Errorf("IPv4 UDP length %d is shorter than 8", len(udp))
	}
	udpLength := int(binary.BigEndian.Uint16(udp[4:6]))
	if udpLength != len(udp) {
		return fmt.Errorf("IPv4 UDP length %d does not match payload length %d", udpLength, len(udp))
	}
	metadata.SourcePort = binary.BigEndian.Uint16(udp[0:2])
	metadata.DestinationPort = binary.BigEndian.Uint16(udp[2:4])
	metadata.TransportLength = udpLength
	if binary.BigEndian.Uint16(udp[6:8]) == 0 {
		metadata.TransportChecksum = "zero-valid-ipv4"
		return nil
	}
	pseudoHeader := make([]byte, 12+len(udp))
	copy(pseudoHeader[0:4], packet[12:16])
	copy(pseudoHeader[4:8], packet[16:20])
	pseudoHeader[9] = 17
	binary.BigEndian.PutUint16(pseudoHeader[10:12], uint16(len(udp)))
	copy(pseudoHeader[12:], udp)
	if macInternetChecksum(pseudoHeader) != 0 {
		return errors.New("IPv4 UDP checksum is invalid")
	}
	metadata.TransportChecksum = "valid"
	return nil
}

func macInternetChecksum(data []byte) uint16 {
	var sum uint32
	for index := 0; index+1 < len(data); index += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[index : index+2]))
	}
	if len(data)%2 != 0 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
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
