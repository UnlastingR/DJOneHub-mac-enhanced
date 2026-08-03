package vowifi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socksVersion5       = 0x05
	socksCommandUDP     = 0x03
	socksAddressIPv4    = 0x01
	socksAddressDomain  = 0x03
	socksAddressIPv6    = 0x04
	defaultSOCKSTimeout = 8 * time.Second
)

type SOCKS5UDPDataplane struct {
	control net.Conn
	udp     *net.UDPConn
	relay   *net.UDPAddr
	timeout time.Duration

	stateMu sync.RWMutex
	target  string
	marker  bool
	espIV   int
	espICV  int

	ikeMu           sync.Mutex
	writeMu         sync.Mutex
	close           sync.Once
	espLog          sync.Once
	ikeAuthWireLog  sync.Once
	ikeChildWireLog sync.Once
	ikeInfoWireLog  sync.Once
	espWireLog      sync.Once
	done            chan struct{}
	ikeRx           chan []byte
	espRx           chan []byte
	errors          chan error
}

func NewSOCKS5UDPDataplane(ctx context.Context, proxyAddress, target string, timeout time.Duration) (*SOCKS5UDPDataplane, error) {
	proxyAddress = strings.TrimSpace(proxyAddress)
	target = strings.TrimSpace(target)
	if proxyAddress == "" {
		return nil, errors.New("SOCKS5 proxy address is empty")
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, fmt.Errorf("invalid SOCKS5 UDP target %q: %w", target, err)
	}
	if timeout <= 0 {
		timeout = defaultSOCKSTimeout
	}
	dialer := net.Dialer{Timeout: timeout}
	control, err := dialer.DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("connect SOCKS5 proxy: %w", err)
	}
	failed := true
	defer func() {
		if failed {
			_ = control.Close()
		}
	}()
	_ = control.SetDeadline(time.Now().Add(timeout))
	if _, err := control.Write([]byte{socksVersion5, 0x01, 0x00}); err != nil {
		return nil, fmt.Errorf("SOCKS5 greeting: %w", err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(control, greeting); err != nil {
		return nil, fmt.Errorf("SOCKS5 greeting response: %w", err)
	}
	if greeting[0] != socksVersion5 || greeting[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 proxy rejected no-auth method: % X", greeting)
	}
	associate := []byte{socksVersion5, socksCommandUDP, 0x00, socksAddressIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := control.Write(associate); err != nil {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE: %w", err)
	}
	relay, err := readSOCKS5Reply(control, proxyAddress)
	if err != nil {
		return nil, err
	}
	_ = control.SetDeadline(time.Time{})
	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, fmt.Errorf("open SOCKS5 UDP socket: %w", err)
	}
	failed = false
	d := &SOCKS5UDPDataplane{
		control: control,
		udp:     udp,
		relay:   relay,
		target:  target,
		timeout: timeout,
		marker:  ikeUsesNonESPMarker(target),
		done:    make(chan struct{}),
		ikeRx:   make(chan []byte, 8),
		espRx:   make(chan []byte, 128),
		errors:  make(chan error, 1),
	}
	go d.readLoop()
	return d, nil
}

func ProbeSOCKS5UDP(ctx context.Context, proxyAddress string, timeout time.Duration) (string, error) {
	d, err := NewSOCKS5UDPDataplane(ctx, proxyAddress, "epdg.invalid:4500", timeout)
	if err != nil {
		return "", err
	}
	relay := d.relay.String()
	_ = d.Close(ctx)
	return relay, nil
}

func (d *SOCKS5UDPDataplane) ExchangeIKE(ctx context.Context, request []byte) ([]byte, error) {
	if d == nil {
		return nil, errors.New("SOCKS5 UDP dataplane is nil")
	}
	d.ikeMu.Lock()
	defer d.ikeMu.Unlock()
	target, marker := d.ikeEndpoint()
	wire := request
	if marker {
		wire = make([]byte, 4+len(request))
		copy(wire[4:], request)
	}
	if err := d.sendTo(ctx, target, wire); err != nil {
		return nil, err
	}
	select {
	case response := <-d.ikeRx:
		return response, nil
	case err := <-d.errors:
		return nil, err
	case <-d.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(d.timeout):
		return nil, errors.New("SOCKS5 IKE response timed out")
	}
}

// EnableNATTraversal moves an established IKE association from UDP 500 to
// UDP 4500. The SOCKS5 UDP association stays open so the proxy keeps the same
// outer path while later IKE packets gain the non-ESP marker.
func (d *SOCKS5UDPDataplane) EnableNATTraversal() error {
	if d == nil {
		return errors.New("SOCKS5 UDP dataplane is nil")
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	host, _, err := net.SplitHostPort(d.target)
	if err != nil {
		return fmt.Errorf("invalid IKE target %q: %w", d.target, err)
	}
	d.target = net.JoinHostPort(host, "4500")
	d.marker = true
	return nil
}

func (d *SOCKS5UDPDataplane) ikeEndpoint() (string, bool) {
	d.stateMu.RLock()
	defer d.stateMu.RUnlock()
	return d.target, d.marker
}

func ikeUsesNonESPMarker(target string) bool {
	_, port, err := net.SplitHostPort(strings.TrimSpace(target))
	return err == nil && port == "4500"
}

func (d *SOCKS5UDPDataplane) SendESPPacket(ctx context.Context, packet []byte) error {
	if len(packet) < 8 {
		return errors.New("ESP packet is too short")
	}
	spi := binary.BigEndian.Uint32(packet[0:4])
	if spi == 0 {
		return errors.New("ESP packet has a zero SPI")
	}
	if err := d.send(ctx, packet); err != nil {
		return err
	}
	d.espLog.Do(func() {
		target, _ := d.ikeEndpoint()
		d.stateMu.RLock()
		ivLength := d.espIV
		icvLength := d.espICV
		d.stateMu.RUnlock()
		ciphertextLength := len(packet) - 8 - ivLength - icvLength
		local := ""
		if address := d.LocalNetworkAddr(); address != nil {
			local = address.String()
		}
		relay := ""
		if d.relay != nil {
			relay = d.relay.String()
		}
		log.Printf("VoWiFi first ESP submitted: association=%s->%s target=%s spi=%08x sequence=%d esp_len=%d iv_len=%d ciphertext_len=%d ciphertext_len_mod_16=%d hmac_input_len=%d icv_len=%d non_esp_marker=false",
			local, relay, target, spi, binary.BigEndian.Uint32(packet[4:8]), len(packet), ivLength,
			ciphertextLength, ciphertextLength%16, len(packet)-icvLength, icvLength)
	})
	return nil
}

func (d *SOCKS5UDPDataplane) SetESPPacketLayout(ivLength, icvLength int) {
	if d == nil || ivLength < 0 || icvLength < 0 {
		return
	}
	d.stateMu.Lock()
	d.espIV = ivLength
	d.espICV = icvLength
	d.stateMu.Unlock()
}

func (d *SOCKS5UDPDataplane) SendNATTKeepalive(ctx context.Context) error {
	return d.send(ctx, []byte{0xff})
}

func (d *SOCKS5UDPDataplane) ReadESPPacket(ctx context.Context) ([]byte, error) {
	if d == nil {
		return nil, errors.New("SOCKS5 UDP dataplane is nil")
	}
	select {
	case packet := <-d.espRx:
		return packet, nil
	case err := <-d.errors:
		return nil, err
	case <-d.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (d *SOCKS5UDPDataplane) LocalNetworkAddr() net.Addr {
	if d == nil || d.udp == nil {
		return nil
	}
	return d.udp.LocalAddr()
}

func (d *SOCKS5UDPDataplane) Close(context.Context) error {
	if d == nil {
		return nil
	}
	var closeErr error
	d.close.Do(func() {
		close(d.done)
		if d.udp != nil {
			closeErr = errors.Join(closeErr, d.udp.Close())
		}
		if d.control != nil {
			closeErr = errors.Join(closeErr, d.control.Close())
		}
	})
	return closeErr
}

func (d *SOCKS5UDPDataplane) send(ctx context.Context, payload []byte) error {
	target, _ := d.ikeEndpoint()
	return d.sendTo(ctx, target, payload)
}

func (d *SOCKS5UDPDataplane) sendTo(ctx context.Context, target string, payload []byte) error {
	if d == nil || d.udp == nil || d.relay == nil {
		return errors.New("SOCKS5 UDP association is unavailable")
	}
	datagram, err := encodeSOCKS5UDPDatagram(target, payload)
	if err != nil {
		return err
	}
	encodedTarget, encodedPayload, err := decodeSOCKS5UDPDatagramFrom(datagram)
	if err != nil {
		return fmt.Errorf("validate encoded SOCKS5 UDP datagram: %w", err)
	}
	if encodedTarget != target || !bytes.Equal(encodedPayload, payload) {
		return fmt.Errorf("encoded SOCKS5 UDP datagram mismatch: target=%q encoded=%q payload_exact=%t", target, encodedTarget, bytes.Equal(encodedPayload, payload))
	}
	portBytes, err := socks5UDPPortBytes(datagram)
	if err != nil {
		return fmt.Errorf("inspect encoded SOCKS5 UDP target port: %w", err)
	}
	d.logEncodedSOCKS5Datagram(target, payload, portBytes)
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	deadline := time.Now().Add(d.timeout)
	if ctx != nil {
		if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
			deadline = value
		}
	}
	_ = d.udp.SetWriteDeadline(deadline)
	_, err = d.udp.WriteToUDP(datagram, d.relay)
	return err
}

func (d *SOCKS5UDPDataplane) logEncodedSOCKS5Datagram(target string, payload []byte, portBytes [2]byte) {
	_, port, err := net.SplitHostPort(target)
	if err != nil || port != "4500" {
		return
	}
	kind := ""
	marker := false
	var once *sync.Once
	switch {
	case len(payload) >= 23 && binary.BigEndian.Uint32(payload[:4]) == 0:
		marker = true
		exchangeType := payload[22]
		switch exchangeType {
		case 35:
			kind, once = "IKE_AUTH", &d.ikeAuthWireLog
		case 36:
			kind, once = "CREATE_CHILD_SA", &d.ikeChildWireLog
		case 37:
			kind, once = "INFORMATIONAL", &d.ikeInfoWireLog
		}
	case len(payload) >= 8 && binary.BigEndian.Uint32(payload[:4]) != 0:
		kind, once = "ESP", &d.espWireLog
	}
	if once == nil {
		return
	}
	first4 := binary.BigEndian.Uint32(payload[:4])
	once.Do(func() {
		log.Printf("VoWiFi SOCKS5 encoded UDP: kind=%s requested_target=%s encoded_target=%s encoded_port_bytes=%02x%02x payload_len=%d first4=%08x non_esp_marker=%t payload_exact=true",
			kind, target, target, portBytes[0], portBytes[1], len(payload), first4, marker)
	})
}

func (d *SOCKS5UDPDataplane) readLoop() {
	buffer := make([]byte, 65535+512)
	for {
		_ = d.udp.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := d.udp.ReadFromUDP(buffer)
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				select {
				case <-d.done:
					return
				default:
					continue
				}
			}
			select {
			case <-d.done:
				return
			default:
				d.reportError(fmt.Errorf("read SOCKS5 UDP relay: %w", err))
				return
			}
		}
		source, payload, err := decodeSOCKS5UDPDatagramFrom(buffer[:n])
		if err != nil {
			d.reportError(err)
			continue
		}
		d.pinTargetFromResponse(source)
		_, marker := d.ikeEndpoint()
		if !marker {
			d.deliver(d.ikeRx, payload)
			continue
		}
		switch {
		case len(payload) >= 4 && payload[0] == 0 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0:
			d.deliver(d.ikeRx, payload[4:])
		case len(payload) == 1 && payload[0] == 0xff:
			continue
		default:
			d.deliver(d.espRx, payload)
		}
	}
}

func (d *SOCKS5UDPDataplane) reportError(err error) {
	select {
	case d.errors <- err:
	default:
	}
}

func (d *SOCKS5UDPDataplane) deliver(ch chan []byte, packet []byte) {
	copyOfPacket := append([]byte(nil), packet...)
	select {
	case ch <- copyOfPacket:
	default:
		d.reportError(errors.New("SOCKS5 UDP receive queue is full"))
	}
}

func readSOCKS5Reply(reader io.Reader, proxyAddress string) (*net.UDPAddr, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE response: %w", err)
	}
	if header[0] != socksVersion5 || header[1] != 0x00 || header[2] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE rejected: % X", header)
	}
	host, err := readSOCKS5Address(reader, header[3])
	if err != nil {
		return nil, err
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBytes); err != nil {
		return nil, err
	}
	port := int(binary.BigEndian.Uint16(portBytes))
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		proxyHost, _, splitErr := net.SplitHostPort(proxyAddress)
		if splitErr == nil {
			host = proxyHost
		}
	}
	relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("resolve SOCKS5 UDP relay: %w", err)
	}
	return relay, nil
}

func readSOCKS5Address(reader io.Reader, addressType byte) (string, error) {
	switch addressType {
	case socksAddressIPv4:
		value := make([]byte, net.IPv4len)
		_, err := io.ReadFull(reader, value)
		return net.IP(value).String(), err
	case socksAddressIPv6:
		value := make([]byte, net.IPv6len)
		_, err := io.ReadFull(reader, value)
		return net.IP(value).String(), err
	case socksAddressDomain:
		length := []byte{0}
		if _, err := io.ReadFull(reader, length); err != nil {
			return "", err
		}
		value := make([]byte, int(length[0]))
		_, err := io.ReadFull(reader, value)
		return string(value), err
	default:
		return "", fmt.Errorf("unsupported SOCKS5 address type: %d", addressType)
	}
}

func encodeSOCKS5UDPDatagram(target string, payload []byte) ([]byte, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	out := []byte{0, 0, 0}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			out = append(out, socksAddressIPv4)
			out = append(out, ipv4...)
		} else {
			out = append(out, socksAddressIPv6)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("SOCKS5 target hostname length is invalid")
		}
		out = append(out, socksAddressDomain, byte(len(host)))
		out = append(out, host...)
	}
	portBuffer := []byte{0, 0}
	binary.BigEndian.PutUint16(portBuffer, uint16(port))
	out = append(out, portBuffer...)
	out = append(out, payload...)
	return out, nil
}

func decodeSOCKS5UDPDatagram(datagram []byte) ([]byte, error) {
	_, payload, err := decodeSOCKS5UDPDatagramFrom(datagram)
	return payload, err
}

func decodeSOCKS5UDPDatagramFrom(datagram []byte) (string, []byte, error) {
	if len(datagram) < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
		return "", nil, errors.New("invalid SOCKS5 UDP datagram header")
	}
	index := 4
	var host string
	switch datagram[3] {
	case socksAddressIPv4:
		if index+net.IPv4len > len(datagram) {
			return "", nil, errors.New("truncated SOCKS5 UDP IPv4 address")
		}
		host = net.IP(datagram[index : index+net.IPv4len]).String()
		index += net.IPv4len
	case socksAddressIPv6:
		if index+net.IPv6len > len(datagram) {
			return "", nil, errors.New("truncated SOCKS5 UDP IPv6 address")
		}
		host = net.IP(datagram[index : index+net.IPv6len]).String()
		index += net.IPv6len
	case socksAddressDomain:
		if len(datagram) <= index {
			return "", nil, errors.New("truncated SOCKS5 UDP hostname")
		}
		length := int(datagram[index])
		index++
		if length == 0 || index+length > len(datagram) {
			return "", nil, errors.New("truncated SOCKS5 UDP hostname")
		}
		host = string(datagram[index : index+length])
		index += length
	default:
		return "", nil, errors.New("unsupported SOCKS5 UDP address type")
	}
	if index+2 > len(datagram) {
		return "", nil, errors.New("truncated SOCKS5 UDP datagram")
	}
	port := binary.BigEndian.Uint16(datagram[index : index+2])
	index += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), append([]byte(nil), datagram[index:]...), nil
}

func socks5UDPPortBytes(datagram []byte) ([2]byte, error) {
	var result [2]byte
	if len(datagram) < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
		return result, errors.New("invalid SOCKS5 UDP datagram header")
	}
	index := 4
	switch datagram[3] {
	case socksAddressIPv4:
		index += net.IPv4len
	case socksAddressIPv6:
		index += net.IPv6len
	case socksAddressDomain:
		if len(datagram) <= index {
			return result, errors.New("truncated SOCKS5 UDP hostname")
		}
		index += 1 + int(datagram[index])
	default:
		return result, errors.New("unsupported SOCKS5 UDP address type")
	}
	if index+2 > len(datagram) {
		return result, errors.New("truncated SOCKS5 UDP target port")
	}
	copy(result[:], datagram[index:index+2])
	return result, nil
}

// pinTargetFromResponse keeps IKE and ESP on the ePDG backend selected for the
// first response. Vodafone publishes several addresses for one ePDG hostname;
// resolving the hostname again after the UDP 500 -> 4500 transition can split a
// single IKE association across two gateways.
func (d *SOCKS5UDPDataplane) pinTargetFromResponse(source string) bool {
	if d == nil {
		return false
	}
	sourceHost, sourcePort, err := net.SplitHostPort(strings.TrimSpace(source))
	if err != nil || net.ParseIP(strings.Trim(sourceHost, "[]")) == nil {
		return false
	}

	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	currentHost, currentPort, err := net.SplitHostPort(d.target)
	if err != nil || currentPort != sourcePort || net.ParseIP(strings.Trim(currentHost, "[]")) != nil {
		return false
	}
	d.target = net.JoinHostPort(sourceHost, currentPort)
	log.Printf("VoWiFi ePDG endpoint pinned from SOCKS5 response: target=%s", d.target)
	return true
}
