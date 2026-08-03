package main

import (
	"bufio"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jane-rui/vowifi-go/engine/swu"
	"github.com/jane-rui/vowifi-go/runtimehost/voiceclient"
)

const voWiFiHelperMarker = "--vowifi-helper"

var voWiFiUTUNNamePattern = regexp.MustCompile(`^utun[0-9]{1,4}$`)

type voWiFiHelperRequest struct {
	Token     string                                            `json:"token"`
	Action    string                                            `json:"action"`
	Interface string                                            `json:"interface,omitempty"`
	InnerIP   string                                            `json:"inner_ip,omitempty"`
	MTU       int                                               `json:"mtu,omitempty"`
	Routes    []string                                          `json:"routes,omitempty"`
	Route     string                                            `json:"route,omitempty"`
	Security  *voiceclient.IMSSecurityAssociationInstallRequest `json:"security,omitempty"`
}

type voWiFiHelperResponse struct {
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	Interface string `json:"interface,omitempty"`
}

type voWiFiPrivilegedHelper struct {
	mu        sync.Mutex
	socket    string
	token     string
	directory string
	closed    bool
}

type voWiFiHelperServer struct {
	token         string
	interfaceName string
	innerIP       string
	routes        []string
	saCleanup     string
	utunOpened    bool
	utun          *macUTUNDevice
}

type voWiFiMacRoutingManager struct {
	helper *voWiFiPrivilegedHelper
}

type voWiFiMacSecurityInstaller struct {
	helper *voWiFiPrivilegedHelper
}

var _ swu.TUNRoutingManager = (*voWiFiMacRoutingManager)(nil)
var _ voiceclient.SecurityPlanRequestInstaller = (*voWiFiMacSecurityInstaller)(nil)

func maybeRunVoWiFiHelper() bool {
	marker := -1
	for index, argument := range os.Args[1:] {
		if argument == voWiFiHelperMarker {
			marker = index + 1
			break
		}
	}
	if marker < 0 {
		return false
	}
	arguments := append([]string(nil), os.Args[marker+1:]...)
	flags := flag.NewFlagSet("djonehub-vowifi-helper", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var socket, token string
	var parentPID, clientUID, clientGID int
	flags.StringVar(&socket, "socket", "", "helper socket")
	flags.StringVar(&token, "token", "", "helper token")
	flags.IntVar(&parentPID, "parent-pid", 0, "parent process")
	flags.IntVar(&clientUID, "client-uid", -1, "client uid")
	flags.IntVar(&clientGID, "client-gid", -1, "client gid")
	if err := flags.Parse(arguments); err != nil {
		log.Printf("VoWiFi helper arguments: %v", err)
		return true
	}
	if err := runVoWiFiHelperServer(socket, token, parentPID, clientUID, clientGID); err != nil {
		log.Printf("VoWiFi helper stopped: %v", err)
	}
	return true
}

func startVoWiFiPrivilegedHelper(ctx context.Context) (*voWiFiPrivilegedHelper, error) {
	if runtime.GOOS != "darwin" {
		return nil, errors.New("VoWiFi privileged helper requires macOS")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	directory, err := os.MkdirTemp("", "djonehub-vowifi-")
	if err != nil {
		return nil, err
	}
	failed := true
	defer func() {
		if failed {
			_ = os.RemoveAll(directory)
		}
	}()
	if err := os.Chmod(directory, 0o700); err != nil {
		return nil, err
	}
	tokenBytes := make([]byte, 32)
	if _, err := cryptorand.Read(tokenBytes); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(tokenBytes)
	socket := filepath.Join(directory, "helper.sock")
	logPath := filepath.Join(directory, "helper.log")
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	command := strings.Join([]string{
		shellQuoteVoWiFi(executable),
		voWiFiHelperMarker,
		"--socket", shellQuoteVoWiFi(socket),
		"--token", shellQuoteVoWiFi(token),
		"--parent-pid", strconv.Itoa(os.Getpid()),
		"--client-uid", strconv.Itoa(os.Getuid()),
		"--client-gid", strconv.Itoa(os.Getgid()),
		"</dev/null", ">" + shellQuoteVoWiFi(logPath), "2>&1", "&",
	}, " ")
	script := `do shell script "` + escapeAppleScriptString(command) + `" with administrator privileges`
	output, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(string(output))
		if message == "" {
			message = err.Error()
		}
		return nil, fmt.Errorf("start privileged VoWiFi helper: %s", message)
	}
	helper := &voWiFiPrivilegedHelper{socket: socket, token: token, directory: directory}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := helper.call(ctx, voWiFiHelperRequest{Action: "ping"}); err == nil {
			failed = false
			return helper, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	if data, readErr := os.ReadFile(logPath); readErr == nil && len(data) > 0 {
		return nil, fmt.Errorf("VoWiFi helper did not become ready: %s", strings.TrimSpace(string(data)))
	}
	return nil, errors.New("VoWiFi helper did not become ready")
}

func (h *voWiFiPrivilegedHelper) call(ctx context.Context, request voWiFiHelperRequest) error {
	if h == nil {
		return errors.New("VoWiFi privileged helper is unavailable")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed && request.Action != "shutdown" {
		return errors.New("VoWiFi privileged helper is closed")
	}
	request.Token = h.token
	dialer := net.Dialer{Timeout: 3 * time.Second}
	connection, err := dialer.DialContext(ctx, "unix", h.socket)
	if err != nil {
		return fmt.Errorf("connect VoWiFi helper: %w", err)
	}
	defer connection.Close()
	deadline := time.Now().Add(12 * time.Second)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	_ = connection.SetDeadline(deadline)
	if err := json.NewEncoder(connection).Encode(request); err != nil {
		return err
	}
	var response voWiFiHelperResponse
	if err := json.NewDecoder(connection).Decode(&response); err != nil {
		return err
	}
	if !response.OK {
		return errors.New(firstNonEmptyString(response.Error, "VoWiFi helper rejected the operation"))
	}
	return nil
}

func (h *voWiFiPrivilegedHelper) AddRoute(ctx context.Context, address string) error {
	return h.call(ctx, voWiFiHelperRequest{Action: "add_route", Route: address})
}

func (h *voWiFiPrivilegedHelper) Shutdown(ctx context.Context) error {
	if h == nil {
		return nil
	}
	err := h.call(ctx, voWiFiHelperRequest{Action: "shutdown"})
	h.mu.Lock()
	h.closed = true
	directory := h.directory
	h.mu.Unlock()
	if directory != "" {
		_ = os.Remove(filepath.Join(directory, "helper.sock"))
		_ = os.Remove(filepath.Join(directory, "helper.log"))
		_ = os.Remove(directory)
	}
	return err
}

func (m *voWiFiMacRoutingManager) Apply(ctx context.Context, cfg swu.TUNRoutingConfig) (swu.TUNRoutingState, error) {
	if m == nil || m.helper == nil {
		return swu.TUNRoutingState{}, errors.New("VoWiFi routing helper is unavailable")
	}
	if len(cfg.Addresses) != 1 {
		return swu.TUNRoutingState{}, errors.New("VoWiFi utun requires exactly one inner address")
	}
	routes := make([]string, 0, len(cfg.Routes))
	for _, route := range cfg.Routes {
		routes = append(routes, route.Destination)
	}
	request := voWiFiHelperRequest{
		Action:    "configure",
		Interface: cfg.InterfaceName,
		InnerIP:   cfg.Addresses[0],
		MTU:       cfg.MTU,
		Routes:    routes,
	}
	if err := m.helper.call(ctx, request); err != nil {
		return swu.TUNRoutingState{}, err
	}
	return swu.TUNRoutingState{InterfaceName: cfg.InterfaceName}, nil
}

func (m *voWiFiMacRoutingManager) Cleanup(ctx context.Context, _ swu.TUNRoutingState) error {
	if m == nil || m.helper == nil {
		return nil
	}
	return m.helper.call(ctx, voWiFiHelperRequest{Action: "cleanup_routes"})
}

func (i *voWiFiMacSecurityInstaller) InstallSecurityPlan(context.Context, voiceclient.IMSSecurityAssociationPlan) error {
	return errors.New("macOS VoWiFi requires the complete IMS Security-Agree request")
}

func (i *voWiFiMacSecurityInstaller) InstallSecurityPlanRequest(ctx context.Context, request voiceclient.IMSSecurityAssociationInstallRequest) error {
	if i == nil || i.helper == nil {
		return errors.New("VoWiFi security helper is unavailable")
	}
	return i.helper.call(ctx, voWiFiHelperRequest{Action: "install_sa", Security: &request})
}

func (i *voWiFiMacSecurityInstaller) Cleanup(ctx context.Context) error {
	if i == nil || i.helper == nil {
		return nil
	}
	return i.helper.call(ctx, voWiFiHelperRequest{Action: "cleanup_sa"})
}

func runVoWiFiHelperServer(socket, token string, parentPID, clientUID, clientGID int) error {
	if runtime.GOOS != "darwin" {
		return errors.New("VoWiFi helper only supports macOS")
	}
	if os.Geteuid() != 0 {
		return errors.New("VoWiFi helper must run as root")
	}
	if !filepath.IsAbs(socket) || len(socket) > 100 || len(token) != 64 || parentPID <= 1 || clientUID < 0 || clientGID < 0 {
		return errors.New("invalid VoWiFi helper bootstrap parameters")
	}
	if _, err := hex.DecodeString(token); err != nil {
		return errors.New("invalid VoWiFi helper token")
	}
	_ = os.Remove(socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	defer os.Remove(socket)
	if unixListener, ok := listener.(*net.UnixListener); ok {
		unixListener.SetUnlinkOnClose(true)
	}
	if err := os.Chown(socket, clientUID, clientGID); err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}
	server := &voWiFiHelperServer{token: token}
	defer server.cleanupAll(context.Background())
	for {
		if processGone(parentPID) {
			return nil
		}
		if unixListener, ok := listener.(*net.UnixListener); ok {
			_ = unixListener.SetDeadline(time.Now().Add(time.Second))
		}
		connection, err := listener.Accept()
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			continue
		}
		if err != nil {
			return err
		}
		shutdown := server.handleConnection(connection)
		_ = connection.Close()
		if shutdown {
			return nil
		}
	}
}

func (s *voWiFiHelperServer) handleConnection(connection net.Conn) bool {
	_ = connection.SetDeadline(time.Now().Add(15 * time.Second))
	decoder := json.NewDecoder(bufio.NewReader(io.LimitReader(connection, 1<<20)))
	var request voWiFiHelperRequest
	if err := decoder.Decode(&request); err != nil {
		_ = json.NewEncoder(connection).Encode(voWiFiHelperResponse{Error: err.Error()})
		return false
	}
	if request.Token != s.token {
		_ = json.NewEncoder(connection).Encode(voWiFiHelperResponse{Error: "authentication failed"})
		return false
	}
	var err error
	shutdown := false
	switch request.Action {
	case "ping":
	case "open_utun":
		if s.utunOpened {
			err = errors.New("utun was already opened")
			break
		}
		if s.utun, err = sendVoWiFiUTUN(connection); err == nil {
			s.utunOpened = true
			return false
		}
		s.utun = nil
	case "configure":
		err = s.configure(context.Background(), request)
	case "add_route":
		err = s.addRoute(context.Background(), request.Route)
	case "cleanup_routes":
		err = s.cleanupRoutes(context.Background())
	case "install_sa":
		if request.Security == nil {
			err = errors.New("missing IMS security request")
		} else {
			err = s.installSecurity(context.Background(), *request.Security)
		}
	case "cleanup_sa":
		err = s.cleanupSecurity(context.Background())
	case "shutdown":
		err = s.cleanupAll(context.Background())
		shutdown = true
	default:
		err = errors.New("unsupported VoWiFi helper action")
	}
	response := voWiFiHelperResponse{OK: err == nil}
	if err != nil {
		response.Error = err.Error()
	}
	_ = json.NewEncoder(connection).Encode(response)
	return shutdown
}

func (s *voWiFiHelperServer) configure(ctx context.Context, request voWiFiHelperRequest) error {
	if !validVoWiFiUTUNName(request.Interface) {
		return errors.New("invalid utun interface")
	}
	address, err := normalizedVoWiFiHost(request.InnerIP)
	if err != nil {
		return fmt.Errorf("invalid inner IP: %w", err)
	}
	if request.MTU < 1280 || request.MTU > 1500 {
		return errors.New("VoWiFi MTU must be between 1280 and 1500")
	}
	if s.interfaceName != "" && s.interfaceName != request.Interface {
		return errors.New("helper is already bound to another utun interface")
	}
	var arguments []string
	if address.Is4() {
		arguments = []string{request.Interface, "inet", address.String(), address.String(), "netmask", "255.255.255.255", "mtu", strconv.Itoa(request.MTU), "up"}
	} else {
		arguments = []string{request.Interface, "inet6", address.String(), "prefixlen", "128", "mtu", strconv.Itoa(request.MTU), "up"}
	}
	if err := runVoWiFiCommand(ctx, "/sbin/ifconfig", arguments...); err != nil {
		return err
	}
	s.interfaceName = request.Interface
	s.innerIP = address.String()
	for _, route := range request.Routes {
		if err := s.addRoute(ctx, route); err != nil {
			_ = s.cleanupRoutes(ctx)
			return err
		}
	}
	return nil
}

func (s *voWiFiHelperServer) addRoute(ctx context.Context, raw string) error {
	if !validVoWiFiUTUNName(s.interfaceName) {
		return errors.New("utun interface is not configured")
	}
	address, err := normalizedVoWiFiHost(raw)
	if err != nil {
		return fmt.Errorf("invalid VoWiFi host route: %w", err)
	}
	if address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() || fakeVoWiFiIP(net.IP(address.AsSlice())) {
		return fmt.Errorf("refusing unsafe VoWiFi host route %s", address)
	}
	for _, existing := range s.routes {
		if existing == address.String() {
			return nil
		}
	}
	arguments := voWiFiRouteArguments("add", address, s.interfaceName)
	if err := runVoWiFiCommand(ctx, "/sbin/route", arguments...); err != nil {
		return err
	}
	s.routes = append(s.routes, address.String())
	return nil
}

func (s *voWiFiHelperServer) cleanupRoutes(ctx context.Context) error {
	var cleanupErr error
	for index := len(s.routes) - 1; index >= 0; index-- {
		address, parseErr := netip.ParseAddr(s.routes[index])
		if parseErr != nil {
			continue
		}
		cleanupErr = errors.Join(cleanupErr, runVoWiFiCommand(ctx, "/sbin/route", voWiFiRouteArguments("delete", address, s.interfaceName)...))
	}
	if cleanupErr == nil {
		s.routes = nil
	}
	return cleanupErr
}

func (s *voWiFiHelperServer) installSecurity(ctx context.Context, request voiceclient.IMSSecurityAssociationInstallRequest) error {
	install, cleanup, err := buildMacIMSSecurityScripts(request)
	if err != nil {
		return err
	}
	if err := s.cleanupSecurity(ctx); err != nil {
		return err
	}
	if err := runSetkeyScript(ctx, install); err != nil {
		_ = runSetkeyScript(ctx, cleanup)
		return err
	}
	s.saCleanup = cleanup
	return nil
}

func (s *voWiFiHelperServer) cleanupSecurity(ctx context.Context) error {
	if strings.TrimSpace(s.saCleanup) == "" {
		return nil
	}
	err := runSetkeyScript(ctx, s.saCleanup)
	if err == nil {
		s.saCleanup = ""
	}
	return err
}

func (s *voWiFiHelperServer) cleanupAll(ctx context.Context) error {
	err := errors.Join(s.cleanupSecurity(ctx), s.cleanupRoutes(ctx))
	if s.utun != nil {
		err = errors.Join(err, s.utun.Close(ctx))
		s.utun = nil
	}
	return err
}

func buildMacIMSSecurityScripts(request voiceclient.IMSSecurityAssociationInstallRequest) (string, string, error) {
	plan, err := voiceclient.BuildIMSSecurityAssociationXFRMInstallPlan(request)
	if err != nil {
		return "", "", err
	}
	if len(plan.Commands) != 4 {
		return "", "", errors.New("unexpected IMS Security-Agree command plan")
	}
	outbound, err := parseVoWiFiXFRMState(plan.Commands[0].Args)
	if err != nil {
		return "", "", err
	}
	inbound, err := parseVoWiFiXFRMState(plan.Commands[1].Args)
	if err != nil {
		return "", "", err
	}
	if outbound.src != plan.LocalAddress || outbound.dst != plan.RemoteAddress || inbound.src != plan.RemoteAddress || inbound.dst != plan.LocalAddress {
		return "", "", errors.New("IMS Security-Agree endpoint directions are inconsistent")
	}
	if inbound.sport != outbound.dport || inbound.dport != outbound.sport {
		return "", "", errors.New("IMS Security-Agree port directions are inconsistent")
	}
	authAlgorithm, authKey, err := macVoWiFiAuth(outbound.authAlgorithm, outbound.authKey)
	if err != nil {
		return "", "", err
	}
	if inbound.authAlgorithm != outbound.authAlgorithm || inbound.authKey != outbound.authKey {
		return "", "", errors.New("IMS Security-Agree inbound and outbound integrity keys differ")
	}
	encAlgorithm, encKey, err := macVoWiFiEncryption(outbound.encAlgorithm, outbound.encKey)
	if err != nil {
		return "", "", err
	}
	if inbound.encAlgorithm != outbound.encAlgorithm || inbound.encKey != outbound.encKey {
		return "", "", errors.New("IMS Security-Agree inbound and outbound encryption keys differ")
	}
	prefix := "32"
	if strings.Contains(plan.LocalAddress, ":") {
		prefix = "128"
	}
	localRange := fmt.Sprintf("%s/%s[%s]", plan.LocalAddress, prefix, outbound.sport)
	remoteRange := fmt.Sprintf("%s/%s[%s]", plan.RemoteAddress, prefix, outbound.dport)
	install := strings.Join([]string{
		fmt.Sprintf("add -n %s %s esp %s -m transport -u 1 -E %s %s -A %s %s;", outbound.src, outbound.dst, outbound.spi, encAlgorithm, encKey, authAlgorithm, authKey),
		fmt.Sprintf("add -n %s %s esp %s -m transport -u 1 -E %s %s -A %s %s;", inbound.src, inbound.dst, inbound.spi, encAlgorithm, encKey, authAlgorithm, authKey),
		fmt.Sprintf("spdadd -n %s %s udp -P out ipsec esp/transport//unique:1;", localRange, remoteRange),
		fmt.Sprintf("spdadd -n %s %s udp -P in ipsec esp/transport//unique:1;", remoteRange, localRange),
	}, "\n")
	cleanup := strings.Join([]string{
		fmt.Sprintf("spddelete -n %s %s udp -P in;", remoteRange, localRange),
		fmt.Sprintf("spddelete -n %s %s udp -P out;", localRange, remoteRange),
		fmt.Sprintf("delete -n %s %s esp %s;", inbound.src, inbound.dst, inbound.spi),
		fmt.Sprintf("delete -n %s %s esp %s;", outbound.src, outbound.dst, outbound.spi),
	}, "\n")
	return install, cleanup, nil
}

type voWiFiXFRMState struct {
	src, dst, spi, sport, dport string
	authAlgorithm, authKey      string
	encAlgorithm, encKey        string
}

func parseVoWiFiXFRMState(arguments []string) (voWiFiXFRMState, error) {
	state := voWiFiXFRMState{}
	state.src = valueAfterVoWiFiArg(arguments, "src", 0)
	state.dst = valueAfterVoWiFiArg(arguments, "dst", 0)
	state.spi = valueAfterVoWiFiArg(arguments, "spi", 0)
	authIndex := indexVoWiFiArg(arguments, "auth-trunc", 0)
	encIndex := indexVoWiFiArg(arguments, "enc", 0)
	selectorIndex := indexVoWiFiArg(arguments, "sel", 0)
	if authIndex < 0 || authIndex+3 >= len(arguments) || encIndex < 0 || encIndex+2 >= len(arguments) || selectorIndex < 0 {
		return state, errors.New("incomplete IMS Security-Agree state plan")
	}
	state.authAlgorithm, state.authKey = arguments[authIndex+1], arguments[authIndex+2]
	state.encAlgorithm, state.encKey = arguments[encIndex+1], arguments[encIndex+2]
	state.sport = valueAfterVoWiFiArg(arguments, "sport", selectorIndex)
	state.dport = valueAfterVoWiFiArg(arguments, "dport", selectorIndex)
	for _, value := range []string{state.src, state.dst, state.spi, state.sport, state.dport, state.authAlgorithm, state.authKey, state.encAlgorithm, state.encKey} {
		if strings.TrimSpace(value) == "" {
			return state, errors.New("incomplete IMS Security-Agree state values")
		}
	}
	return state, nil
}

func macVoWiFiAuth(algorithm, key string) (string, string, error) {
	raw, err := decodeVoWiFiHexKey(key)
	if err != nil {
		return "", "", err
	}
	switch algorithm {
	case "hmac(sha1)":
		if len(raw) != 16 {
			return "", "", fmt.Errorf("unexpected IMS IK length %d", len(raw))
		}
		// 3GPP TS 33.203 Annex I expands the 128-bit IKIM to a 160-bit
		// HMAC-SHA-1-96 key by appending 32 zero bits.
		raw = append(raw, 0, 0, 0, 0)
		return "hmac-sha1", "0x" + hex.EncodeToString(raw), nil
	case "hmac(md5)":
		if len(raw) != 16 {
			return "", "", fmt.Errorf("unexpected IMS IK length %d", len(raw))
		}
		return "hmac-md5", "0x" + hex.EncodeToString(raw), nil
	default:
		return "", "", fmt.Errorf("unsupported macOS IMS integrity algorithm %q", algorithm)
	}
}

func macVoWiFiEncryption(algorithm, key string) (string, string, error) {
	switch algorithm {
	case "ecb(cipher_null)":
		return "null", `""`, nil
	case "cbc(aes)":
		raw, err := decodeVoWiFiHexKey(key)
		if err != nil || len(raw) != 16 {
			return "", "", fmt.Errorf("invalid IMS AES-CBC key")
		}
		return "rijndael-cbc", "0x" + hex.EncodeToString(raw), nil
	default:
		return "", "", fmt.Errorf("unsupported macOS IMS encryption algorithm %q", algorithm)
	}
}

func decodeVoWiFiHexKey(value string) ([]byte, error) {
	value = strings.TrimPrefix(strings.TrimSpace(value), "0x")
	if value == "" {
		return nil, nil
	}
	return hex.DecodeString(value)
}

func runSetkeyScript(ctx context.Context, script string) error {
	if strings.TrimSpace(script) == "" {
		return nil
	}
	command := exec.CommandContext(ctx, "/usr/sbin/setkey", "-c")
	command.Stdin = strings.NewReader(script + "\n")
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("setkey: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func runVoWiFiCommand(ctx context.Context, path string, arguments ...string) error {
	command := exec.CommandContext(ctx, path, arguments...)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", filepath.Base(path), strings.Join(arguments, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func voWiFiRouteArguments(action string, address netip.Addr, interfaceName string) []string {
	arguments := []string{"-n", action}
	if address.Is6() {
		arguments = append(arguments, "-inet6")
	}
	return append(arguments, "-host", address.String(), "-interface", interfaceName)
}

func normalizedVoWiFiHost(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		return prefix.Addr().Unmap(), nil
	}
	address, err := netip.ParseAddr(strings.Trim(raw, "[]"))
	if err != nil {
		return netip.Addr{}, err
	}
	return address.Unmap(), nil
}

func validVoWiFiUTUNName(value string) bool {
	return voWiFiUTUNNamePattern.MatchString(strings.TrimSpace(value))
}

func valueAfterVoWiFiArg(arguments []string, name string, start int) string {
	index := indexVoWiFiArg(arguments, name, start)
	if index < 0 || index+1 >= len(arguments) {
		return ""
	}
	return arguments[index+1]
}

func indexVoWiFiArg(arguments []string, name string, start int) int {
	if start < 0 {
		start = 0
	}
	for index := start; index < len(arguments); index++ {
		if arguments[index] == name {
			return index
		}
	}
	return -1
}

func shellQuoteVoWiFi(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func escapeAppleScriptString(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	return strings.ReplaceAll(value, `"`, `\"`)
}

func processGone(pid int) bool {
	err := syscall.Kill(pid, 0)
	return errors.Is(err, syscall.ESRCH)
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
