package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	internalvowifi "github.com/iniwex5/vohive/internal/vowifi"
	"github.com/jane-rui/vowifi-go/engine/swu"
	"github.com/jane-rui/vowifi-go/engine/swu/ikev2"
	"github.com/jane-rui/vowifi-go/runtimehost"
	"github.com/jane-rui/vowifi-go/runtimehost/identity"
	"github.com/jane-rui/vowifi-go/runtimehost/messaging"
	"github.com/jane-rui/vowifi-go/runtimehost/voiceclient"
)

const (
	voWiFiPhaseStopped     = "stopped"
	voWiFiPhaseStarting    = "starting"
	voWiFiPhaseReady       = "ready"
	voWiFiPhaseStopping    = "stopping"
	voWiFiPhaseError       = "error"
	voWiFiDefaultPCSCFPort = 5060
)

type voWiFiRuntimeStatus struct {
	Phase       string    `json:"phase"`
	Detail      string    `json:"detail"`
	Error       string    `json:"error,omitempty"`
	StartedAt   time.Time `json:"started_at,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
	IMSI        string    `json:"imsi,omitempty"`
	IMEI        string    `json:"imei,omitempty"`
	EPDG        string    `json:"epdg,omitempty"`
	PCSCF       string    `json:"pcscf,omitempty"`
	InnerIP     string    `json:"inner_ip,omitempty"`
	DNSServers  []string  `json:"dns_servers"`
	ProxyNode   string    `json:"proxy_node,omitempty"`
	RadioOff    bool      `json:"radio_off"`
	TunnelReady bool      `json:"tunnel_ready"`
	IMSReady    bool      `json:"ims_ready"`
	SMSReady    bool      `json:"sms_ready"`
}

type voWiFiRuntimeController struct {
	app *app

	mu          sync.Mutex
	status      voWiFiRuntimeStatus
	startCancel context.CancelFunc
	startDone   chan struct{}
	instance    *runtimehost.Instance
	registrar   *voWiFiIMSRegistrar
	tunnel      *voWiFiTrackingTunnelManager
	dataplane   *internalvowifi.SOCKS5UDPDataplane
	helper      *voWiFiPrivilegedHelper
	radioOff    bool
}

type voWiFiTrackingTunnelManager struct {
	base swu.TunnelManager
	mu   sync.Mutex
	last swu.TunnelSession
}

type voWiFiIMSRegistrar struct {
	helper   *voWiFiPrivilegedHelper
	settings voWiFiSettings

	mu       sync.Mutex
	close    func(context.Context) error
	closeErr error
	closed   bool
	pcscf    string
}

func newVoWiFiRuntimeController(application *app) *voWiFiRuntimeController {
	return &voWiFiRuntimeController{
		app: application,
		status: voWiFiRuntimeStatus{
			Phase:      voWiFiPhaseStopped,
			Detail:     "VoWiFi 未启动",
			UpdatedAt:  time.Now(),
			DNSServers: []string{},
		},
	}
}

func (a *app) voWiFiController() *voWiFiRuntimeController {
	a.voWiFiRuntimeMu.Lock()
	defer a.voWiFiRuntimeMu.Unlock()
	if a.voWiFiRuntime == nil {
		a.voWiFiRuntime = newVoWiFiRuntimeController(a)
	}
	return a.voWiFiRuntime
}

func (a *app) getVoWiFiStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.voWiFiController().Status())
}

func (a *app) startVoWiFi(w http.ResponseWriter, _ *http.Request) {
	status, err := a.voWiFiController().Start()
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, status)
}

func (a *app) stopVoWiFi(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	status, err := a.voWiFiController().Stop(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (c *voWiFiRuntimeController) Status() voWiFiRuntimeStatus {
	if c == nil {
		return voWiFiRuntimeStatus{Phase: voWiFiPhaseStopped, Detail: "VoWiFi 未启动", UpdatedAt: time.Now(), DNSServers: []string{}}
	}
	c.mu.Lock()
	status := c.status
	instance := c.instance
	c.mu.Unlock()
	status.DNSServers = append([]string(nil), status.DNSServers...)
	if status.DNSServers == nil {
		status.DNSServers = []string{}
	}
	if instance != nil {
		diagnostic := instance.DiagnosticState()
		status.TunnelReady = diagnostic.TunnelReady
		status.IMSReady = diagnostic.IMSReady
		status.SMSReady = diagnostic.SMSReady
		if diagnostic.LastReason != "" {
			status.Detail = diagnostic.LastReason
		}
		if diagnostic.LastError != "" {
			status.Error = diagnostic.LastError
		}
	}
	return status
}

func (c *voWiFiRuntimeController) Start() (voWiFiRuntimeStatus, error) {
	if c == nil || c.app == nil {
		return voWiFiRuntimeStatus{}, errors.New("VoWiFi controller is unavailable")
	}
	c.mu.Lock()
	switch c.status.Phase {
	case voWiFiPhaseStarting, voWiFiPhaseReady, voWiFiPhaseStopping:
		status := c.status
		c.mu.Unlock()
		return status, fmt.Errorf("VoWiFi is already %s", status.Phase)
	}
	if c.radioOff {
		status := c.status
		c.mu.Unlock()
		return status, errors.New("module radio is still disabled; stop VoWiFi to retry radio restoration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.startCancel = cancel
	c.startDone = done
	c.status = voWiFiRuntimeStatus{
		Phase:      voWiFiPhaseStarting,
		Detail:     "正在检查 SIM、Clash 与 ePDG",
		UpdatedAt:  time.Now(),
		DNSServers: []string{},
	}
	status := c.status
	c.mu.Unlock()
	go c.runStart(ctx, done)
	return status, nil
}

func (c *voWiFiRuntimeController) runStart(parent context.Context, done chan struct{}) {
	defer close(done)
	// The packet pump inherits this context and must stay alive after startup.
	// Individual modem and network operations below have finite timeouts.
	ctx := parent
	var helper *voWiFiPrivilegedHelper
	var dataplane *internalvowifi.SOCKS5UDPDataplane
	var tunnel *voWiFiTrackingTunnelManager
	var registrar *voWiFiIMSRegistrar
	var instance *runtimehost.Instance
	radioOff := false
	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanupCancel()
		var cleanupErr error
		if registrar != nil {
			cleanupErr = errors.Join(cleanupErr, registrar.Close(cleanupCtx))
		}
		if instance != nil {
			cleanupErr = errors.Join(cleanupErr, instance.Stop(cleanupCtx))
		} else if tunnel != nil {
			cleanupErr = errors.Join(cleanupErr, tunnel.Close(cleanupCtx))
		}
		if dataplane != nil {
			cleanupErr = errors.Join(cleanupErr, dataplane.Close(cleanupCtx))
		}
		if helper != nil {
			cleanupErr = errors.Join(cleanupErr, helper.Shutdown(cleanupCtx))
		}
		radioStillOff := false
		if radioOff {
			if restoreErr := c.app.setVoWiFiRadio(false); restoreErr != nil {
				cleanupErr = errors.Join(cleanupErr, restoreErr)
				radioStillOff = true
			}
		}
		c.setRadioOff(radioStillOff)
		if cleanupErr != nil {
			c.recordStartCleanupError(cleanupErr, radioStillOff)
		}
	}()

	readiness := c.app.checkVoWiFiReadiness(ctx)
	if !readiness.Ready {
		c.finishStartError(errors.New(voWiFiReadinessFailure(readiness)), parent.Err() != nil)
		return
	}
	settings := readiness.Settings
	c.setStartingDetail("正在读取 USIM 身份与短信中心")
	imsi, err := c.app.readVoWiFiIMSI()
	if err != nil {
		c.finishStartError(fmt.Errorf("read IMSI: %w", err), parent.Err() != nil)
		return
	}
	imei, err := c.app.readVoWiFiIMEI()
	if err != nil {
		c.finishStartError(fmt.Errorf("read IMEI: %w", err), parent.Err() != nil)
		return
	}
	usimAID, err := c.app.readVoWiFiUSIMAID()
	if err != nil {
		c.finishStartError(err, parent.Err() != nil)
		return
	}
	smsc := ""
	if response, smscErr := c.app.runATCommand("AT+CSCA?", 5*time.Second); smscErr == nil {
		smsc = parseSMSC(response)
	}
	profile := identity.Profile{IMSI: imsi, MCC: settings.MCC, MNC: settings.MNC, IMEI: imei, SMSC: smsc}
	prepared, err := identity.PrepareStart(identity.PrepareStartInput{
		DeviceID:            "djonehub-" + imei,
		Profile:             profile,
		RuntimeEPDGOverride: settings.EPDG,
	})
	if err != nil {
		c.finishStartError(fmt.Errorf("prepare IMS identity: %w", err), parent.Err() != nil)
		return
	}
	provider, err := internalvowifi.NewBasicAKAProviderWithLocker(imsi, usimAID, c.app.transmitVoWiFiBasicAPDULocked, &c.app.voWiFiAPDUMu)
	if err != nil {
		c.finishStartError(err, parent.Err() != nil)
		return
	}

	c.setStartingDetail("等待 macOS 授权配置 VoWiFi 专用路由")
	helper, err = startVoWiFiPrivilegedHelper(ctx)
	if err != nil {
		c.finishStartError(err, parent.Err() != nil)
		return
	}
	c.setStartingDetail("正在关闭模块蜂窝射频，防止 eSIM 数据外泄")
	if err := c.app.setVoWiFiRadio(true); err != nil {
		c.finishStartError(err, parent.Err() != nil)
		return
	}
	radioOff = true
	c.setRadioOff(true)

	c.setStartingDetail("正在通过英国节点建立 ePDG IKEv2 隧道")
	dataplane, err = internalvowifi.NewSOCKS5UDPDataplane(ctx, settings.ProxyAddress, parseHostPortTarget(settings.EPDG, 500), 15*time.Second)
	if err != nil {
		c.finishStartError(err, parent.Err() != nil)
		return
	}
	ikeConfig := swu.IKEPacketTunnelManagerConfig{
		SIM:                    provider,
		Timeout:                25 * time.Second,
		RemotePort:             500,
		ForceNATTraversal:      true,
		SA:                     voWiFiVodafoneIKESA(),
		ChildSA:                voWiFiVodafoneChildSA(),
		RequireKeyVerification: true,
		IKETransportFactory: func(swu.TunnelConfig, swu.IKETransportConfig) (ikev2.InitTransport, error) {
			return dataplane, nil
		},
		ESPTransportFactory: func(swu.TunnelConfig, swu.ESPTransportConfig) (swu.ESPPacketTransport, error) {
			return dataplane, nil
		},
		OnChildSADiagnostics: func(diagnostics swu.ChildSADiagnostics) {
			dataplane.SetESPPacketLayout(diagnostics.ExplicitIVLen, diagnostics.ICVLen)
			log.Printf("VoWiFi CHILD_SA selected: encryption=%s(%d) key_bits=%d keymat_bytes=%d integrity=%s(%d) integrity_key_bytes=%d iv_len=%d icv_len=%d esn=%t initiator_spi=%s responder_spi=%s outbound_spi=%s TSi=%s TSr=%s",
				voWiFiEncryptionName(diagnostics.EncryptionID), diagnostics.EncryptionID,
				diagnostics.EncryptionKeyBits, diagnostics.EncryptionKeyMaterialLen,
				voWiFiIntegrityName(diagnostics.IntegrityID), diagnostics.IntegrityID,
				diagnostics.IntegrityKeyLen, diagnostics.ExplicitIVLen, diagnostics.ICVLen,
				diagnostics.ESN, diagnostics.InitiatorSPI, diagnostics.ResponderSPI,
				diagnostics.OutboundSPI, formatVoWiFiTrafficSelectors(diagnostics.TSi),
				formatVoWiFiTrafficSelectors(diagnostics.TSr))
		},
		OnKeyDerivationDiagnostics: func(diagnostics ikev2.KeyDerivationDiagnostics) {
			log.Printf("VoWiFi independent key verification: valid=%t prf=%s skeyseed_match=%t ike_profile_match=%t ike_keymat_len=%d ike_keymat_match=%t ike_keys_match=%t sk_d_len=%d sk_d_fp=%s child_profile_match=%t child_keymat_len=%d child_keys_match=%t i2r_encr_fp=%s i2r_integ_fp=%s r2i_encr_fp=%s r2i_integ_fp=%s",
				diagnostics.Valid(), diagnostics.PRF, diagnostics.SKEYSEEDMatch,
				diagnostics.IKEProfileMatch, diagnostics.IKEKeyMaterialLen,
				diagnostics.IKEKeyMaterialMatch, diagnostics.IKEKeysMatch,
				diagnostics.SKDLen, diagnostics.SKDFingerprint,
				diagnostics.ChildProfileMatch, diagnostics.ChildKeyMaterialLen,
				diagnostics.ChildKeysMatch, diagnostics.I2REncryptionFingerprint,
				diagnostics.I2RIntegrityFingerprint, diagnostics.R2IEncryptionFingerprint,
				diagnostics.R2IIntegrityFingerprint)
		},
		OnChildSARekeyDiagnostics: func(diagnostics ikev2.ChildKeyDerivationDiagnostics) {
			log.Printf("VoWiFi independent CREATE_CHILD_SA key verification: valid=%t prf=%s child_profile_match=%t child_keymat_len=%d child_keys_match=%t i2r_encr_fp=%s i2r_integ_fp=%s r2i_encr_fp=%s r2i_integ_fp=%s",
				diagnostics.Valid(), diagnostics.PRF, diagnostics.ProfileMatch,
				diagnostics.KeyMaterialLen, diagnostics.KeysMatch,
				diagnostics.I2REncryptionFingerprint, diagnostics.I2RIntegrityFingerprint,
				diagnostics.R2IEncryptionFingerprint, diagnostics.R2IIntegrityFingerprint)
		},
	}
	routing := &voWiFiMacRoutingManager{helper: helper}
	baseTunnel := swu.NewTUNIKETunnelManager(ikeConfig, swu.TUNTunnelManagerConfig{
		DeviceFactory: func(context.Context, swu.TunnelConfig, swu.TunnelResult) (swu.InnerPacketDevice, string, error) {
			device, openErr := helper.OpenUTUN(ctx)
			if openErr != nil {
				return nil, "", openErr
			}
			return device, device.Name(), nil
		},
		RoutingManager: routing,
		RoutingConfigFactory: func(_ swu.TunnelConfig, result swu.TunnelResult, interfaceName string) (swu.TUNRoutingConfig, error) {
			if strings.TrimSpace(result.LocalInnerIP) == "" {
				return swu.TUNRoutingConfig{}, errors.New("ePDG did not assign an inner IP address")
			}
			if len(result.DNSServers) == 0 {
				return swu.TUNRoutingConfig{}, errors.New("ePDG did not provide IMS DNS servers")
			}
			routeTargets := append(append([]string(nil), result.DNSServers...), result.PCSCFServers...)
			routes := make([]swu.TUNRoute, 0, len(routeTargets))
			for _, server := range routeTargets {
				routes = append(routes, swu.TUNRoute{Destination: server})
			}
			return swu.TUNRoutingConfig{
				InterfaceName: interfaceName,
				MTU:           1360,
				Addresses:     []string{result.LocalInnerIP},
				Routes:        routes,
			}, nil
		},
		MTU: 1360,
		OnPumpError: func(direction swu.PacketPumpDirection, pumpErr error) {
			log.Printf("VoWiFi packet pump %s: %v", direction, pumpErr)
		},
	})
	tunnel = &voWiFiTrackingTunnelManager{base: baseTunnel}
	registrar = &voWiFiIMSRegistrar{helper: helper, settings: settings}
	simAdapter := runtimehost.NewReaderSIMAdapter(provider)
	traceID := runtimehost.NewTraceID()
	instance, err = runtimehost.Start(runtimehost.WithTraceID(ctx, traceID), runtimehost.StartRequest{
		Mode:        runtimehost.StartModeMain,
		DeviceID:    "djonehub-" + imei,
		TraceID:     traceID,
		Profile:     prepared.Profile,
		Prepared:    &prepared,
		NetworkMode: "wifi",
		SIM:         simAdapter,
		Dataplane: runtimehost.DataplanePolicy{
			Mode:   swu.DataplaneModeUserspace,
			TUNMTU: 1360,
		},
		Proxy: &runtimehost.ProxyConfig{
			ID:      settings.ProxyNode,
			Address: settings.ProxyAddress,
			Country: "GB",
			Enabled: true,
		},
		TunnelManager:  tunnel,
		IMSRegistrar:   registrar,
		VoiceUserAgent: "DJOneHub-mac/1.0",
		ShouldRun: func() bool {
			return parent.Err() == nil
		},
	})
	if err != nil {
		logVoWiFiPacketStats("startup failure", tunnel.PacketStats())
		c.finishStartError(err, parent.Err() != nil)
		return
	}
	instance.SetSMSNotifier(func(_ string, sender, content string, timestamp time.Time) {
		c.app.recordSMS(sender, content, timestamp)
	})
	tunnelResult := tunnel.Result()
	c.mu.Lock()
	if parent.Err() != nil {
		c.mu.Unlock()
		c.finishStartError(parent.Err(), true)
		return
	}
	c.instance = instance
	c.registrar = registrar
	c.tunnel = tunnel
	c.dataplane = dataplane
	c.helper = helper
	c.radioOff = true
	c.startCancel = nil
	c.status = voWiFiRuntimeStatus{
		Phase:       voWiFiPhaseReady,
		Detail:      "ePDG 隧道与 IMS 注册已就绪",
		StartedAt:   time.Now(),
		UpdatedAt:   time.Now(),
		IMSI:        maskIdentifier(imsi, 6, 3),
		IMEI:        maskIdentifier(imei, 4, 3),
		EPDG:        settings.EPDG,
		PCSCF:       registrar.PCSCF(),
		InnerIP:     tunnelResult.LocalInnerIP,
		DNSServers:  append([]string(nil), tunnelResult.DNSServers...),
		ProxyNode:   settings.ProxyNode,
		RadioOff:    true,
		TunnelReady: true,
		IMSReady:    true,
		SMSReady:    true,
	}
	c.mu.Unlock()
	succeeded = true
	log.Printf("VoWiFi ready: ePDG=%s P-CSCF=%s inner=%s", settings.EPDG, registrar.PCSCF(), tunnelResult.LocalInnerIP)
}

func voWiFiVodafoneIKESA() ikev2.SecurityAssociation {
	return ikev2.SecurityAssociation{Proposals: []ikev2.Proposal{{
		Number:     1,
		ProtocolID: ikev2.ProtocolIKE,
		Transforms: []ikev2.Transform{
			{Type: ikev2.TransformENCR, ID: ikev2.ENCR_AES_CBC, Attributes: []ikev2.TransformAttribute{ikev2.KeyLengthAttribute(128)}},
			{Type: ikev2.TransformPRF, ID: ikev2.PRF_HMAC_SHA1},
			{Type: ikev2.TransformINTEG, ID: ikev2.INTEG_HMAC_SHA1_96},
			{Type: ikev2.TransformDHRGroup, ID: ikev2.DHGroup1024BitMODP},
		},
	}}}
}

func voWiFiVodafoneChildSA() ikev2.SecurityAssociation {
	proposal := func(number uint8, bits uint16) ikev2.Proposal {
		return ikev2.Proposal{
			Number:     number,
			ProtocolID: ikev2.ProtocolESP,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransformENCR, ID: ikev2.ENCR_AES_CBC, Attributes: []ikev2.TransformAttribute{ikev2.KeyLengthAttribute(bits)}},
				{Type: ikev2.TransformINTEG, ID: ikev2.INTEG_HMAC_SHA1_96},
				{Type: ikev2.TransformESN, ID: ikev2.ESNNo},
			},
		}
	}
	return ikev2.SecurityAssociation{Proposals: []ikev2.Proposal{
		proposal(1, 256),
		proposal(2, 128),
	}}
}

func voWiFiEncryptionName(id uint16) string {
	switch id {
	case ikev2.ENCR_AES_CBC:
		return "AES-CBC"
	case ikev2.ENCR_AES_GCM_16:
		return "AES-GCM-16"
	default:
		return "unknown"
	}
}

func voWiFiIntegrityName(id uint16) string {
	switch id {
	case ikev2.INTEG_HMAC_SHA1_96:
		return "HMAC-SHA1-96"
	case ikev2.INTEG_HMAC_SHA2_256_128:
		return "HMAC-SHA2-256-128"
	default:
		return "none-or-unknown"
	}
}

func formatVoWiFiTrafficSelectors(selectors []swu.TrafficSelectorDiagnostics) string {
	if len(selectors) == 0 {
		return "[]"
	}
	formatted := make([]string, 0, len(selectors))
	for _, selector := range selectors {
		formatted = append(formatted, fmt.Sprintf("%s-%s proto=%d ports=%d-%d",
			selector.StartAddr, selector.EndAddr, selector.IPProtocol, selector.StartPort, selector.EndPort))
	}
	return "[" + strings.Join(formatted, "; ") + "]"
}

func (c *voWiFiRuntimeController) Stop(ctx context.Context) (voWiFiRuntimeStatus, error) {
	if c == nil {
		return voWiFiRuntimeStatus{}, nil
	}
	c.mu.Lock()
	if c.status.Phase == voWiFiPhaseStarting {
		cancel := c.startCancel
		done := c.startDone
		c.status.Phase = voWiFiPhaseStopping
		c.status.Detail = "正在取消 VoWiFi 启动"
		c.status.UpdatedAt = time.Now()
		c.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if done != nil {
			select {
			case <-done:
			case <-ctx.Done():
				return c.Status(), ctx.Err()
			}
		}
		return c.Stop(ctx)
	}
	if c.status.Phase == voWiFiPhaseStopped && !c.radioOff {
		status := c.status
		c.mu.Unlock()
		return status, nil
	}
	c.status.Phase = voWiFiPhaseStopping
	c.status.Detail = "正在注销 IMS 并恢复模块射频"
	c.status.UpdatedAt = time.Now()
	instance, registrar, tunnel := c.instance, c.registrar, c.tunnel
	dataplane, helper, radioOff := c.dataplane, c.helper, c.radioOff
	c.mu.Unlock()

	var stopErr error
	if registrar != nil {
		stopErr = errors.Join(stopErr, registrar.Close(ctx))
	}
	if instance != nil {
		stopErr = errors.Join(stopErr, instance.Stop(ctx))
	} else if tunnel != nil {
		stopErr = errors.Join(stopErr, tunnel.Close(ctx))
	}
	if dataplane != nil {
		stopErr = errors.Join(stopErr, dataplane.Close(ctx))
	}
	if helper != nil {
		stopErr = errors.Join(stopErr, helper.Shutdown(ctx))
	}
	radioStillOff := false
	if radioOff {
		if restoreErr := c.app.setVoWiFiRadio(false); restoreErr != nil {
			stopErr = errors.Join(stopErr, restoreErr)
			radioStillOff = true
		}
	}
	c.mu.Lock()
	c.instance, c.registrar, c.tunnel, c.dataplane, c.helper = nil, nil, nil, nil, nil
	c.radioOff = radioStillOff
	c.startCancel = nil
	c.status = voWiFiRuntimeStatus{
		Phase:      voWiFiPhaseStopped,
		Detail:     "VoWiFi 已停止，模块射频已恢复",
		UpdatedAt:  time.Now(),
		DNSServers: []string{},
		RadioOff:   radioStillOff,
	}
	if stopErr != nil {
		c.status.Error = stopErr.Error()
	}
	if radioStillOff {
		c.status.Phase = voWiFiPhaseError
		c.status.Detail = "VoWiFi 已停止；模块射频仍关闭，请再次停止以重试恢复"
	}
	c.mu.Unlock()
	return c.Status(), stopErr
}

func (c *voWiFiRuntimeController) SendSMS(ctx context.Context, phone, message string) (int, bool, error) {
	if c == nil {
		return 0, false, nil
	}
	c.mu.Lock()
	phase := c.status.Phase
	instance := c.instance
	c.mu.Unlock()
	if phase != voWiFiPhaseReady || instance == nil {
		return 0, phase == voWiFiPhaseStarting || phase == voWiFiPhaseStopping, nil
	}
	outcome, err := instance.SendSMSWithOptions(ctx, phone, message, messaging.SendOptions{})
	if err != nil {
		return 0, true, err
	}
	parts := outcome.PartsTotal
	if parts <= 0 {
		parts = outcome.Parts
	}
	if parts <= 0 {
		parts = 1
	}
	return parts, true, nil
}

func (c *voWiFiRuntimeController) BlocksModem() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.status.Phase {
	case voWiFiPhaseStarting, voWiFiPhaseReady, voWiFiPhaseStopping:
		return true
	default:
		return false
	}
}

func (c *voWiFiRuntimeController) setStartingDetail(detail string) {
	c.mu.Lock()
	if c.status.Phase == voWiFiPhaseStarting {
		c.status.Detail = detail
		c.status.UpdatedAt = time.Now()
	}
	c.mu.Unlock()
}

func (c *voWiFiRuntimeController) setRadioOff(radioOff bool) {
	c.mu.Lock()
	c.radioOff = radioOff
	c.status.RadioOff = radioOff
	c.status.UpdatedAt = time.Now()
	c.mu.Unlock()
}

func (c *voWiFiRuntimeController) finishStartError(err error, canceled bool) {
	c.mu.Lock()
	c.startCancel = nil
	c.instance, c.registrar, c.tunnel, c.dataplane, c.helper = nil, nil, nil, nil, nil
	c.status.UpdatedAt = time.Now()
	c.status.DNSServers = []string{}
	if canceled {
		c.status.Phase = voWiFiPhaseStopped
		c.status.Detail = "VoWiFi 启动已取消"
		c.status.Error = ""
	} else {
		c.status.Phase = voWiFiPhaseError
		c.status.Detail = "VoWiFi 启动失败"
		c.status.Error = err.Error()
		log.Printf("VoWiFi start failed: %v", err)
	}
	c.mu.Unlock()
}

func (c *voWiFiRuntimeController) recordStartCleanupError(cleanupErr error, radioStillOff bool) {
	if cleanupErr == nil {
		return
	}
	c.mu.Lock()
	c.radioOff = radioStillOff
	c.status.RadioOff = radioStillOff
	cleanupMessage := fmt.Errorf("VoWiFi cleanup: %w", cleanupErr)
	if c.status.Error == "" {
		c.status.Error = cleanupMessage.Error()
	} else {
		c.status.Error = errors.Join(errors.New(c.status.Error), cleanupMessage).Error()
	}
	if radioStillOff {
		c.status.Detail = "VoWiFi 启动失败；模块射频仍关闭，请点击停止重试恢复"
	}
	c.status.UpdatedAt = time.Now()
	c.mu.Unlock()
	log.Printf("VoWiFi start cleanup failed: %v", cleanupErr)
}

func (a *app) setVoWiFiRadio(disabled bool) error {
	command := "AT+CFUN=1"
	label := "restore module radio"
	if disabled {
		command = "AT+CFUN=4"
		label = "disable module radio"
	}
	response, err := a.runATCommand(command, 12*time.Second)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if !atProbeSucceeded(response) {
		return fmt.Errorf("%s: %s", label, strings.TrimSpace(response))
	}
	return nil
}

func (a *app) readVoWiFiUSIMAID() (string, error) {
	aids, err := a.readVoWiFiAIDs()
	if err != nil {
		return "", err
	}
	for _, aid := range aids {
		if len(aid) > 7 && strings.HasPrefix(strings.ToUpper(hex.EncodeToString(aid)), "A0000000871002") {
			return strings.ToUpper(hex.EncodeToString(aid)), nil
		}
	}
	return "", errors.New("full USIM AID was not found")
}

func voWiFiReadinessFailure(readiness voWiFiReadiness) string {
	var failures []string
	for _, check := range readiness.Checks {
		if check.Required && !check.OK {
			failures = append(failures, check.Label+": "+check.Detail)
		}
	}
	if len(failures) == 0 {
		return "VoWiFi readiness check failed"
	}
	return strings.Join(failures, "; ")
}

func (m *voWiFiTrackingTunnelManager) EstablishTunnel(ctx context.Context, cfg swu.TunnelConfig) (swu.TunnelSession, error) {
	if m == nil || m.base == nil {
		return nil, errors.New("VoWiFi tunnel manager is unavailable")
	}
	session, err := m.base.EstablishTunnel(ctx, cfg)
	if err != nil {
		return nil, err
	}
	result := session.Result()
	log.Printf("VoWiFi ePDG tunnel established: inner=%s dns=%v pcscf=%v epdg=%s child_sa=%s", result.LocalInnerIP, result.DNSServers, result.PCSCFServers, result.EPDGAddress, result.ChildSAIdentifier)
	if prober, ok := session.(swu.IKELivenessProber); ok {
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		probeErr := prober.ProbeIKELiveness(probeCtx)
		cancel()
		if probeErr != nil {
			log.Printf("VoWiFi post-CHILD_SA IKE DPD probe failed over UDP/4500: %v", probeErr)
		} else {
			log.Printf("VoWiFi post-CHILD_SA IKE DPD probe succeeded over UDP/4500")
		}
	}
	if os.Getenv("DJONEHUB_VOWIFI_REKEY_PROBE") == "1" {
		controller, ok := session.(swu.ChildSARekeyController)
		if !ok {
			log.Printf("VoWiFi CREATE_CHILD_SA diagnostic skipped: tunnel session cannot rekey")
		} else {
			oldIdentifier := result.ChildSAIdentifier
			rekeyCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			rekeyed, rekeyErr := controller.RekeyChildSA(rekeyCtx)
			cancel()
			if rekeyErr != nil {
				log.Printf("VoWiFi CREATE_CHILD_SA diagnostic failed: %v", rekeyErr)
			} else {
				result = rekeyed
				log.Printf("VoWiFi CREATE_CHILD_SA diagnostic succeeded: old_child_sa=%s new_child_sa=%s", oldIdentifier, result.ChildSAIdentifier)
			}
		}
	}
	probeVoWiFiSmallESP(ctx, session, result)
	m.mu.Lock()
	m.last = session
	m.mu.Unlock()
	return session, nil
}

func probeVoWiFiSmallESP(ctx context.Context, session swu.TunnelSession, result swu.TunnelResult) {
	if len(result.DNSServers) == 0 {
		log.Printf("VoWiFi small ESP DNS probe skipped: ePDG supplied no DNS server")
		return
	}
	host := strings.TrimSpace(result.EPDGAddress)
	if parsedHost, _, err := net.SplitHostPort(parseHostPortTarget(host, 53)); err == nil {
		host = strings.Trim(parsedHost, "[]")
	}
	if host == "" || net.ParseIP(host) != nil {
		host = "epdg.epc.mnc015.mcc234.pub.3gppnetwork.org"
	}
	host = strings.TrimSuffix(host, ".") + "."
	before := voWiFiSessionPacketStats(session)
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	addresses, probeErr := voiceclient.DNSResolverForServers(result.DNSServers[:1], 3*time.Second).LookupIPAddr(probeCtx, host)
	cancel()
	after := voWiFiSessionPacketStats(session)
	log.Printf("VoWiFi small ESP DNS probe: host=%s dns=%s answers=%d error=%v inner_out_delta=%d esp_out_delta=%d inner_in_delta=%d esp_in_delta=%d",
		host, result.DNSServers[0], len(addresses), probeErr,
		after.OutboundInnerPackets-before.OutboundInnerPackets,
		after.OutboundESPPackets-before.OutboundESPPackets,
		after.InboundInnerPackets-before.InboundInnerPackets,
		after.InboundESPPackets-before.InboundESPPackets)
}

func voWiFiSessionPacketStats(session swu.TunnelSession) swu.PacketTunnelStats {
	if provider, ok := session.(interface{ PacketStats() swu.PacketTunnelStats }); ok {
		return provider.PacketStats()
	}
	return swu.PacketTunnelStats{}
}

func (m *voWiFiTrackingTunnelManager) Result() swu.TunnelResult {
	if m == nil {
		return swu.TunnelResult{}
	}
	m.mu.Lock()
	session := m.last
	m.mu.Unlock()
	if session == nil {
		return swu.TunnelResult{}
	}
	return session.Result()
}

func (m *voWiFiTrackingTunnelManager) PacketStats() swu.PacketTunnelStats {
	if m == nil {
		return swu.PacketTunnelStats{}
	}
	m.mu.Lock()
	session := m.last
	m.mu.Unlock()
	if provider, ok := session.(interface{ PacketStats() swu.PacketTunnelStats }); ok {
		return provider.PacketStats()
	}
	return swu.PacketTunnelStats{}
}

func logVoWiFiPacketStats(reason string, stats swu.PacketTunnelStats) {
	log.Printf("VoWiFi dataplane stats after %s: inner_out=%d esp_out=%d inner_in=%d esp_in=%d out_errors=%d in_errors=%d invalid_drops=%d replay_drops=%d",
		reason,
		stats.OutboundInnerPackets,
		stats.OutboundESPPackets,
		stats.InboundInnerPackets,
		stats.InboundESPPackets,
		stats.OutboundErrors,
		stats.InboundErrors,
		stats.InvalidDrops,
		stats.ReplayDrops,
	)
}

func (m *voWiFiTrackingTunnelManager) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	session := m.last
	m.last = nil
	m.mu.Unlock()
	if session == nil {
		return nil
	}
	return session.Close(ctx)
}

func (m *voWiFiIMSRegistrar) RegisterIMS(ctx context.Context, cfg runtimehost.IMSRegistrationConfig) (runtimehost.IMSRegistrationResult, error) {
	targets, err := resolveVoWiFiPCSCFTargets(ctx, cfg, m.helper)
	if err != nil {
		return runtimehost.IMSRegistrationResult{}, err
	}
	installer := &voWiFiMacSecurityInstaller{helper: m.helper}
	var attemptErrors []error
	for _, target := range targets {
		wire := runtimehost.WireIMSRegistrar{
			Network:                "udp",
			ServerAddr:             target,
			LocalAddr:              net.JoinHostPort(cfg.Tunnel.LocalInnerIP, strconvItoaVoWiFi(voiceclient.DefaultSecurityPortC)),
			ContactHost:            cfg.Tunnel.LocalInnerIP,
			ContactPort:            voiceclient.DefaultSecurityPortC,
			Timeout:                45 * time.Second,
			Expires:                3600,
			KeepaliveInterval:      25 * time.Second,
			RefreshRetryInterval:   30 * time.Second,
			RecoveryBackoffInitial: 5 * time.Second,
			RecoveryBackoffMax:     2 * time.Minute,
			UserAgent:              "DJOneHub-mac/1.0",
			SecurityPlanInstaller:  installer,
			SMSFactory: func(_ runtimehost.IMSRegistrationConfig, profile voiceclient.IMSProfile, binding voiceclient.RegistrationBinding, transport voiceclient.SIPRequestTransport) messaging.SMSTransport {
				return messaging.IMSSMSTransport{
					Transport:    transport,
					Profile:      profile,
					Registration: binding,
					Domain:       profile.Domain,
					UserAgent:    "DJOneHub-mac/1.0",
					SMSC:         cfg.Profile.SMSC,
				}
			},
		}
		result, registerErr := wire.RegisterIMS(ctx, cfg)
		if registerErr != nil {
			attemptErrors = append(attemptErrors, fmt.Errorf("P-CSCF %s: %w", target, registerErr))
			_ = installer.Cleanup(context.Background())
			continue
		}
		m.mu.Lock()
		m.close = result.Close
		m.pcscf = target
		m.closed = false
		m.mu.Unlock()
		result.Close = m.Close
		return result, nil
	}
	return runtimehost.IMSRegistrationResult{}, errors.Join(attemptErrors...)
}

func (m *voWiFiIMSRegistrar) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closed {
		err := m.closeErr
		m.mu.Unlock()
		return err
	}
	m.closed = true
	closeRegistration := m.close
	m.mu.Unlock()
	var err error
	if closeRegistration != nil {
		err = closeRegistration(ctx)
	}
	m.mu.Lock()
	m.closeErr = err
	m.mu.Unlock()
	return err
}

func (m *voWiFiIMSRegistrar) PCSCF() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pcscf
}

func resolveVoWiFiPCSCFTargets(ctx context.Context, cfg runtimehost.IMSRegistrationConfig, helper *voWiFiPrivilegedHelper) ([]string, error) {
	if helper == nil {
		return nil, errors.New("VoWiFi route helper is unavailable")
	}
	localIP, err := netip.ParseAddr(strings.TrimSpace(cfg.Tunnel.LocalInnerIP))
	if err != nil {
		return nil, fmt.Errorf("invalid ePDG inner IP: %w", err)
	}
	directTargets := voWiFiDirectPCSCFTargets(cfg.Tunnel.PCSCFServers, localIP)
	for _, target := range directTargets {
		host, _, splitErr := net.SplitHostPort(target)
		if splitErr != nil {
			continue
		}
		address, parseErr := netip.ParseAddr(strings.Trim(host, "[]"))
		if parseErr != nil {
			continue
		}
		if routeErr := helper.AddRoute(ctx, address.String()); routeErr != nil {
			return nil, fmt.Errorf("route P-CSCF %s: %w", address, routeErr)
		}
	}
	if len(directTargets) > 0 {
		return directTargets, nil
	}
	resolver := voiceclient.NetSIPResolver{DNSServers: append([]string(nil), cfg.Tunnel.DNSServers...), Timeout: 8 * time.Second}
	var candidates []string
	if cfg.Prepared != nil {
		candidates = append(candidates, cfg.Prepared.PCSCFFQDNs...)
	}
	mnc := strings.TrimSpace(cfg.Profile.MNC)
	for len(mnc) < 3 {
		mnc = "0" + mnc
	}
	derived := fmt.Sprintf("pcscf.ims.mnc%s.mcc%s.3gppnetwork.org", mnc, cfg.Profile.MCC)
	candidates = appendUniqueVoWiFi(candidates, derived)
	var targets []string
	var resolveErrors []error
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(strings.TrimSuffix(candidate, "."))
		if candidate == "" {
			continue
		}
		uri := candidate
		if !strings.HasPrefix(strings.ToLower(uri), "sip:") && !strings.HasPrefix(strings.ToLower(uri), "sips:") {
			uri = "sip:" + uri
		}
		resolved, resolveErr := resolver.ResolveSIPServers(ctx, "udp", uri)
		if resolveErr != nil {
			resolveErrors = append(resolveErrors, fmt.Errorf("%s: %w", candidate, resolveErr))
			continue
		}
		for _, target := range resolved {
			host, port, splitErr := net.SplitHostPort(target)
			if splitErr != nil {
				continue
			}
			address, parseErr := netip.ParseAddr(strings.Trim(host, "[]"))
			if parseErr != nil || address.Is4() != localIP.Is4() {
				continue
			}
			address = address.Unmap()
			if fakeVoWiFiIP(net.IP(address.AsSlice())) {
				continue
			}
			if routeErr := helper.AddRoute(ctx, address.String()); routeErr != nil {
				resolveErrors = append(resolveErrors, fmt.Errorf("route P-CSCF %s: %w", address, routeErr))
				continue
			}
			targets = appendUniqueVoWiFi(targets, net.JoinHostPort(address.String(), port))
		}
		if len(targets) == 0 {
			resolveErrors = append(resolveErrors, fmt.Errorf("%s: DNS returned no usable IP address (%v)", candidate, resolved))
		}
	}
	if len(targets) == 0 {
		if len(resolveErrors) > 0 {
			return nil, errors.Join(resolveErrors...)
		}
		return nil, errors.New("IMS DNS returned no P-CSCF address matching the ePDG inner IP family")
	}
	return targets, nil
}

func voWiFiDirectPCSCFTargets(servers []string, localIP netip.Addr) []string {
	var targets []string
	for _, server := range servers {
		address, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(server), "[]"))
		if err != nil || address.Is4() != localIP.Is4() {
			continue
		}
		address = address.Unmap()
		if address.IsUnspecified() || address.IsLoopback() || address.IsMulticast() || fakeVoWiFiIP(net.IP(address.AsSlice())) {
			continue
		}
		targets = appendUniqueVoWiFi(targets, net.JoinHostPort(address.String(), strconvItoaVoWiFi(voWiFiDefaultPCSCFPort)))
	}
	return targets
}

func appendUniqueVoWiFi(items []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return items
	}
	for _, existing := range items {
		if strings.EqualFold(strings.TrimSpace(existing), value) {
			return items
		}
	}
	return append(items, value)
}

func strconvItoaVoWiFi(value int) string {
	return fmt.Sprintf("%d", value)
}
