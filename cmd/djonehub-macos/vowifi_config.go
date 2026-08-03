package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/iniwex5/vohive/internal/simaid"
	internalvowifi "github.com/iniwex5/vohive/internal/vowifi"
)

const (
	defaultVoWiFiProxyAddress = "127.0.0.1:7890"
	defaultVoWiFiProxyNode    = "\U0001F1EC\U0001F1E7\u82F1\u56FD-VoWiFi-via-RS-VLESS"
	defaultVoWiFiMCC          = "234"
	defaultVoWiFiMNC          = "15"
	defaultVoWiFiEPDG         = "epdg.epc.mnc015.mcc234.pub.3gppnetwork.org"
	defaultClashController    = "http://127.0.0.1:9090"
)

var usbCSIMResponsePattern = regexp.MustCompile(`(?i)\+CSIM:\s*\d+\s*,\s*"?([0-9a-f]+)"?`)

type voWiFiSettings struct {
	ProxyAddress    string `json:"proxy_address"`
	ProxyNode       string `json:"proxy_node"`
	MCC             string `json:"mcc"`
	MNC             string `json:"mnc"`
	EPDG            string `json:"epdg"`
	ClashController string `json:"clash_controller"`
	ClashSecret     string `json:"clash_secret,omitempty"`
	AutoStart       bool   `json:"auto_start"`
}

type voWiFiPublicSettings struct {
	ProxyAddress    string `json:"proxy_address"`
	ProxyNode       string `json:"proxy_node"`
	MCC             string `json:"mcc"`
	MNC             string `json:"mnc"`
	EPDG            string `json:"epdg"`
	ClashController string `json:"clash_controller"`
	ClashSecretSet  bool   `json:"clash_secret_set"`
	AutoStart       bool   `json:"auto_start"`
}

type voWiFiReadinessCheck struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	OK       bool   `json:"ok"`
	Required bool   `json:"required"`
	Detail   string `json:"detail"`
}

type voWiFiReadinessProfile struct {
	HomePLMN string   `json:"home_plmn"`
	IMSI     string   `json:"imsi"`
	IMEI     string   `json:"imei"`
	USIMAID  string   `json:"usim_aid"`
	ISIM     bool     `json:"isim"`
	EPDG     string   `json:"epdg"`
	EPDGIPs  []string `json:"epdg_ips"`
}

type voWiFiReadiness struct {
	Ready          bool                   `json:"ready"`
	CheckedAt      time.Time              `json:"checked_at"`
	Settings       voWiFiSettings         `json:"-"`
	PublicSettings voWiFiPublicSettings   `json:"settings"`
	Profile        voWiFiReadinessProfile `json:"profile"`
	Checks         []voWiFiReadinessCheck `json:"checks"`
}

func defaultVoWiFiSettings() voWiFiSettings {
	return voWiFiSettings{
		ProxyAddress:    defaultVoWiFiProxyAddress,
		ProxyNode:       defaultVoWiFiProxyNode,
		MCC:             defaultVoWiFiMCC,
		MNC:             defaultVoWiFiMNC,
		EPDG:            defaultVoWiFiEPDG,
		ClashController: defaultClashController,
	}
}

func normalizeVoWiFiSettings(settings voWiFiSettings) (voWiFiSettings, error) {
	defaults := defaultVoWiFiSettings()
	settings.ProxyAddress = strings.TrimSpace(settings.ProxyAddress)
	settings.ProxyNode = strings.TrimSpace(settings.ProxyNode)
	settings.MCC = strings.TrimSpace(settings.MCC)
	settings.MNC = strings.TrimSpace(settings.MNC)
	settings.EPDG = strings.TrimSpace(strings.TrimSuffix(settings.EPDG, "."))
	settings.ClashController = strings.TrimRight(strings.TrimSpace(settings.ClashController), "/")
	settings.ClashSecret = strings.TrimSpace(settings.ClashSecret)
	if settings.ProxyAddress == "" {
		settings.ProxyAddress = defaults.ProxyAddress
	}
	if settings.ProxyNode == "" {
		settings.ProxyNode = defaults.ProxyNode
	}
	if settings.MCC == "" {
		settings.MCC = defaults.MCC
	}
	if settings.MNC == "" {
		settings.MNC = defaults.MNC
	}
	if settings.EPDG == "" {
		settings.EPDG = defaults.EPDG
	}
	if settings.ClashController == "" {
		settings.ClashController = defaults.ClashController
	}
	if _, _, err := net.SplitHostPort(settings.ProxyAddress); err != nil {
		return settings, fmt.Errorf("invalid proxy address: %w", err)
	}
	if len(settings.MCC) != 3 || !asciiDigits(settings.MCC) {
		return settings, errors.New("MCC must contain three digits")
	}
	if (len(settings.MNC) != 2 && len(settings.MNC) != 3) || !asciiDigits(settings.MNC) {
		return settings, errors.New("MNC must contain two or three digits")
	}
	if strings.ContainsAny(settings.EPDG, " /\\") {
		return settings, errors.New("invalid ePDG host")
	}
	if settings.ClashController != defaultClashController {
		return settings, errors.New("Clash controller must remain local")
	}
	if len(settings.ClashSecret) > 1024 || strings.ContainsAny(settings.ClashSecret, "\r\n") {
		return settings, errors.New("invalid Clash API secret")
	}
	return settings, nil
}

func publicVoWiFiSettings(settings voWiFiSettings) voWiFiPublicSettings {
	return voWiFiPublicSettings{
		ProxyAddress:    settings.ProxyAddress,
		ProxyNode:       settings.ProxyNode,
		MCC:             settings.MCC,
		MNC:             settings.MNC,
		EPDG:            settings.EPDG,
		ClashController: settings.ClashController,
		ClashSecretSet:  settings.ClashSecret != "",
		AutoStart:       settings.AutoStart,
	}
}

func (a *app) voWiFiSettingsSnapshot() (voWiFiSettings, error) {
	a.voWiFiMu.Lock()
	defer a.voWiFiMu.Unlock()
	if err := a.loadVoWiFiSettingsLocked(); err != nil {
		return voWiFiSettings{}, err
	}
	return a.voWiFiSettings, nil
}

func (a *app) loadVoWiFiSettingsLocked() error {
	if a.voWiFiSettingsLoaded {
		return nil
	}
	settings := defaultVoWiFiSettings()
	if a.voWiFiSettingsPath == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		a.voWiFiSettingsPath = filepath.Join(configDir, "DJOneHub", "vowifi-settings.json")
	}
	data, readErr := os.ReadFile(a.voWiFiSettingsPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if readErr == nil {
		if len(data) > 64<<10 {
			return errors.New("VoWiFi settings file is too large")
		}
		if err := json.Unmarshal(data, &settings); err != nil {
			return fmt.Errorf("parse VoWiFi settings: %w", err)
		}
	}
	normalized, err := normalizeVoWiFiSettings(settings)
	if err != nil {
		return err
	}
	a.voWiFiSettings = normalized
	a.voWiFiSettingsLoaded = true
	if errors.Is(readErr, os.ErrNotExist) {
		return a.persistVoWiFiSettingsLocked()
	}
	return nil
}

func (a *app) persistVoWiFiSettingsLocked() error {
	if a.voWiFiSettingsPath == "" {
		return errors.New("VoWiFi settings path is unavailable")
	}
	if err := os.MkdirAll(filepath.Dir(a.voWiFiSettingsPath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a.voWiFiSettings, "", "  ")
	if err != nil {
		return err
	}
	temporary := a.voWiFiSettingsPath + ".tmp"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(temporary, a.voWiFiSettingsPath); err != nil {
		return err
	}
	return os.Chmod(a.voWiFiSettingsPath, 0o600)
}

func (a *app) getVoWiFiSettings(w http.ResponseWriter, _ *http.Request) {
	settings, err := a.voWiFiSettingsSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, publicVoWiFiSettings(settings))
}

func (a *app) saveVoWiFiSettings(w http.ResponseWriter, r *http.Request) {
	var settings voWiFiSettings
	if !decodeJSON(w, r, &settings) {
		return
	}
	current, err := a.voWiFiSettingsSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if strings.TrimSpace(settings.ClashSecret) == "" {
		settings.ClashSecret = current.ClashSecret
	}
	normalized, err := normalizeVoWiFiSettings(settings)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.voWiFiMu.Lock()
	if err := a.loadVoWiFiSettingsLocked(); err == nil {
		a.voWiFiSettings = normalized
		err = a.persistVoWiFiSettingsLocked()
	}
	a.voWiFiMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, publicVoWiFiSettings(normalized))
}

func (a *app) getVoWiFiReadiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	result := a.checkVoWiFiReadiness(ctx)
	writeJSON(w, http.StatusOK, result)
}

func (a *app) checkVoWiFiReadiness(ctx context.Context) voWiFiReadiness {
	a.voWiFiCheckMu.Lock()
	defer a.voWiFiCheckMu.Unlock()
	result := voWiFiReadiness{CheckedAt: time.Now(), Checks: []voWiFiReadinessCheck{}}
	settings, err := a.voWiFiSettingsSnapshot()
	if err != nil {
		result.Checks = append(result.Checks, readinessCheck("settings", "VoWiFi \u914D\u7F6E", false, true, err.Error()))
		return result
	}
	result.Settings = settings
	result.PublicSettings = publicVoWiFiSettings(settings)
	result.Profile.EPDG = settings.EPDG
	result.Checks = append(result.Checks, readinessCheck("settings", "VoWiFi \u914D\u7F6E", true, true, settings.ProxyNode))

	imsi, imsiErr := a.readVoWiFiIMSI()
	if imsiErr == nil {
		result.Profile.IMSI = maskIdentifier(imsi, 6, 3)
		result.Profile.HomePLMN = settings.MCC + "/" + settings.MNC
		imsiErr = validateHomePLMN(imsi, settings.MCC, settings.MNC)
	}
	result.Checks = append(result.Checks, readinessCheck("sim", "SIM \u5F52\u5C5E\u7F51", imsiErr == nil, true, detailOr(imsiErr, settings.MCC+"/"+settings.MNC)))

	imei, imeiErr := a.readVoWiFiIMEI()
	if imeiErr == nil {
		result.Profile.IMEI = maskIdentifier(imei, 4, 3)
	}
	result.Checks = append(result.Checks, readinessCheck("imei", "\u6A21\u5757 IMEI", imeiErr == nil, true, detailOr(imeiErr, result.Profile.IMEI)))

	aids, aidErr := a.readVoWiFiAIDs()
	var usimAID string
	for _, aid := range aids {
		switch {
		case simaid.IsUSIM(aid) && usimAID == "":
			usimAID = strings.ToUpper(hex.EncodeToString(aid))
		case simaid.IsISIM(aid):
			result.Profile.ISIM = true
		}
	}
	if aidErr == nil && usimAID == "" {
		aidErr = errors.New("USIM AID was not found")
	}
	result.Profile.USIMAID = usimAID
	result.Checks = append(result.Checks, readinessCheck("usim", "USIM \u57FA\u672C\u901A\u9053", aidErr == nil, true, detailOr(aidErr, usimAID)))
	isimDetail := "\u672A\u53D1\u73B0\uFF0C\u5C06\u4ECE IMSI \u63A8\u5BFC IMS \u8EAB\u4EFD"
	if result.Profile.ISIM {
		isimDetail = "\u5DF2\u53D1\u73B0 ISIM"
	}
	result.Checks = append(result.Checks, readinessCheck("isim", "ISIM", true, false, isimDetail))

	relay, proxyErr := internalvowifi.ProbeSOCKS5UDP(ctx, settings.ProxyAddress, 5*time.Second)
	result.Checks = append(result.Checks, readinessCheck("proxy", "SOCKS5 UDP ASSOCIATE", proxyErr == nil, true, detailOr(proxyErr, "relay "+relay)))

	ips, dnsErr := resolveRealEPDG(ctx, settings.EPDG)
	result.Profile.EPDGIPs = ips
	result.Checks = append(result.Checks, readinessCheck("dns", "ePDG \u771F\u5B9E DNS", dnsErr == nil, true, detailOr(dnsErr, strings.Join(ips, ", "))))

	ruleDetail, ruleErr := verifyClashVoWiFiRule(ctx, settings)
	result.Checks = append(result.Checks, readinessCheck("clash_rule", "Clash VoWiFi \u89C4\u5219", ruleErr == nil, true, detailOr(ruleErr, ruleDetail)))

	policy, policyErr := a.cellularPolicyStatus()
	forceOff := policyErr == nil && policy.ForceOff
	if policyErr == nil && !forceOff {
		policyErr = errors.New("4G data force-off is disabled")
	}
	result.Checks = append(result.Checks, readinessCheck("data_off", "\u79FB\u52A8\u6570\u636E\u9632\u6CC4\u6F0F", forceOff, true, detailOr(policyErr, "4G \u6570\u636E\u5DF2\u5F3A\u5236\u5173\u95ED")))

	result.Ready = true
	for _, check := range result.Checks {
		if check.Required && !check.OK {
			result.Ready = false
			break
		}
	}
	return result
}

func readinessCheck(id, label string, ok, required bool, detail string) voWiFiReadinessCheck {
	return voWiFiReadinessCheck{ID: id, Label: label, OK: ok, Required: required, Detail: strings.TrimSpace(detail)}
}

func detailOr(err error, success string) string {
	if err != nil {
		return err.Error()
	}
	return success
}

func (a *app) readVoWiFiIMSI() (string, error) {
	response, err := a.runATCommand("AT+CIMI", 5*time.Second)
	if err != nil {
		return "", err
	}
	return parseATNumericIdentifier(response, 5, 15)
}

func (a *app) readVoWiFiIMEI() (string, error) {
	response, err := a.runATCommand("AT+CGSN", 5*time.Second)
	if err != nil {
		return "", err
	}
	return parseATNumericIdentifier(response, 15, 15)
}

func parseATNumericIdentifier(response string, minLength, maxLength int) (string, error) {
	for _, line := range strings.FieldsFunc(response, func(r rune) bool { return r == '\r' || r == '\n' }) {
		line = strings.Trim(strings.TrimSpace(line), "\"")
		if index := strings.IndexByte(line, ':'); index >= 0 {
			line = strings.Trim(strings.TrimSpace(line[index+1:]), "\"")
		}
		if len(line) >= minLength && len(line) <= maxLength && asciiDigits(line) {
			return line, nil
		}
	}
	return "", errors.New("numeric identifier was not found in AT response")
}

func validateHomePLMN(imsi, mcc, mnc string) error {
	prefix := mcc + mnc
	if !strings.HasPrefix(imsi, prefix) {
		return fmt.Errorf("SIM IMSI does not match configured home PLMN %s/%s", mcc, mnc)
	}
	return nil
}

func maskIdentifier(value string, prefix, suffix int) string {
	if len(value) <= prefix+suffix {
		return value
	}
	return value[:prefix] + strings.Repeat("*", len(value)-prefix-suffix) + value[len(value)-suffix:]
}

func (a *app) readVoWiFiAIDs() ([][]byte, error) {
	a.voWiFiAPDUMu.Lock()
	defer a.voWiFiAPDUMu.Unlock()
	return simaid.ReadDirectoryAIDs(func(apdu []byte) ([]byte, error) {
		response, err := a.transmitVoWiFiBasicAPDULocked(strings.ToUpper(hex.EncodeToString(apdu)))
		if err != nil {
			return nil, err
		}
		return hex.DecodeString(response)
	})
}

func (a *app) transmitVoWiFiBasicAPDULocked(apduHex string) (string, error) {
	if a.modem != nil {
		return a.modem.TransmitBasicAPDU(apduHex)
	}
	apduHex = strings.ToUpper(strings.TrimSpace(apduHex))
	if _, err := hex.DecodeString(apduHex); err != nil {
		return "", err
	}
	send := func(command string) (string, error) {
		bytes, _ := hex.DecodeString(command)
		lengths := []int{len(command), len(bytes)}
		var lastErr error
		for index, length := range lengths {
			response, err := a.runATCommand(fmt.Sprintf("AT+CSIM=%d,\"%s\"", length, command), 8*time.Second)
			if err != nil {
				lastErr = err
				continue
			}
			if strings.Contains(strings.ToUpper(response), "ERROR") {
				lastErr = fmt.Errorf("CSIM returned ERROR")
				continue
			}
			match := usbCSIMResponsePattern.FindStringSubmatch(response)
			if len(match) != 2 {
				lastErr = fmt.Errorf("parse CSIM response")
				continue
			}
			parsed := strings.ToUpper(match[1])
			if index == 0 && parsed == "6700" {
				lastErr = errors.New("CSIM rejected hexadecimal length")
				continue
			}
			return parsed, nil
		}
		return "", lastErr
	}

	current := apduHex
	var accumulated []byte
	for attempt := 0; attempt < 5; attempt++ {
		responseHex, err := send(current)
		if err != nil {
			return "", err
		}
		response, err := hex.DecodeString(responseHex)
		if err != nil || len(response) < 2 {
			return "", errors.New("CSIM returned a short APDU response")
		}
		body := response[:len(response)-2]
		sw1, sw2 := response[len(response)-2], response[len(response)-1]
		accumulated = append(accumulated, body...)
		switch sw1 {
		case 0x61, 0x9F:
			current = fmt.Sprintf("00C00000%02X", sw2)
			continue
		case 0x6C:
			corrected, correctErr := correctBasicAPDULe(current, sw2)
			if correctErr != nil {
				return "", correctErr
			}
			current = corrected
			accumulated = accumulated[:0]
			continue
		default:
			accumulated = append(accumulated, sw1, sw2)
			return strings.ToUpper(hex.EncodeToString(accumulated)), nil
		}
	}
	return "", errors.New("too many CSIM APDU follow-up responses")
}

func correctBasicAPDULe(apduHex string, le byte) (string, error) {
	apdu, err := hex.DecodeString(apduHex)
	if err != nil || len(apdu) < 4 {
		return "", errors.New("cannot correct APDU Le")
	}
	switch {
	case len(apdu) == 4:
		apdu = append(apdu, le)
	case len(apdu) == 5:
		apdu[4] = le
	default:
		lc := int(apdu[4])
		if len(apdu) == 5+lc {
			apdu = append(apdu, le)
		} else if len(apdu) == 6+lc {
			apdu[len(apdu)-1] = le
		} else {
			return "", errors.New("unsupported APDU shape for Le correction")
		}
	}
	return strings.ToUpper(hex.EncodeToString(apdu)), nil
}

func resolveRealEPDG(ctx context.Context, host string) ([]string, error) {
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var result []string
	for _, address := range addresses {
		value := address.IP.String()
		if value == "" || seen[value] {
			continue
		}
		if fakeVoWiFiIP(address.IP) {
			return nil, fmt.Errorf("ePDG resolved to Clash Fake-IP %s", value)
		}
		seen[value] = true
		result = append(result, value)
	}
	if len(result) == 0 {
		return nil, errors.New("ePDG DNS returned no addresses")
	}
	sort.Strings(result)
	return result, nil
}

func fakeVoWiFiIP(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("fdfe:dcba:9876::/48"),
	}
	for _, prefix := range prefixes {
		if prefix.Contains(address.Unmap()) || prefix.Contains(address) {
			return true
		}
	}
	return false
}

func verifyClashVoWiFiRule(ctx context.Context, settings voWiFiSettings) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, settings.ClashController+"/rules", nil)
	if err != nil {
		return "", err
	}
	if settings.ClashSecret != "" {
		request.Header.Set("Authorization", "Bearer "+settings.ClashSecret)
	}
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{Proxy: nil}}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Clash controller returned HTTP %d", response.StatusCode)
	}
	var payload struct {
		Rules []struct {
			Type    string `json:"type"`
			Payload string `json:"payload"`
			Proxy   string `json:"proxy"`
		} `json:"rules"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return "", err
	}
	for _, rule := range payload.Rules {
		if strings.EqualFold(rule.Type, "DomainSuffix") && strings.EqualFold(rule.Payload, "3gppnetwork.org") {
			if rule.Proxy != settings.ProxyNode {
				return "", fmt.Errorf("3gppnetwork.org routes to %s instead of %s", rule.Proxy, settings.ProxyNode)
			}
			return rule.Payload + " -> " + rule.Proxy, nil
		}
	}
	return "", errors.New("3gppnetwork.org VoWiFi rule was not found")
}

func asciiDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func parseSMSC(response string) string {
	for _, line := range strings.FieldsFunc(response, func(r rune) bool { return r == '\r' || r == '\n' }) {
		if !strings.Contains(strings.ToUpper(line), "+CSCA:") {
			continue
		}
		start := strings.IndexByte(line, '"')
		if start < 0 {
			continue
		}
		end := strings.IndexByte(line[start+1:], '"')
		if end >= 0 {
			return line[start+1 : start+1+end]
		}
	}
	return ""
}

func parseHostPortTarget(value string, defaultPort int) string {
	if _, _, err := net.SplitHostPort(value); err == nil {
		return value
	}
	return net.JoinHostPort(strings.Trim(value, "[]"), strconv.Itoa(defaultPort))
}
