package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type profileAPNConfig struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	APN      string `json:"apn"`
	Username string `json:"username"`
	Password string `json:"password"`
	MMSC     string `json:"mmsc"`
	MMSProxy string `json:"mms_proxy"`
	MMSPort  string `json:"mms_port"`
	MCC      string `json:"mcc"`
	MNC      string `json:"mnc"`
	APNType  string `json:"apn_type"`
	PDPType  string `json:"pdp_type"`
	AuthType int    `json:"auth_type"`
}

type profileAPNSettings struct {
	SelectedID string             `json:"selected_id"`
	Configs    []profileAPNConfig `json:"configs"`
}

func (a *app) loadProfileAPNsLocked() error {
	if a.profileAPNsLoaded {
		return nil
	}
	if a.profileAPNsPath == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("locate APN config directory: %w", err)
		}
		a.profileAPNsPath = filepath.Join(configDir, "DJOneHub", "profile-apns.json")
	}
	profiles := make(map[string]profileAPNSettings)
	data, err := os.ReadFile(a.profileAPNsPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read APN configs: %w", err)
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &profiles); err != nil {
			return fmt.Errorf("parse APN configs: %w", err)
		}
	}
	a.profileAPNs = profiles
	a.profileAPNsLoaded = true
	return nil
}

func (a *app) persistProfileAPNsLocked() error {
	if err := os.MkdirAll(filepath.Dir(a.profileAPNsPath), 0o700); err != nil {
		return fmt.Errorf("create APN config directory: %w", err)
	}
	data, err := json.MarshalIndent(a.profileAPNs, "", "  ")
	if err != nil {
		return fmt.Errorf("encode APN configs: %w", err)
	}
	temporary := a.profileAPNsPath + ".tmp"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return fmt.Errorf("write APN configs: %w", err)
	}
	if err := os.Rename(temporary, a.profileAPNsPath); err != nil {
		return fmt.Errorf("replace APN configs: %w", err)
	}
	return nil
}

func cloneProfileAPNSettings(source map[string]profileAPNSettings) map[string]profileAPNSettings {
	result := make(map[string]profileAPNSettings, len(source))
	for iccid, settings := range source {
		settings.Configs = append([]profileAPNConfig(nil), settings.Configs...)
		result[iccid] = settings
	}
	return result
}

func (a *app) listProfileAPNs(w http.ResponseWriter, _ *http.Request) {
	a.profileAPNMu.Lock()
	defer a.profileAPNMu.Unlock()
	if err := a.loadProfileAPNsLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"profiles": cloneProfileAPNSettings(a.profileAPNs),
	})
}

func (a *app) saveProfileAPN(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ICCID  string           `json:"iccid"`
		Config profileAPNConfig `json:"config"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	body.ICCID = strings.TrimSpace(body.ICCID)
	config := normalizeProfileAPNConfig(body.Config)
	if err := validateProfileAPN(body.ICCID, config); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	a.profileAPNMu.Lock()
	defer a.profileAPNMu.Unlock()
	if err := a.loadProfileAPNsLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	settings := a.profileAPNs[body.ICCID]
	if config.ID == "" {
		config.ID = newProfileAPNID(settings.Configs)
		settings.Configs = append(settings.Configs, config)
	} else {
		index := profileAPNConfigIndex(settings.Configs, config.ID)
		if index < 0 {
			writeError(w, http.StatusNotFound, "APN 配置不存在")
			return
		}
		settings.Configs[index] = config
	}
	a.profileAPNs[body.ICCID] = settings
	if err := a.persistProfileAPNsLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if settings.SelectedID == config.ID {
		a.clearAppliedProfileAPN()
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": config, "settings": settings})
}

func (a *app) deleteProfileAPN(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ICCID string `json:"iccid"`
		ID    string `json:"id"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	body.ICCID = strings.TrimSpace(body.ICCID)
	body.ID = strings.TrimSpace(body.ID)
	if !validICCID(body.ICCID) || body.ID == "" {
		writeError(w, http.StatusBadRequest, "iccid and id are required")
		return
	}

	a.profileAPNMu.Lock()
	defer a.profileAPNMu.Unlock()
	if err := a.loadProfileAPNsLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	settings, ok := a.profileAPNs[body.ICCID]
	if !ok {
		writeError(w, http.StatusNotFound, "APN 配置不存在")
		return
	}
	if settings.SelectedID == body.ID {
		writeError(w, http.StatusConflict, "请先切换到模块默认或其他 APN")
		return
	}
	index := profileAPNConfigIndex(settings.Configs, body.ID)
	if index < 0 {
		writeError(w, http.StatusNotFound, "APN 配置不存在")
		return
	}
	settings.Configs = append(settings.Configs[:index], settings.Configs[index+1:]...)
	if len(settings.Configs) == 0 && settings.SelectedID == "" {
		delete(a.profileAPNs, body.ICCID)
	} else {
		a.profileAPNs[body.ICCID] = settings
	}
	if err := a.persistProfileAPNsLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (a *app) selectProfileAPN(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ICCID string `json:"iccid"`
		ID    string `json:"id"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	body.ICCID = strings.TrimSpace(body.ICCID)
	body.ID = strings.TrimSpace(body.ID)
	if !validICCID(body.ICCID) {
		writeError(w, http.StatusBadRequest, "invalid iccid")
		return
	}

	a.profileAPNMu.Lock()
	if err := a.loadProfileAPNsLocked(); err != nil {
		a.profileAPNMu.Unlock()
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	settings := a.profileAPNs[body.ICCID]
	var selected profileAPNConfig
	if body.ID != "" {
		index := profileAPNConfigIndex(settings.Configs, body.ID)
		if index < 0 {
			a.profileAPNMu.Unlock()
			writeError(w, http.StatusNotFound, "APN 配置不存在")
			return
		}
		selected = settings.Configs[index]
	}
	previousID := settings.SelectedID
	settings.SelectedID = body.ID
	a.profileAPNs[body.ICCID] = settings
	if err := a.persistProfileAPNsLocked(); err != nil {
		a.profileAPNMu.Unlock()
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.profileAPNMu.Unlock()

	activeICCID, err := a.activeModuleICCID()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"selected_id": body.ID,
			"applied":     false,
			"message":     "配置已保存，将在对应 Profile 接管后自动应用",
		})
		return
	}
	if activeICCID != body.ICCID {
		writeJSON(w, http.StatusOK, map[string]any{
			"selected_id": body.ID,
			"applied":     false,
			"message":     "配置已保存，将在对应 Profile 接管后自动应用",
		})
		return
	}

	if body.ID == "" {
		a.clearAppliedProfileAPN()
		if a.demo {
			writeJSON(w, http.StatusOK, map[string]any{"selected_id": "", "applied": true})
			return
		}
		response, rebootErr := a.runATCommand("AT+CFUN=1,1", 3*time.Second)
		if rebootErr != nil && !isExpectedModuleResetError(rebootErr) {
			a.restoreProfileAPNSelection(body.ICCID, previousID)
			writeError(w, http.StatusBadGateway, fmt.Sprintf("恢复模块默认 APN 失败: %v", rebootErr))
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"selected_id":             "",
			"applied":                 true,
			"module_reboot_requested": true,
			"response":                response,
		})
		return
	}

	if err := a.applyProfileAPNConfig(body.ICCID, selected); err != nil {
		a.restoreProfileAPNSelection(body.ICCID, previousID)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"selected_id": body.ID,
		"applied":     true,
	})
}

func (a *app) restoreProfileAPNSelection(iccid, selectedID string) {
	a.profileAPNMu.Lock()
	defer a.profileAPNMu.Unlock()
	if err := a.loadProfileAPNsLocked(); err != nil {
		log.Printf("restore APN selection state: %v", err)
		return
	}
	settings := a.profileAPNs[iccid]
	settings.SelectedID = selectedID
	a.profileAPNs[iccid] = settings
	if err := a.persistProfileAPNsLocked(); err != nil {
		log.Printf("persist restored APN selection state: %v", err)
	}
}

func (a *app) startProfileAPNGuard(ctx context.Context) {
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := a.restoreSelectedProfileAPN(); err != nil {
				log.Printf("restore selected Profile APN: %v", err)
			}
			timer.Reset(15 * time.Second)
		}
	}
}

func (a *app) restoreSelectedProfileAPN() error {
	if a.voWiFiController().BlocksModem() {
		return nil
	}
	iccid, err := a.activeModuleICCID()
	if err != nil || iccid == "" {
		return err
	}

	a.profileAPNMu.Lock()
	if err := a.loadProfileAPNsLocked(); err != nil {
		a.profileAPNMu.Unlock()
		return err
	}
	settings := a.profileAPNs[iccid]
	selectedID := settings.SelectedID
	index := profileAPNConfigIndex(settings.Configs, selectedID)
	if selectedID == "" || index < 0 {
		a.profileAPNMu.Unlock()
		return nil
	}
	config := settings.Configs[index]
	a.profileAPNMu.Unlock()

	if a.profileAPNAlreadyApplied(iccid, selectedID) {
		return nil
	}
	if err := a.applyProfileAPNConfig(iccid, config); err != nil {
		return err
	}
	log.Printf("restored selected Profile APN: iccid=...%s config=%s apn=%s", lastCharacters(iccid, 4), config.Name, config.APN)
	return nil
}

func (a *app) activeModuleICCID() (string, error) {
	if a.demo {
		return "89860123456789012345", nil
	}
	if a.modem != nil {
		iccid := strings.TrimSpace(a.modem.GetFullStatus().ICCID)
		if iccid == "" {
			return "", errors.New("active Profile ICCID is unavailable")
		}
		return iccid, nil
	}
	response, err := a.runATCommand("AT+QCCID", 4*time.Second)
	if err != nil {
		return "", err
	}
	iccid := strings.TrimSpace(parseUSBATPrefixed(response, "+QCCID:"))
	if iccid == "" {
		return "", errors.New("active Profile ICCID is unavailable")
	}
	return iccid, nil
}

func (a *app) applyProfileAPNConfig(iccid string, config profileAPNConfig) error {
	a.apnApplyMu.Lock()
	defer a.apnApplyMu.Unlock()

	activeICCID, err := a.activeModuleICCID()
	if err != nil {
		return fmt.Errorf("读取当前 Profile 失败: %w", err)
	}
	if activeICCID != iccid {
		return errors.New("当前启用的 Profile 已改变，APN 未应用")
	}
	if a.profileAPNAlreadyApplied(iccid, config.ID) {
		return nil
	}
	pdpNumber := map[string]int{"IP": 1, "IPV6": 2, "IPV4V6": 3}[config.PDPType]
	commands := []string{
		fmt.Sprintf(`AT+CGDCONT=1,"%s","%s"`, config.PDPType, config.APN),
		fmt.Sprintf(`AT+QICSGP=1,%d,"%s","%s","%s",%d`, pdpNumber, config.APN, config.Username, config.Password, config.AuthType),
	}
	for _, command := range commands {
		response, err := a.runATCommand(command, 8*time.Second)
		if err != nil {
			return fmt.Errorf("应用 APN %q 失败: %w", config.Name, err)
		}
		if !atProbeSucceeded(response) || atResponseIsError(response) {
			return fmt.Errorf("应用 APN %q 失败: %s", config.Name, strings.TrimSpace(response))
		}
	}
	a.apnAppliedMu.Lock()
	a.apnAppliedICCID = iccid
	a.apnAppliedConfigID = config.ID
	a.apnAppliedMu.Unlock()
	return nil
}

func (a *app) profileAPNAlreadyApplied(iccid, configID string) bool {
	a.apnAppliedMu.Lock()
	defer a.apnAppliedMu.Unlock()
	return a.apnAppliedICCID == iccid && a.apnAppliedConfigID == configID
}

func (a *app) clearAppliedProfileAPN() {
	a.apnAppliedMu.Lock()
	a.apnAppliedICCID = ""
	a.apnAppliedConfigID = ""
	a.apnAppliedMu.Unlock()
}

func normalizeProfileAPNConfig(config profileAPNConfig) profileAPNConfig {
	config.ID = strings.TrimSpace(config.ID)
	config.Name = strings.TrimSpace(config.Name)
	config.APN = strings.TrimSpace(config.APN)
	config.Username = strings.TrimSpace(config.Username)
	config.Password = strings.TrimSpace(config.Password)
	config.MMSC = strings.TrimSpace(config.MMSC)
	config.MMSProxy = strings.TrimSpace(config.MMSProxy)
	config.MMSPort = strings.TrimSpace(config.MMSPort)
	config.MCC = strings.TrimSpace(config.MCC)
	config.MNC = strings.TrimSpace(config.MNC)
	config.PDPType = strings.ToUpper(strings.TrimSpace(config.PDPType))
	if config.PDPType == "" {
		config.PDPType = "IPV4V6"
	}
	parts := strings.Split(config.APNType, ",")
	cleaned := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.ToLower(strings.TrimSpace(part)); part != "" {
			cleaned = append(cleaned, part)
		}
	}
	config.APNType = strings.Join(cleaned, ",")
	return config
}

func validateProfileAPN(iccid string, config profileAPNConfig) error {
	if !validICCID(iccid) {
		return errors.New("invalid iccid")
	}
	if config.ID != "" && !regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`).MatchString(config.ID) {
		return errors.New("invalid APN config id")
	}
	if config.Name == "" || len(config.Name) > 80 {
		return errors.New("APN 名称不能为空且不能超过 80 个字符")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9.-]{1,100}$`).MatchString(config.APN) {
		return errors.New("APN 只能包含字母、数字、点和连字符")
	}
	for label, value := range map[string]string{"用户名": config.Username, "密码": config.Password} {
		if len(value) > 128 || strings.ContainsAny(value, "\"\\\r\n") {
			return fmt.Errorf("%s包含不支持的字符或长度超过 128", label)
		}
	}
	if config.MMSC != "" {
		parsed, err := url.ParseRequestURI(config.MMSC)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return errors.New("MMSC 必须是有效的 HTTP 或 HTTPS 地址")
		}
	}
	if config.MMSProxy != "" && net.ParseIP(config.MMSProxy) == nil && !regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`).MatchString(config.MMSProxy) {
		return errors.New("MMS Proxy 格式无效")
	}
	if config.MMSPort != "" {
		port, err := strconv.Atoi(config.MMSPort)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("MMS Port 必须在 1 到 65535 之间")
		}
	}
	if config.MCC != "" && !regexp.MustCompile(`^\d{3}$`).MatchString(config.MCC) {
		return errors.New("MCC 必须是 3 位数字")
	}
	if config.MNC != "" && !regexp.MustCompile(`^\d{2,3}$`).MatchString(config.MNC) {
		return errors.New("MNC 必须是 2 或 3 位数字")
	}
	if config.APNType != "" && !regexp.MustCompile(`^[a-z0-9_-]+(,[a-z0-9_-]+)*$`).MatchString(config.APNType) {
		return errors.New("APN 类型格式无效")
	}
	if config.PDPType != "IP" && config.PDPType != "IPV6" && config.PDPType != "IPV4V6" {
		return errors.New("PDP 类型必须是 IP、IPV6 或 IPV4V6")
	}
	if config.AuthType < 0 || config.AuthType > 3 {
		return errors.New("认证方式无效")
	}
	return nil
}

func validICCID(iccid string) bool {
	return regexp.MustCompile(`^\d{10,32}$`).MatchString(strings.TrimSpace(iccid))
}

func profileAPNConfigIndex(configs []profileAPNConfig, id string) int {
	for index := range configs {
		if configs[index].ID == id {
			return index
		}
	}
	return -1
}

func newProfileAPNID(configs []profileAPNConfig) string {
	for {
		id := fmt.Sprintf("apn-%x", time.Now().UnixNano())
		if profileAPNConfigIndex(configs, id) < 0 {
			return id
		}
		time.Sleep(time.Nanosecond)
	}
}

func lastCharacters(value string, count int) string {
	if len(value) <= count {
		return value
	}
	return value[len(value)-count:]
}

func isExpectedModuleResetError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToUpper(err.Error())
	return strings.Contains(message, "NO_DEVICE") ||
		strings.Contains(message, "NOT_FOUND") ||
		strings.Contains(message, "TIMED OUT")
}
