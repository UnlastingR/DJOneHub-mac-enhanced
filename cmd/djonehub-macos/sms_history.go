package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

const (
	maxSMSHistoryItems = 500
	maxSMSHistoryBytes = 10 << 20
)

func (a *app) loadSMSHistoryLocked() error {
	if a.smsHistoryLoaded {
		return nil
	}
	if a.demo {
		a.smsHistoryLoaded = true
		return nil
	}
	if a.smsHistoryPath == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("locate SMS history directory: %w", err)
		}
		a.smsHistoryPath = filepath.Join(configDir, "DJOneHub", "sms-history.json")
	}
	data, err := os.ReadFile(a.smsHistoryPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			a.sms = normalizeSMSHistory(a.sms)
			if err := a.persistSMSHistoryLocked(); err != nil {
				return err
			}
			a.smsHistoryLoaded = true
			return nil
		}
		return fmt.Errorf("read SMS history: %w", err)
	}
	if len(data) > maxSMSHistoryBytes {
		return fmt.Errorf("SMS history file exceeds %d bytes", maxSMSHistoryBytes)
	}
	if err := os.Chmod(a.smsHistoryPath, 0o600); err != nil {
		return fmt.Errorf("protect SMS history permissions: %w", err)
	}
	var stored []receivedSMS
	if len(data) > 0 {
		if err := json.Unmarshal(data, &stored); err != nil {
			return fmt.Errorf("parse SMS history: %w", err)
		}
	}
	a.sms = normalizeSMSHistory(append(stored, a.sms...))
	a.smsHistoryLoaded = true
	return nil
}

func (a *app) persistSMSHistoryLocked() error {
	if a.demo {
		return nil
	}
	if a.smsHistoryPath == "" {
		return errors.New("SMS history path is unavailable")
	}
	if err := os.MkdirAll(filepath.Dir(a.smsHistoryPath), 0o700); err != nil {
		return fmt.Errorf("create SMS history directory: %w", err)
	}
	data, err := json.MarshalIndent(a.sms, "", "  ")
	if err != nil {
		return fmt.Errorf("encode SMS history: %w", err)
	}
	if len(data) > maxSMSHistoryBytes {
		return fmt.Errorf("SMS history exceeds %d bytes", maxSMSHistoryBytes)
	}
	temporary := a.smsHistoryPath + ".tmp"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return fmt.Errorf("write SMS history: %w", err)
	}
	if err := os.Rename(temporary, a.smsHistoryPath); err != nil {
		return fmt.Errorf("replace SMS history: %w", err)
	}
	if err := os.Chmod(a.smsHistoryPath, 0o600); err != nil {
		return fmt.Errorf("protect SMS history permissions: %w", err)
	}
	return nil
}

func normalizeSMSHistory(items []receivedSMS) []receivedSMS {
	seen := make(map[string]bool, len(items))
	normalized := make([]receivedSMS, 0, len(items))
	for _, item := range items {
		if item.Code == "" {
			item.Code = extractSMSCode(item.Content)
		}
		key := smsCacheKey(item)
		if seen[key] {
			continue
		}
		seen[key] = true
		normalized = append(normalized, item)
	}
	sort.SliceStable(normalized, func(i, j int) bool {
		return normalized[i].Timestamp.After(normalized[j].Timestamp)
	})
	if len(normalized) > maxSMSHistoryItems {
		normalized = normalized[:maxSMSHistoryItems]
	}
	if normalized == nil {
		return []receivedSMS{}
	}
	return normalized
}
