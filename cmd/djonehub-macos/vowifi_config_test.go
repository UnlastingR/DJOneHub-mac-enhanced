package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicVoWiFiSettingsDoesNotExposeClashSecret(t *testing.T) {
	public := publicVoWiFiSettings(voWiFiSettings{ClashSecret: "controller-secret"})
	encoded, err := json.Marshal(public)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "controller-secret") {
		t.Fatalf("public settings exposed the Clash secret: %s", encoded)
	}
	if !public.ClashSecretSet {
		t.Fatal("public settings did not report that a Clash secret is configured")
	}
}

func TestVerifyClashVoWiFiRuleUsesBearerSecret(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer controller-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rules": []map[string]string{{
			"type": "DomainSuffix", "payload": "3gppnetwork.org", "proxy": "uk-vowifi",
		}}})
	}))
	defer server.Close()

	detail, err := verifyClashVoWiFiRule(context.Background(), voWiFiSettings{
		ClashController: server.URL,
		ClashSecret:     "controller-secret",
		ProxyNode:       "uk-vowifi",
	})
	if err != nil {
		t.Fatalf("verifyClashVoWiFiRule() error = %v", err)
	}
	if detail != "3gppnetwork.org -> uk-vowifi" {
		t.Fatalf("detail = %q", detail)
	}
}
