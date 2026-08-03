package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestNormalizeAndValidateProfileAPN(t *testing.T) {
	config := normalizeProfileAPNConfig(profileAPNConfig{
		Name:     " Talkmobile PAYG ",
		APN:      " payg.talkmobile.co.uk ",
		APNType:  " default, supl, mms ",
		PDPType:  "ipv4v6",
		MMSC:     "http://mms.talkmobile.co.uk/servlets/mms",
		MMSProxy: "212.183.137.12",
		MMSPort:  "8799",
		MCC:      "234",
		MNC:      "15",
		AuthType: 1,
	})
	if config.Name != "Talkmobile PAYG" || config.PDPType != "IPV4V6" || config.APNType != "default,supl,mms" {
		t.Fatalf("normalized config = %+v", config)
	}
	if err := validateProfileAPN("8944100000000000001", config); err != nil {
		t.Fatalf("validate Talkmobile APN: %v", err)
	}
}

func TestValidateProfileAPNRejectsATInjection(t *testing.T) {
	config := normalizeProfileAPNConfig(profileAPNConfig{
		Name:     "unsafe",
		APN:      "internet",
		Username: "wap\"\rAT+CFUN=1",
		PDPType:  "IPV4V6",
	})
	if err := validateProfileAPN("8944100000000000001", config); err == nil {
		t.Fatal("validateProfileAPN accepted AT command injection characters")
	}
}

func TestProfileAPNCRUDAndDefaultSelection(t *testing.T) {
	instance := newDemoApp()
	instance.profileAPNsPath = filepath.Join(t.TempDir(), "profile-apns.json")
	server := httptest.NewServer(instance.routes())
	defer server.Close()

	iccid := "89860123456789012345"
	config := profileAPNConfig{
		Name: "Talkmobile PAYG", APN: "payg.talkmobile.co.uk",
		Username: "wap", Password: "wap", PDPType: "IPV4V6", AuthType: 1,
		MMSC: "http://mms.talkmobile.co.uk/servlets/mms", MMSProxy: "212.183.137.12",
		MMSPort: "8799", MCC: "234", MNC: "15", APNType: "default,supl,mms",
	}
	saved := requestProfileAPN(t, server.URL+"/api/esim/apns", http.MethodPut, map[string]any{
		"iccid": iccid, "config": config,
	})
	savedConfig := saved["config"].(map[string]any)
	id, _ := savedConfig["id"].(string)
	if id == "" {
		t.Fatal("saved APN config has no id")
	}

	selected := requestProfileAPN(t, server.URL+"/api/esim/apns/select", http.MethodPost, map[string]any{
		"iccid": iccid, "id": id,
	})
	if applied, _ := selected["applied"].(bool); !applied {
		t.Fatalf("custom APN was not applied: %+v", selected)
	}

	response := rawProfileAPNRequest(t, server.URL+"/api/esim/apns", http.MethodDelete, map[string]any{
		"iccid": iccid, "id": id,
	})
	if response.StatusCode != http.StatusConflict {
		response.Body.Close()
		t.Fatalf("delete selected APN status = %d, want %d", response.StatusCode, http.StatusConflict)
	}
	response.Body.Close()

	defaults := requestProfileAPN(t, server.URL+"/api/esim/apns/select", http.MethodPost, map[string]any{
		"iccid": iccid, "id": "",
	})
	if selectedID, _ := defaults["selected_id"].(string); selectedID != "" {
		t.Fatalf("default selected_id = %q", selectedID)
	}
	deleted := requestProfileAPN(t, server.URL+"/api/esim/apns", http.MethodDelete, map[string]any{
		"iccid": iccid, "id": id,
	})
	if ok, _ := deleted["deleted"].(bool); !ok {
		t.Fatalf("delete response = %+v", deleted)
	}
}

func requestProfileAPN(t *testing.T, endpoint, method string, body map[string]any) map[string]any {
	t.Helper()
	response := rawProfileAPNRequest(t, endpoint, method, body)
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		t.Fatalf("%s %s status = %d", method, endpoint, response.StatusCode)
	}
	var result map[string]any
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return result
}

func rawProfileAPNRequest(t *testing.T, endpoint, method string, body map[string]any) *http.Response {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	request, err := http.NewRequest(method, endpoint, bytes.NewReader(data))
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	return response
}
