package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSMSHistoryPersistsAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "DJOneHub", "sms-history.json")
	first := &app{smsHistoryPath: path}
	want := receivedSMS{
		Sender:    "+447700900123",
		Content:   "Your verification code is 482913.",
		Timestamp: time.Date(2026, 8, 3, 16, 10, 0, 0, time.UTC),
	}
	newCount, total, err := first.mergeSMS([]receivedSMS{want, want})
	if err != nil {
		t.Fatalf("merge SMS: %v", err)
	}
	if newCount != 1 || total != 1 {
		t.Fatalf("merge counts = (%d, %d), want (1, 1)", newCount, total)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat SMS history: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("SMS history mode = %o, want 600", info.Mode().Perm())
	}

	second := &app{smsHistoryPath: path}
	newCount, total, err = second.mergeSMS(nil)
	if err != nil {
		t.Fatalf("reload SMS history: %v", err)
	}
	if newCount != 0 || total != 1 || len(second.sms) != 1 {
		t.Fatalf("reloaded SMS history = %+v", second.sms)
	}
	if second.sms[0].Code != "482913" {
		t.Fatalf("reloaded code = %q, want 482913", second.sms[0].Code)
	}
}

func TestSMSHistoryCreatesEmptyStoreOnFirstLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "DJOneHub", "sms-history.json")
	instance := &app{smsHistoryPath: path}
	if _, total, err := instance.mergeSMS(nil); err != nil {
		t.Fatalf("initialize empty SMS history: %v", err)
	} else if total != 0 {
		t.Fatalf("empty history total = %d, want 0", total)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read empty SMS history: %v", err)
	}
	if string(data) != "[]" {
		t.Fatalf("empty SMS history = %q, want []", string(data))
	}
}

func TestSMSHistoryKeepsNewestFiveHundred(t *testing.T) {
	instance := &app{smsHistoryPath: filepath.Join(t.TempDir(), "sms-history.json")}
	base := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	items := make([]receivedSMS, maxSMSHistoryItems+7)
	for index := range items {
		items[index] = receivedSMS{
			Sender:    "+447700900123",
			Content:   fmt.Sprintf("message-%03d", index),
			Timestamp: base.Add(time.Duration(index) * time.Minute),
		}
	}
	_, total, err := instance.mergeSMS(items)
	if err != nil {
		t.Fatalf("merge SMS: %v", err)
	}
	if total != maxSMSHistoryItems {
		t.Fatalf("history count = %d, want %d", total, maxSMSHistoryItems)
	}
	if instance.sms[0].Content != "message-506" || instance.sms[len(instance.sms)-1].Content != "message-007" {
		t.Fatalf("history bounds = (%q, %q)", instance.sms[0].Content, instance.sms[len(instance.sms)-1].Content)
	}
}

func TestSMSHistoryRetriesDirtyWrite(t *testing.T) {
	root := t.TempDir()
	blockedParent := filepath.Join(root, "blocked")
	if err := os.WriteFile(blockedParent, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("create blocker: %v", err)
	}
	instance := &app{smsHistoryPath: filepath.Join(blockedParent, "sms-history.json"), smsHistoryLoaded: true}
	message := receivedSMS{Sender: "10086", Content: "hello", Timestamp: time.Now()}
	if _, _, err := instance.mergeSMS([]receivedSMS{message}); err == nil {
		t.Fatal("merge SMS succeeded with an invalid history directory")
	}
	if !instance.smsHistoryDirty {
		t.Fatal("failed history write did not remain dirty")
	}

	validPath := filepath.Join(root, "DJOneHub", "sms-history.json")
	instance.smsHistoryPath = validPath
	newCount, total, err := instance.mergeSMS([]receivedSMS{message})
	if err != nil {
		t.Fatalf("retry dirty history write: %v", err)
	}
	if newCount != 0 || total != 1 || instance.smsHistoryDirty {
		t.Fatalf("retry state = new:%d total:%d dirty:%v", newCount, total, instance.smsHistoryDirty)
	}
	if _, err := os.Stat(validPath); err != nil {
		t.Fatalf("dirty retry did not create history: %v", err)
	}
}
