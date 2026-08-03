package main

import "testing"

func TestATProbeSucceededAllowsUnsolicitedResultAfterOK(t *testing.T) {
	response := "AT+CFUN=1\r\nOK\r\n+QIND: SMS DONE\r\n"
	if !atProbeSucceeded(response) {
		t.Fatalf("expected successful AT response, got %q", response)
	}
}

func TestATProbeSucceededRejectsErrorEvenWithOKLine(t *testing.T) {
	response := "AT+CFUN=1\r\nOK\r\n+CME ERROR: 3\r\n"
	if atProbeSucceeded(response) {
		t.Fatalf("expected failed AT response, got %q", response)
	}
}
