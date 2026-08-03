//go:build !darwin

package main

import (
	"context"
	"errors"
	"net"
)

func (h *voWiFiPrivilegedHelper) OpenUTUN(context.Context) (*macUTUNDevice, error) {
	return nil, errors.New("VoWiFi utun is only supported on macOS")
}

func sendVoWiFiUTUN(net.Conn) (*macUTUNDevice, error) {
	return nil, errors.New("VoWiFi utun is only supported on macOS")
}
