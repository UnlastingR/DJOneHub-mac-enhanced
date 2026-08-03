//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func (h *voWiFiPrivilegedHelper) OpenUTUN(ctx context.Context) (*macUTUNDevice, error) {
	if h == nil {
		return nil, errors.New("VoWiFi privileged helper is unavailable")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errors.New("VoWiFi privileged helper is closed")
	}
	address, err := net.ResolveUnixAddr("unix", h.socket)
	if err != nil {
		return nil, err
	}
	connection, err := net.DialUnix("unix", nil, address)
	if err != nil {
		return nil, fmt.Errorf("connect VoWiFi helper for utun: %w", err)
	}
	defer connection.Close()
	deadline := time.Now().Add(12 * time.Second)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	_ = connection.SetDeadline(deadline)
	request, err := json.Marshal(voWiFiHelperRequest{Token: h.token, Action: "open_utun"})
	if err != nil {
		return nil, err
	}
	request = append(request, '\n')
	if _, err := connection.Write(request); err != nil {
		return nil, err
	}
	message := make([]byte, 4096)
	control := make([]byte, unix.CmsgSpace(4))
	n, controlN, _, _, err := connection.ReadMsgUnix(message, control)
	if err != nil {
		return nil, err
	}
	var response voWiFiHelperResponse
	if err := json.Unmarshal(message[:n], &response); err != nil {
		return nil, err
	}
	if !response.OK {
		return nil, errors.New(firstNonEmptyString(response.Error, "VoWiFi helper could not open utun"))
	}
	messages, err := unix.ParseSocketControlMessage(control[:controlN])
	if err != nil {
		return nil, err
	}
	var descriptors []int
	for _, controlMessage := range messages {
		rights, parseErr := unix.ParseUnixRights(&controlMessage)
		if parseErr != nil {
			return nil, parseErr
		}
		descriptors = append(descriptors, rights...)
	}
	if len(descriptors) != 1 {
		for _, descriptor := range descriptors {
			_ = unix.Close(descriptor)
		}
		return nil, fmt.Errorf("VoWiFi helper returned %d utun descriptors", len(descriptors))
	}
	return newMacUTUNDeviceFromFD(descriptors[0], response.Interface)
}

func sendVoWiFiUTUN(connection net.Conn) (*macUTUNDevice, error) {
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return nil, errors.New("VoWiFi helper connection is not a Unix socket")
	}
	device, err := openMacUTUNDevice()
	if err != nil {
		return nil, err
	}
	failed := true
	defer func() {
		if failed {
			_ = device.Close(context.Background())
		}
	}()
	payload, err := json.Marshal(voWiFiHelperResponse{OK: true, Interface: device.Name()})
	if err != nil {
		return nil, err
	}
	_, _, err = unixConnection.WriteMsgUnix(payload, unix.UnixRights(device.fd), nil)
	if err != nil {
		return nil, err
	}
	failed = false
	return device, nil
}
