//go:build !darwin

package main

import (
	"context"
	"errors"
)

type macUTUNDevice struct{}

func openMacUTUNDevice() (*macUTUNDevice, error) {
	return nil, errors.New("VoWiFi utun is only supported on macOS")
}

func newMacUTUNDeviceFromFD(int, string) (*macUTUNDevice, error) {
	return nil, errors.New("VoWiFi utun is only supported on macOS")
}

func (d *macUTUNDevice) Name() string { return "" }

func (d *macUTUNDevice) ReadInnerPacket(context.Context) ([]byte, error) {
	return nil, errors.New("VoWiFi utun is only supported on macOS")
}

func (d *macUTUNDevice) WriteInnerPacket(context.Context, []byte) error {
	return errors.New("VoWiFi utun is only supported on macOS")
}

func (d *macUTUNDevice) Close(context.Context) error { return nil }
