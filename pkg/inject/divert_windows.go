//go:build windows
package inject

import (
	"fmt"

	"github.com/jamesits/go-windivert/pkg/diverter"
	"github.com/jamesits/go-windivert/pkg/ffi"
)

type WindowsDiverter struct {
	d          *diverter.Diverter
	lastPacket *ffi.Packet
	packets    <-chan *ffi.Packet
	inject     chan<- *ffi.Packet
}

func NewDiverter(queueNum uint16) (Diverter, error) {
	return &WindowsDiverter{}, nil
}

func (d *WindowsDiverter) Start(filter string) error {
	config := diverter.NewDefaultDiverterConfig("WinDivert.dll", filter)
	dv, err := diverter.New(config)
	if err != nil {
		return err
	}
	if err := dv.Start(); err != nil {
		return err
	}
	d.d = dv
	d.packets = dv.RecvChan()
	d.inject = dv.SendChan()
	return nil
}

func (d *WindowsDiverter) Recv() ([]byte, error) {
	if d.d == nil {
		return nil, fmt.Errorf("diverter not started")
	}
	p, ok := <-d.packets
	if !ok {
		return nil, fmt.Errorf("packet channel closed")
	}
	d.lastPacket = p
	return p.Payload, nil
}

func (d *WindowsDiverter) Send(data []byte, inject bool) error {
	if d.d == nil {
		return fmt.Errorf("diverter not started")
	}
	
	if inject {
		// Create a new packet using the metadata from the last one
		if d.lastPacket == nil {
			return fmt.Errorf("no previous packet to copy metadata from")
		}
		newPkt := &ffi.Packet{
			Payload: data,
			Addr:    d.lastPacket.Addr,
		}
		d.inject <- newPkt
	} else {
		// Re-inject the last packet (already modified or just accepted)
		if d.lastPacket == nil {
			return fmt.Errorf("no packet to re-inject")
		}
		// If data is provided and different from payload, update it
		if data != nil {
			d.lastPacket.Payload = data
		}
		d.inject <- d.lastPacket
	}
	return nil
}

func (d *WindowsDiverter) Close() error {
	if d.d != nil {
		return d.d.Stop()
	}
	return nil
}
