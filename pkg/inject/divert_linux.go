//go:build linux
package inject

import (
	"context"
	"fmt"
	"net"
	"sync"
	"syscall"

	nfqueue "github.com/florianl/go-nfqueue"
)

type LinuxDiverter struct {
	nf      *nfqueue.Nfqueue
	packets chan packetInfo
	ctx     context.Context
	cancel  context.CancelFunc
	rawFD   int
	
	mu      sync.Mutex
	pending map[uint32]bool // Track packets needing verdict if necessary
	lastID  uint32
}

type packetInfo struct {
	data []byte
	id   uint32
}

func NewDiverter(queueNum uint16) (Diverter, error) {
	config := nfqueue.Config{
		NfQueue:      queueNum,
		MaxPacketLen: 0xFFFF,
		MaxQueueLen:  0xFF,
		Copymode:     nfqueue.NfQnlCopyPacket,
	}

	nf, err := nfqueue.Open(&config)
	if err != nil {
		return nil, err
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		nf.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	d := &LinuxDiverter{
		nf:      nf,
		packets: make(chan packetInfo, 100),
		ctx:     ctx,
		cancel:  cancel,
		rawFD:   fd,
		pending: make(map[uint32]bool),
	}

	return d, nil
}

func (d *LinuxDiverter) Start(filter string) error {
	errHook := func(err error) int {
		return 0
	}

	go func() {
		d.nf.RegisterWithErrorFunc(d.ctx, func(attr nfqueue.Attribute) int {
			if attr.Payload != nil && attr.PacketID != nil {
				d.packets <- packetInfo{
					data: *attr.Payload,
					id:   *attr.PacketID,
				}
				return nfqueue.NfAccept
			}
			return nfqueue.NfAccept
		}, errHook)
	}()

	return nil
}

func (d *LinuxDiverter) Recv() ([]byte, error) {
	select {
	case p := <-d.packets:
		d.mu.Lock()
		d.lastID = p.id
		d.mu.Unlock()
		return p.data, nil
	case <-d.ctx.Done():
		return nil, d.ctx.Err()
	}
}

func (d *LinuxDiverter) Send(data []byte, inject bool) error {
	if inject {
		// Send a NEW packet via raw socket
		// We need to parse the destination from the data or assume it's already there (it's a raw IP packet)
		if len(data) < 20 {
			return fmt.Errorf("packet too short")
		}
		
		dest := net.IP(data[16:20])
		addr := &syscall.SockaddrInet4{
			Port: 0,
			Addr: [4]byte{dest[0], dest[1], dest[2], dest[3]},
		}
		
		return syscall.Sendto(d.rawFD, data, 0, addr)
	}
	
	// If not inject, it's a verdict. 
	// But in our current Start implementation, we already NfAccept-ed.
	// If we need to DROP or MODIFY, we'd need to change Start.
	return nil
}

func (d *LinuxDiverter) Close() error {
	d.cancel()
	d.nf.Close()
	syscall.Close(d.rawFD)
	return nil
}
