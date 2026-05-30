package spoof

import (
	"fmt"
	"log"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"sni-spoofing-go/pkg/inject"
)

type Engine struct {
	diverter inject.Diverter
	method   string
	ttl      uint8
	fakeSNI  string
	port     uint16
	targetIP string

	// synSeqs tracks the initial sequence number of a connection
	// key: source_addr:source_port -> dest_addr:dest_port
	synSeqs sync.Map
}

func NewEngine(d inject.Diverter, method string, ttl int, fakeSNI string, port int, targetIP string) *Engine {
	return &Engine{
		diverter: d,
		method:   method,
		ttl:      uint8(ttl),
		fakeSNI:  fakeSNI,
		port:     uint16(port),
		targetIP: targetIP,
	}
}

func (e *Engine) Run() error {
	for {
		data, err := e.diverter.Recv()
		if err != nil {
			log.Printf("Error receiving packet: %v", err)
			continue
		}

		go e.processPacket(data)
	}
}

func (e *Engine) processPacket(data []byte) {
	packet := gopacket.NewPacket(data, layers.LayerTypeIPv4, gopacket.Default)
	
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return
	}
	ip := ipLayer.(*layers.IPv4)

	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return
	}
	tcp := tcpLayer.(*layers.TCP)

	// Filter by port if specified
	if e.port != 0 && tcp.DstPort != layers.TCPPort(e.port) && tcp.SrcPort != layers.TCPPort(e.port) {
		return
	}

	// Filter by IP if specified
	if e.targetIP != "" && ip.SrcIP.String() != e.targetIP && ip.DstIP.String() != e.targetIP {
		return
	}

	key := fmt.Sprintf("%s:%d->%s:%d", ip.SrcIP, tcp.SrcPort, ip.DstIP, tcp.DstPort)

	// 1. Track SYN to get initial sequence number
	if tcp.SYN && !tcp.ACK {
		log.Printf("Tracking SYN for %s (Seq: %d)", key, tcp.Seq)
		e.synSeqs.Store(key, tcp.Seq)
		return
	}

	// 2. Identify first data packet (Client Hello)
	if len(tcp.Payload) > 0 && tcp.DstPort == layers.TCPPort(e.port) {
		// Check if it's a TLS Client Hello (starts with 0x16 0x03)
		if len(tcp.Payload) > 5 && tcp.Payload[0] == 0x16 && tcp.Payload[1] == 0x03 {
			log.Printf("Detected TLS Client Hello for %s", key)
			e.spoof(ip, tcp, key)
		}
	}
}

func (e *Engine) spoof(ip *layers.IPv4, tcp *layers.TCP, key string) {
	fakePayload, err := GenerateFakeClientHello(e.fakeSNI)
	if err != nil {
		log.Printf("Error generating fake Client Hello: %v", err)
		return
	}

	// Construct fake IP/TCP layers
	fakeIP := *ip
	fakeTCP := *tcp

	if e.method == "wrong_seq" {
		val, ok := e.synSeqs.Load(key)
		if !ok {
			log.Printf("Warning: SYN sequence not found for %s, skipping wrong_seq spoof. Use a fresh connection.", key)
			return
		}
		synSeq := val.(uint32)
		fakeTCP.Seq = synSeq + 1 - uint32(len(fakePayload))
	} else if e.method == "ttl" {
		fakeIP.TTL = e.ttl
	}

	// Set fake payload
	// Note: We need to update TCP checksum
	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{
		ComputeChecksums: true,
		FixLengths:       true,
	}

	// Use a new TCP layer to avoid modifying the original one's internal state too much
	newTCP := &layers.TCP{
		SrcPort:    tcp.SrcPort,
		DstPort:    tcp.DstPort,
		Seq:        fakeTCP.Seq,
		Ack:        tcp.Ack,
		DataOffset: tcp.DataOffset,
		Window:     tcp.Window,
		PSH:        true,
		ACK:        true,
	}
	newTCP.SetNetworkLayerForChecksum(&fakeIP)

	err = gopacket.SerializeLayers(buffer, options,
		&fakeIP,
		newTCP,
		gopacket.Payload(fakePayload),
	)
	if err != nil {
		log.Printf("Error serializing fake packet: %v", err)
		return
	}

	// Send fake packet
	err = e.diverter.Send(buffer.Bytes(), true)
	if err != nil {
		log.Printf("Error injecting fake packet: %v", err)
	} else {
		log.Printf("Injected fake packet using %s (SNI: %s)", e.method, e.fakeSNI)
	}
}
