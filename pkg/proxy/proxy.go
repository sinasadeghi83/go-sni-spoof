package proxy

import (
	"io"
	"log"
	"net"
	"strings"
	"sync"
)

// Relay copies data between two connections bi-directionally.
func Relay(client, target net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer target.Close()
		defer client.Close()
		_, err := io.Copy(target, client)
		if err != nil && !isClosedError(err) {
			log.Printf("Proxy error (client->target): %v", err)
		}
	}()

	go func() {
		defer wg.Done()
		defer client.Close()
		defer target.Close()
		_, err := io.Copy(client, target)
		if err != nil && !isClosedError(err) {
			log.Printf("Proxy error (target->client): %v", err)
		}
	}()

	wg.Wait()
}

func isClosedError(err error) bool {
	return strings.Contains(err.Error(), "use of closed network connection") || 
		   strings.Contains(err.Error(), "EOF")
}

// Listener is a simple transparent proxy listener.
type Listener struct {
	addr   string
	remote string
}

func NewListener(addr, remote string) *Listener {
	return &Listener{addr: addr, remote: remote}
}

func (l *Listener) Start() error {
	ln, err := net.Listen("tcp", l.addr)
	if err != nil {
		return err
	}
	log.Printf("Proxy listening on %s, relaying to %s", l.addr, l.remote)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}
		
		go l.handleConn(conn)
	}
}

func (l *Listener) handleConn(conn net.Conn) {
	log.Printf("Accepted connection from %s", conn.RemoteAddr())
	
	target, err := net.Dial("tcp", l.remote)
	if err != nil {
		log.Printf("Failed to connect to remote %s: %v", l.remote, err)
		conn.Close()
		return
	}

	Relay(conn, target)
}
