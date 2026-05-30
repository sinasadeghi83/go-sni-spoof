package inject

// Diverter is the interface for packet interception and injection.
type Diverter interface {
	// Start begins the packet interception with the given filter.
	Start(filter string) error
	// Recv returns raw packet bytes from the interceptor.
	Recv() ([]byte, error)
	// Send injects data back into the network stack.
	// If inject is true, it's a new packet; otherwise, it's a verdict on an existing one.
	Send(data []byte, inject bool) error
	// Close stops the interceptor and cleans up resources.
	Close() error
}
