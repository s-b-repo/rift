package transport

import (
	"errors"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// SimProfile controls network impairments in the simulated Layer-3 IP fabric.
type SimProfile struct {
	LossRate     float64       // 0.0 .. 1.0 probability of dropping a packet
	DupRate      float64       // 0.0 .. 1.0 probability of duplicating a packet
	CorruptRate  float64       // 0.0 .. 1.0 probability of flipping a bit in a packet
	BaseLatency  time.Duration // minimum one-way latency
	Jitter       time.Duration // random additional latency [0, Jitter) -> causes reordering
	Seed         int64         // RNG seed for reproducible runs
	LoopbackEcho bool          // if true, mimics Linux raw socket loopback echo to all endpoints on same IP
}

type simFrame struct {
	src  net.IP
	data []byte
}

// SimNetwork simulates an IPv4 Layer-3 fabric between virtual raw-IP endpoints.
type SimNetwork struct {
	mu        sync.RWMutex
	endpoints map[string][]*SimEndpoint // keyed by IP string (slice allows loopback shared-IP testing)
	profile   SimProfile
	rng       *rand.Rand
	rngMu     sync.Mutex
	proto     int

	TxPackets      atomic.Uint64
	DroppedPackets atomic.Uint64
	CorruptPackets atomic.Uint64
	DupPackets     atomic.Uint64
}

// NewSimNetwork creates a simulated Layer-3 raw IP network with the given profile.
func NewSimNetwork(proto int, profile SimProfile) *SimNetwork {
	seed := profile.Seed
	if seed == 0 {
		seed = 1
	}
	return &SimNetwork{
		endpoints: make(map[string][]*SimEndpoint),
		profile:   profile,
		rng:       rand.New(rand.NewSource(seed)),
		proto:     proto,
	}
}

// SetProfile updates network impairments dynamically (e.g., to simulate a temporary blackout).
func (n *SimNetwork) SetProfile(p SimProfile) {
	n.mu.Lock()
	n.profile = p
	n.mu.Unlock()
}

// AddEndpoint attaches a virtual Layer-3 raw socket bound to ip.
func (n *SimNetwork) AddEndpoint(ip net.IP) *SimEndpoint {
	ipCopy := normalizeIP(ip)
	ep := &SimEndpoint{
		net:     n,
		localIP: ipCopy,
		inbox:   make(chan simFrame, 4096),
		closed:  make(chan struct{}),
	}
	key := ipCopy.String()
	n.mu.Lock()
	n.endpoints[key] = append(n.endpoints[key], ep)
	n.mu.Unlock()
	return ep
}

func (n *SimNetwork) removeEndpoint(ep *SimEndpoint) {
	key := ep.localIP.String()
	n.mu.Lock()
	defer n.mu.Unlock()
	list := n.endpoints[key]
	for i, cur := range list {
		if cur == ep {
			n.endpoints[key] = append(list[:i], list[i+1:]...)
			break
		}
	}
}

func (n *SimNetwork) randFloat() float64 {
	n.rngMu.Lock()
	v := n.rng.Float64()
	n.rngMu.Unlock()
	return v
}

func (n *SimNetwork) randIntn(limit int) int {
	n.rngMu.Lock()
	v := n.rng.Intn(limit)
	n.rngMu.Unlock()
	return v
}

func (n *SimNetwork) dispatch(src net.IP, dst net.IP, pkt []byte) {
	n.TxPackets.Add(1)

	n.mu.RLock()
	prof := n.profile
	targets := append([]*SimEndpoint(nil), n.endpoints[normalizeIP(dst).String()]...)
	n.mu.RUnlock()

	if len(targets) == 0 {
		return
	}

	if prof.LossRate > 0 && n.randFloat() < prof.LossRate {
		n.DroppedPackets.Add(1)
		return
	}

	wire := append([]byte(nil), pkt...)
	if prof.CorruptRate > 0 && len(wire) > 0 && n.randFloat() < prof.CorruptRate {
		idx := n.randIntn(len(wire))
		wire[idx] ^= 0x04
		n.CorruptPackets.Add(1)
	}

	deliver := func(payload []byte) {
		delay := prof.BaseLatency
		if prof.Jitter > 0 {
			delay += time.Duration(n.randIntn(int(prof.Jitter)))
		}
		if delay <= 0 {
			for _, ep := range targets {
				ep.enqueue(simFrame{src: normalizeIP(src), data: append([]byte(nil), payload...)})
			}
			return
		}
		time.AfterFunc(delay, func() {
			for _, ep := range targets {
				ep.enqueue(simFrame{src: normalizeIP(src), data: append([]byte(nil), payload...)})
			}
		})
	}

	deliver(wire)

	if prof.DupRate > 0 && n.randFloat() < prof.DupRate {
		n.DupPackets.Add(1)
		deliver(wire)
	}
}

func normalizeIP(ip net.IP) net.IP {
	if ip4 := ip.To4(); ip4 != nil {
		return append(net.IP(nil), ip4...)
	}
	return append(net.IP(nil), ip...)
}

// SimEndpoint implements PacketTransport over a SimNetwork.
type SimEndpoint struct {
	net       *SimNetwork
	localIP   net.IP
	inbox     chan simFrame
	closed    chan struct{}
	closeOnce sync.Once
}

func (e *SimEndpoint) enqueue(f simFrame) {
	select {
	case <-e.closed:
		return
	default:
	}
	select {
	case e.inbox <- f:
	case <-e.closed:
	default:
		// Simulate kernel socket receive buffer overflow drop under extreme burst.
	}
}

func (e *SimEndpoint) ReadPacket(buf []byte) (int, net.IP, error) {
	select {
	case <-e.closed:
		return 0, nil, net.ErrClosed
	case f := <-e.inbox:
		n := copy(buf, f.data)
		return n, f.src, nil
	}
}

func (e *SimEndpoint) WritePacket(pkt []byte, dst net.IP) error {
	select {
	case <-e.closed:
		return net.ErrClosed
	default:
	}
	if dst == nil {
		return errors.New("rift: nil destination IP")
	}
	e.net.dispatch(e.localIP, dst, pkt)
	return nil
}

func (e *SimEndpoint) LocalIP() net.IP { return e.localIP }
func (e *SimEndpoint) Proto() int      { return e.net.proto }

func (e *SimEndpoint) Close() error {
	e.closeOnce.Do(func() {
		e.net.removeEndpoint(e)
		close(e.closed)
	})
	return nil
}
