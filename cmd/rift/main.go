package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"rift/internal/protocol"
	"rift/internal/proxy"
	"rift/internal/session"
	"rift/internal/transport"
)

const banner = `RIFT — Raw IP Framing Transport (Layer-3 Proxy, IP Protocol 253)`

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "server":
		if err := runServer(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "client":
		if err := runClient(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "ping":
		if err := runPing(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "keygen":
		if err := runKeygen(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `%s

Usage:
  rift <command> [flags]

Commands:
  server   Run the RIFT Layer-3 raw-IP proxy exit server
  client   Run the RIFT Layer-3 client with unified SOCKS5 + HTTP/HTTPS CONNECT proxy
  ping     Send encrypted Layer-3 PULSE probes and measure RTT (ICMP ping successor)
  keygen   Generate a random 256-bit pre-shared key (PSK)

Environment:
  RIFT_KEY   Pre-shared key used when --key is not passed on the command line

Run "rift <command> -h" for command-specific flags.
`, banner)
}

func resolveKey(flagKey string) ([]byte, error) {
	k := strings.TrimSpace(flagKey)
	if k == "" {
		k = strings.TrimSpace(os.Getenv("RIFT_KEY"))
	}
	if k == "" {
		return nil, fmt.Errorf("missing pre-shared key: pass --key or set RIFT_KEY (generate one with `rift keygen`)")
	}
	if len(k) < 16 {
		fmt.Fprintf(os.Stderr, "warning: pre-shared key is shorter than 16 bytes; generate a strong 256-bit key with `rift keygen`\n")
	}
	return []byte(k), nil
}

func resolveServerAndBind(serverHost, bindAddr string) (net.IP, string, error) {
	if strings.TrimSpace(serverHost) == "" {
		return nil, "", fmt.Errorf("--server is required")
	}
	ip := net.ParseIP(serverHost)
	if ip == nil {
		ips, err := net.LookupIP(serverHost)
		if err != nil || len(ips) == 0 {
			return nil, "", fmt.Errorf("resolve server %q: %w", serverHost, err)
		}
		// Prefer IPv4 unless bindAddr explicitly specifies IPv6.
		wantV6 := false
		if b := net.ParseIP(bindAddr); b != nil && b.To4() == nil {
			wantV6 = true
		}
		for _, cand := range ips {
			if wantV6 && cand.To4() == nil {
				ip = cand
				break
			}
			if !wantV6 && cand.To4() != nil {
				ip = cand.To4()
				break
			}
		}
		if ip == nil {
			ip = ips[0]
		}
	} else if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}

	if bindAddr == "" {
		if ip.To4() != nil {
			bindAddr = "0.0.0.0"
		} else {
			bindAddr = "::"
		}
	}
	return ip, bindAddr, nil
}

func runKeygen() error {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(buf[:]))
	return nil
}

func runServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	bindAddr := fs.String("bind", "0.0.0.0", "IP address to bind raw socket on (IPv4 or IPv6)")
	proto := fs.Int("proto", protocol.DefaultIPProto, "IP protocol number (default 253, RFC 3692 experimental)")
	keyFlag := fs.String("key", "", "Pre-shared key (or set RIFT_KEY env var)")
	mtu := fs.Int("mtu", protocol.DefaultMTU, "Path MTU in bytes")
	sessionTimeout := fs.Duration("session-timeout", 60*time.Second, "Idle session timeout")
	dialTimeout := fs.Duration("dial-timeout", 10*time.Second, "Outbound TCP dial timeout")
	blockPrivate := fs.Bool("block-private", true, "Block dialing private, loopback, link-local, and cloud-metadata IPs (SSRF protection)")
	allowCIDR := fs.String("allow-cidr", "", "Optional comma-separated CIDR allowlist for outbound targets")
	denyCIDR := fs.String("deny-cidr", "", "Optional comma-separated CIDR denylist for outbound targets")
	maxSessions := fs.Int("max-sessions", 1024, "Maximum concurrent authenticated RIFT sessions")
	maxStreams := fs.Int("max-streams", 256, "Maximum concurrent multiplexed streams per session")
	if err := fs.Parse(args); err != nil {
		return err
	}

	psk, err := resolveKey(*keyFlag)
	if err != nil {
		return err
	}

	allowList, err := session.ParseCIDRList(*allowCIDR)
	if err != nil {
		return fmt.Errorf("--allow-cidr: %w", err)
	}
	denyList, err := session.ParseCIDRList(*denyCIDR)
	if err != nil {
		return fmt.Errorf("--deny-cidr: %w", err)
	}
	egress := &session.EgressPolicy{
		BlockPrivate: *blockPrivate,
		AllowCIDRs:   allowList,
		DenyCIDRs:    denyList,
	}

	tx, err := transport.OpenRawIP(*bindAddr, *proto)
	if err != nil {
		return err
	}
	defer tx.Close()

	logger := log.New(os.Stdout, "[rift-server] ", log.LstdFlags)
	srv, err := session.NewServer(tx, session.ServerConfig{
		PSK:                  psk,
		MTU:                  *mtu,
		SessionTimeout:       *sessionTimeout,
		DialTimeout:          *dialTimeout,
		MaxSessions:          *maxSessions,
		MaxStreamsPerSession: *maxStreams,
		Egress:               egress,
		Logger:               logger,
	})
	if err != nil {
		return err
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		logger.Printf("received %s, shutting down...", sig)
		_ = srv.Close()
	}()

	logger.Printf("listening on raw IP %s (protocol %d, MTU %d, block-private=%v, max-sessions=%d)",
		tx.LocalIP(), tx.Proto(), *mtu, *blockPrivate, *maxSessions)
	return srv.Serve()
}

func runClient(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	serverHost := fs.String("server", "", "RIFT server IP or hostname (required)")
	bindAddr := fs.String("bind", "", "Local IP to bind raw socket on (auto IPv4/IPv6 if empty)")
	proto := fs.Int("proto", protocol.DefaultIPProto, "IP protocol number (default 253)")
	keyFlag := fs.String("key", "", "Pre-shared key (or set RIFT_KEY env var)")
	listenAddr := fs.String("listen", "127.0.0.1:1080", "Local SOCKS5 + HTTP/HTTPS CONNECT proxy listen address")
	proxyUser := fs.String("proxy-user", "", "Optional username for local SOCKS5/HTTP proxy auth")
	proxyPass := fs.String("proxy-pass", "", "Optional password for local SOCKS5/HTTP proxy auth")
	maxConns := fs.Int("max-conns", 512, "Maximum concurrent local proxy connections")
	mtu := fs.Int("mtu", protocol.DefaultMTU, "Path MTU in bytes")
	keepalive := fs.Duration("keepalive", 5*time.Second, "PULSE keepalive interval")
	deadTimeout := fs.Duration("dead-timeout", 20*time.Second, "Unresponsive session reconnect threshold")
	dialTimeout := fs.Duration("dial-timeout", 15*time.Second, "Proxy stream open timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	psk, err := resolveKey(*keyFlag)
	if err != nil {
		return err
	}
	serverIP, bind, err := resolveServerAndBind(*serverHost, *bindAddr)
	if err != nil {
		return err
	}

	tx, err := transport.OpenRawIP(bind, *proto)
	if err != nil {
		return err
	}
	defer tx.Close()

	logger := log.New(os.Stdout, "[rift-client] ", log.LstdFlags)
	cli, err := session.NewClient(tx, session.ClientConfig{
		ServerIP:          serverIP,
		PSK:               psk,
		MTU:               *mtu,
		KeepaliveInterval: *keepalive,
		DeadTimeout:       *deadTimeout,
		Logger:            logger,
	})
	if err != nil {
		return err
	}
	defer cli.Close()

	// Attempt eager handshake so connectivity problems surface immediately, while keeping auto-reconnect active.
	hsCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := cli.Connect(hsCtx); err != nil {
		logger.Printf("warning: initial handshake with %s failed (%v); proxy will retry automatically on requests", serverIP, err)
	}
	cancel()

	if host, _, err := net.SplitHostPort(*listenAddr); err == nil {
		if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && *proxyUser == "" && *proxyPass == "" {
			logger.Printf("WARNING: proxy listener %s is bound to a non-loopback address without --proxy-user/--proxy-pass authentication!", *listenAddr)
		}
	}

	proxySrv, err := proxy.NewServer(cli, proxy.Config{
		ListenAddr:  *listenAddr,
		DialTimeout: *dialTimeout,
		MaxConns:    *maxConns,
		Username:    *proxyUser,
		Password:    *proxyPass,
		Logger:      logger,
	})
	if err != nil {
		return err
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		logger.Printf("received %s, shutting down...", sig)
		_ = proxySrv.Close()
		_ = cli.Close()
	}()

	logger.Printf("unified SOCKS5 + HTTP/HTTPS CONNECT proxy listening on %s -> RIFT %s (IP proto %d)", proxySrv.Addr(), serverIP, *proto)
	return proxySrv.Serve()
}

func runPing(args []string) error {
	fs := flag.NewFlagSet("ping", flag.ExitOnError)
	serverHost := fs.String("server", "", "RIFT server IP or hostname (required)")
	bindAddr := fs.String("bind", "", "Local IP to bind raw socket on (auto IPv4/IPv6 if empty)")
	proto := fs.Int("proto", protocol.DefaultIPProto, "IP protocol number (default 253)")
	keyFlag := fs.String("key", "", "Pre-shared key (or set RIFT_KEY env var)")
	count := fs.Int("c", 4, "Number of PULSE probes to send (0 = infinite)")
	interval := fs.Duration("i", 1*time.Second, "Interval between probes")
	timeout := fs.Duration("timeout", 3*time.Second, "Per-probe reply timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	psk, err := resolveKey(*keyFlag)
	if err != nil {
		return err
	}
	serverIP, bind, err := resolveServerAndBind(*serverHost, *bindAddr)
	if err != nil {
		return err
	}

	tx, err := transport.OpenRawIP(bind, *proto)
	if err != nil {
		return err
	}
	defer tx.Close()

	cli, err := session.NewClient(tx, session.ClientConfig{
		ServerIP:          serverIP,
		PSK:               psk,
		KeepaliveInterval: 30 * time.Second,
	})
	if err != nil {
		return err
	}
	defer cli.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hsCtx, hsCancel := context.WithTimeout(ctx, *timeout)
	sess, err := cli.Connect(hsCtx)
	hsCancel()
	if err != nil {
		return err
	}

	fmt.Printf("RIFT PING %s (ip proto %d, session 0x%04x, X25519 + AES-256-GCM)\n", serverIP, *proto, sess.ID())

	var sent, recvd int
	var minRTT, maxRTT, sumRTT time.Duration

	for i := 1; *count == 0 || i <= *count; i++ {
		if ctx.Err() != nil {
			break
		}
		sent++
		pCtx, pCancel := context.WithTimeout(ctx, *timeout)
		rtt, sessID, seq, err := cli.Ping(pCtx)
		pCancel()
		if err != nil {
			if ctx.Err() != nil {
				sent--
				break
			}
			fmt.Printf("pulse timeout for %s: seq=%d (%v)\n", serverIP, i, err)
		} else {
			recvd++
			if minRTT == 0 || rtt < minRTT {
				minRTT = rtt
			}
			if rtt > maxRTT {
				maxRTT = rtt
			}
			sumRTT += rtt
			fmt.Printf("pulse reply from %s: session=0x%04x seq=%d rtt=%.3f ms\n", serverIP, sessID, seq, float64(rtt.Microseconds())/1000.0)
		}

		if *count != 0 && i == *count {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(*interval):
		}
	}

	loss := 0.0
	if sent > 0 {
		loss = float64(sent-recvd) * 100.0 / float64(sent)
	}
	fmt.Printf("\n--- %s rift ping statistics ---\n", serverIP)
	fmt.Printf("%d pulses transmitted, %d received, %.1f%% packet loss\n", sent, recvd, loss)
	if recvd > 0 {
		avg := sumRTT / time.Duration(recvd)
		fmt.Printf("rtt min/avg/max = %.3f/%.3f/%.3f ms\n",
			float64(minRTT.Microseconds())/1000.0,
			float64(avg.Microseconds())/1000.0,
			float64(maxRTT.Microseconds())/1000.0,
		)
	}
	return nil
}
