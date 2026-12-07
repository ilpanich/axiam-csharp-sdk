// Test-only TLS 1.3 server for CONTRACT.md §6.2 (contract 1.70), built and started by
// Contract170PostQuantumKexTests. Never shipped: it lives under the test tree and is
// built with the Go toolchain at test time (Go >= 1.24, for tls.X25519MLKEM768).
//
// It accepts exactly ONE key-exchange group (-group mlkem | x25519), so a handshake
// succeeds only if the client offered that group. The certificate and key are minted
// by the test at run time and passed as files; nothing here holds key material.
//
// Protocol on stdout (one line each, unbuffered):
//
//	LISTEN <port>          once, when ready
//	HANDSHAKE_OK           per connection whose handshake completed
//	HANDSHAKE_FAIL         per connection whose handshake failed
//
// -mode http answers every request after the handshake: a gRPC request (content-type
// application/grpc) gets a trailers-only UNIMPLEMENTED, anything else 200 "ok".
// -mode close closes each connection right after the handshake (for AMQP, whose
// protocol the test does not need to complete).
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type handshakeListener struct {
	net.Listener
	closeAfter bool
}

func (l handshakeListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tc := c.(*tls.Conn)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			fmt.Println("HANDSHAKE_FAIL")
			_ = tc.Close()
			continue
		}
		fmt.Println("HANDSHAKE_OK")
		if l.closeAfter {
			_ = tc.Close()
			continue
		}
		return tc, nil
	}
}

func main() {
	certFile := flag.String("cert", "", "PEM certificate chain")
	keyFile := flag.String("key", "", "PEM private key")
	group := flag.String("group", "mlkem", "mlkem | x25519")
	mode := flag.String("mode", "http", "http | close")
	flag.Parse()

	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	var curve tls.CurveID
	switch *group {
	case "mlkem":
		curve = tls.X25519MLKEM768
	case "x25519":
		curve = tls.X25519
	default:
		fmt.Fprintln(os.Stderr, "unknown -group", *group)
		os.Exit(2)
	}

	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{curve},
		Certificates:     []tls.Certificate{cert},
		NextProtos:       []string{"h2", "http/1.1"},
	}

	inner, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Printf("LISTEN %d\n", inner.Addr().(*net.TCPAddr).Port)

	ln := handshakeListener{Listener: inner, closeAfter: *mode == "close"}
	srv := &http.Server{
		TLSConfig: cfg,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Grpc-Status", "12")
				w.Header().Set("Grpc-Message", "pq-test-server")
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = w.Write([]byte("ok"))
		}),
	}
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)
	_ = srv.Serve(ln)
}
