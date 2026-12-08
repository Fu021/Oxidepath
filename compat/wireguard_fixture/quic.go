package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"

	http "github.com/metacubex/http"
	quic "github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	tls "github.com/metacubex/tls"
)

func startDNSQUIC(doq, doh net.PacketConn, certificatePath, keyPath string) error {
	certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
	if err != nil {
		return err
	}
	config := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"doq"}}
	listener, err := quic.Listen(doq, config, nil)
	if err != nil {
		return err
	}
	go serveDoQ(listener)
	httpListener, err := quic.Listen(doh, http3.ConfigureTLSConfig(config), nil)
	if err != nil {
		_ = listener.Close()
		return err
	}
	server := &http3.Server{Handler: http.HandlerFunc(handleH3DNS)}
	go func() { _ = server.ServeListener(httpListener) }()
	return nil
}

func serveDoQ(listener *quic.Listener) {
	for {
		connection, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			for {
				stream, err := connection.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go answerDoQ(stream)
			}
		}()
	}
}

func answerDoQ(stream *quic.Stream) {
	defer stream.Close()
	var length [2]byte
	if _, err := io.ReadFull(stream, length[:]); err != nil {
		return
	}
	packet := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(stream, packet); err != nil {
		return
	}
	answer, err := answerDNS(packet)
	if err != nil {
		return
	}
	binary.BigEndian.PutUint16(length[:], uint16(len(answer)))
	_, _ = stream.Write(append(length[:], answer...))
}

func handleH3DNS(response http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/query" {
		response.WriteHeader(http.StatusNotFound)
		return
	}
	if request.Method != http.MethodGet {
		response.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	packet, err := base64.RawURLEncoding.DecodeString(request.URL.Query().Get("dns"))
	if err != nil {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	answer, err := answerDNS(packet)
	if err != nil {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	response.Header().Set("Content-Type", "application/dns-message")
	_, _ = response.Write(answer)
}
