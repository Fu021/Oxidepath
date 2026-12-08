package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

func answerDNS(packet []byte) ([]byte, error) {
	var message dnsmessage.Message
	if err := message.Unpack(packet); err != nil {
		return nil, err
	}
	message.Header.Response = true
	message.Header.RecursionAvailable = true
	message.Answers = nil
	message.Additionals = nil
	for _, question := range message.Questions {
		header := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
		var body dnsmessage.ResourceBody
		switch question.Name.String() {
		case "wireguard-dns4.invalid.":
			if question.Type == dnsmessage.TypeA {
				body = &dnsmessage.AResource{A: [4]byte{10, 88, 0, 1}}
			}
		case "wireguard-dns6.invalid.":
			if question.Type == dnsmessage.TypeAAAA {
				body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("fd88::1").As16()}
			}
		default:
			message.Header.RCode = dnsmessage.RCodeNameError
		}
		if body != nil {
			message.Answers = append(message.Answers, dnsmessage.Resource{Header: header, Body: body})
		}
	}
	return message.Pack()
}

func answerUDP(socket net.PacketConn) {
	buffer := make([]byte, 65535)
	for {
		count, address, err := socket.ReadFrom(buffer)
		if err != nil {
			return
		}
		answer, err := answerDNS(buffer[:count])
		if err == nil {
			_, _ = socket.WriteTo(answer, address)
		}
	}
}

func answerTCP(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			var length [2]byte
			for {
				if _, err := io.ReadFull(connection, length[:]); err != nil {
					return
				}
				buffer := make([]byte, binary.BigEndian.Uint16(length[:]))
				if _, err := io.ReadFull(connection, buffer); err != nil {
					return
				}
				answer, err := answerDNS(buffer)
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(length[:], uint16(len(answer)))
				if _, err := connection.Write(append(length[:], answer...)); err != nil {
					return
				}
			}
		}()
	}
}

func answerHTTPS(listener net.Listener, certificate tls.Certificate) {
	server := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/query" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var packet []byte
			var err error
			switch r.Method {
			case http.MethodPost:
				if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/dns-message") {
					w.WriteHeader(http.StatusUnsupportedMediaType)
					return
				}
				packet, err = io.ReadAll(io.LimitReader(r.Body, 65535))
			case http.MethodGet:
				packet, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			answer, err := answerDNS(packet)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(answer)
		}),
	}
	_ = http2.ConfigureServer(server, &http2.Server{})
	_ = server.Serve(tls.NewListener(listener, server.TLSConfig))
}
