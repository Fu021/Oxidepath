package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"os"

	"github.com/metacubex/sing-vmess"
	M "github.com/metacubex/sing/common/metadata"
)

func runVMessMuxFixture(arguments []string) {
	if len(arguments) != 3 && len(arguments) != 5 {
		log.Fatal("usage: wireguard_fixture vmess-mux upstream UUID cipher [ca server-name]")
	}
	client, err := vmess.NewClient(arguments[1], arguments[2], 0)
	if err != nil {
		log.Fatal(err)
	}
	var secure *tls.Config
	if len(arguments) == 5 {
		pem, err := os.ReadFile(arguments[3])
		if err != nil {
			log.Fatal(err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			log.Fatal("invalid test CA")
		}
		secure = &tls.Config{RootCAs: roots, ServerName: arguments[4], MinVersion: tls.VersionTLS12}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	for {
		downstream, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go relayVMessMux(downstream, arguments[0], secure, client)
	}
}

func relayVMessMux(downstream net.Conn, destination string, secure *tls.Config, client *vmess.Client) {
	defer downstream.Close()
	upstream, err := net.Dial("tcp", destination)
	if err != nil {
		log.Print(err)
		return
	}
	defer upstream.Close()
	if secure != nil {
		upstream = tls.Client(upstream, secure)
	}
	session := client.DialEarlyXUDPPacketConn(upstream, [8]byte{}, M.Socksaddr{}).(*vmess.XUDPConn).Conn
	defer session.Close()
	go func() {
		_, _ = io.Copy(session, downstream)
		_ = session.Close()
	}()
	_, _ = io.Copy(downstream, session)
}
