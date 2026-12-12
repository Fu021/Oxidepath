package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const proxyPublicKey = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

type loopbackBind struct {
	mu       sync.RWMutex
	socket   *net.UDPConn
	reserved *[3]byte
}

type endpoint struct{ address netip.AddrPort }

func (ep *endpoint) ClearSrc()           {}
func (ep *endpoint) SrcToString() string { return "127.0.0.1" }
func (ep *endpoint) SrcIP() netip.Addr   { return netip.MustParseAddr("127.0.0.1") }
func (ep *endpoint) DstToString() string { return ep.address.String() }
func (ep *endpoint) DstIP() netip.Addr   { return ep.address.Addr() }
func (ep *endpoint) DstToBytes() []byte {
	data, _ := ep.address.MarshalBinary()
	return data
}

func (b *loopbackBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	socket, err := b.open(port)
	if err != nil {
		return nil, 0, err
	}
	read := func(packets [][]byte, lengths []int, peers []conn.Endpoint) (int, error) {
		length, peer, err := b.receive(socket, packets[0])
		if err != nil {
			return 0, err
		}
		lengths[0], peers[0] = length, peer
		return 1, nil
	}
	return []conn.ReceiveFunc{read}, uint16(socket.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *loopbackBind) open(port uint16) (*net.UDPConn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, conn.ErrBindAlreadyOpen
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, err
	}
	b.socket = socket
	return socket, nil
}

func (b *loopbackBind) receive(socket *net.UDPConn, packet []byte) (int, *endpoint, error) {
	for {
		read, remote, err := socket.ReadFromUDPAddrPort(packet)
		if err != nil {
			return 0, nil, err
		}
		if b.reserved != nil {
			if read < 4 || !bytes.Equal(packet[1:4], b.reserved[:]) {
				continue
			}
			clear(packet[1:4])
		}
		return read, &endpoint{remote}, nil
	}
}

func (b *loopbackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (b *loopbackBind) SetMark(uint32) error { return nil }
func (b *loopbackBind) BatchSize() int       { return 1 }

func (b *loopbackBind) ParseEndpoint(text string) (conn.Endpoint, error) {
	address, err := netip.ParseAddrPort(text)
	return &endpoint{address}, err
}

func (b *loopbackBind) Send(buffers [][]byte, target conn.Endpoint) error {
	b.mu.RLock()
	socket := b.socket
	b.mu.RUnlock()
	if socket == nil {
		return net.ErrClosed
	}
	for _, buffer := range buffers {
		if b.reserved != nil {
			copy(buffer[1:4], b.reserved[:])
		}
		if _, err := socket.WriteToUDPAddrPort(buffer, target.(*endpoint).address); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "vmess-mux" {
		runVMessMuxFixture(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "amnezia" {
		runAmneziaFixture(os.Args[2:], false)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "amnezia-v3" {
		runAmneziaFixture(os.Args[2:], true)
		return
	}
	if len(os.Args) != 5 && len(os.Args) != 7 {
		log.Fatal("usage: wireguard_fixture echo-port private-key-hex pre-shared-key-hex reserved-hex [dns-cert dns-key]")
	}
	port, err := strconv.ParseUint(os.Args[1], 10, 16)
	if err != nil {
		log.Fatal(err)
	}
	local := []netip.Addr{netip.MustParseAddr("10.88.0.1"), netip.MustParseAddr("fd88::1")}
	tun, network, err := netstack.CreateNetTUN(local, nil, 1420)
	if err != nil {
		log.Fatal(err)
	}
	reserved, err := hex.DecodeString(os.Args[4])
	if err != nil || len(reserved) != 3 {
		log.Fatal("invalid WireGuard reserved bytes")
	}
	bind := &loopbackBind{reserved: (*[3]byte)(reserved)}
	dev := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelError, "wireguard fixture: "))
	defer dev.Close()
	config := "private_key=" + os.Args[2] +
		"\npublic_key=" + proxyPublicKey + "\nallowed_ip=10.88.0.2/32\nallowed_ip=fd88::2/128\n"
	if os.Args[3] != "" {
		config += "preshared_key=" + os.Args[3] + "\n"
	}
	if err := dev.IpcSet(config); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	var dnsCertificate *tls.Certificate
	if len(os.Args) == 7 {
		certificate, err := tls.LoadX509KeyPair(os.Args[5], os.Args[6])
		if err != nil {
			log.Fatal(err)
		}
		dnsCertificate = &certificate
	}
	for _, ip := range local {
		address := netip.AddrPortFrom(ip, uint16(port))
		tcp, err := network.ListenTCPAddrPort(address)
		if err != nil {
			log.Fatal(err)
		}
		udp, err := network.ListenUDPAddrPort(address)
		if err != nil {
			log.Fatal(err)
		}
		go echoTCP(tcp)
		go echoUDP(udp)
		dnsAddress := netip.AddrPortFrom(ip, 15353)
		dnsUDP, err := network.ListenUDPAddrPort(dnsAddress)
		if err != nil {
			log.Fatal(err)
		}
		dnsTCP, err := network.ListenTCPAddrPort(dnsAddress)
		if err != nil {
			log.Fatal(err)
		}
		go answerUDP(dnsUDP)
		go answerTCP(dnsTCP)
		if dnsCertificate != nil {
			dot, err := network.ListenTCPAddrPort(netip.AddrPortFrom(ip, 15443))
			if err != nil {
				log.Fatal(err)
			}
			doh, err := network.ListenTCPAddrPort(netip.AddrPortFrom(ip, 18443))
			if err != nil {
				log.Fatal(err)
			}
			go answerTCP(tls.NewListener(dot, &tls.Config{Certificates: []tls.Certificate{*dnsCertificate}}))
			go answerHTTPS(doh, *dnsCertificate)
			doq, err := network.ListenUDPAddrPort(netip.AddrPortFrom(ip, 17443))
			if err != nil {
				log.Fatal(err)
			}
			doh3, err := network.ListenUDPAddrPort(netip.AddrPortFrom(ip, 19443))
			if err != nil {
				log.Fatal(err)
			}
			if err := startDNSQUIC(doq, doh3, os.Args[5], os.Args[6]); err != nil {
				log.Fatal(err)
			}

		}

	}
	fmt.Println("ready", bind.socket.LocalAddr().(*net.UDPAddr).Port)
	select {}
}

func echoTCP(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			_, _ = io.Copy(connection, connection)
		}()
	}
}

func echoUDP(socket net.PacketConn) {
	trace := os.Getenv("OXIDEPATH_FIXTURE_UDP_TRACE") == "1"
	buffer := make([]byte, 65535)
	for {
		count, address, err := socket.ReadFrom(buffer)
		if err != nil {
			return
		}
		if trace {
			fmt.Println("udp-read", address, count)
		}
		written, err := socket.WriteTo(buffer[:count], address)
		if trace {
			fmt.Println("udp-write", address, written, err == nil)
		}
	}
}
