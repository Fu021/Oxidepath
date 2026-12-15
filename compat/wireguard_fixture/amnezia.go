package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"

	awgV3 "github.com/metacubex/amneziawg-go/device"
	awg "github.com/metacubex/amneziawg-go/device_v1"
	"github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	awgTun "github.com/metacubex/wireguard-go/tun"
	baseTun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type amneziaBind struct {
	*loopbackBind
	cookie *amneziaCookieChallenge
}

func (b amneziaBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	socket, err := b.open(port)
	if err != nil {
		return nil, 0, err
	}
	read := func(packets [][]byte, lengths []int, peers []conn.Endpoint) (int, error) {
		for {
			length, peer, err := b.receive(socket, packets[0])
			if err != nil {
				return 0, err
			}
			if b.cookie != nil {
				challenged, err := b.cookie.reply(socket, packets[0][:length], peer)
				if err != nil {
					return 0, err
				}
				if challenged {
					continue
				}
			}
			lengths[0], peers[0] = length, peer
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{read}, uint16(socket.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b amneziaBind) Send(buffers [][]byte, target conn.Endpoint) error {
	return b.loopbackBind.Send(buffers, target)
}

func (b amneziaBind) ParseEndpoint(text string) (conn.Endpoint, error) {
	return b.loopbackBind.ParseEndpoint(text)
}

type amneziaTun struct {
	baseTun.Device
	events <-chan awgTun.Event
}

func (adapter amneziaTun) Events() <-chan awgTun.Event { return adapter.events }

func runAmneziaFixture(args []string, versionThree bool) {
	if len(args) != 3 && len(args) != 6 && len(args) != 9 {
		log.Fatal("usage: wireguard_fixture amnezia echo-port private-key-hex amnezia-uapi [initiation-padding cookie-padding cookie-type [hp-key-hex allow-trailers cookie-trailer]]")
	}
	port, err := strconv.ParseUint(args[0], 10, 16)
	if err != nil {
		log.Fatal(err)
	}
	settings, err := os.ReadFile(args[2])
	if err != nil {
		log.Fatal(err)
	}
	local := []netip.Addr{netip.MustParseAddr("10.88.0.1"), netip.MustParseAddr("fd88::1")}
	tun, network, err := netstack.CreateNetTUN(local, nil, 1380)
	if err != nil {
		log.Fatal(err)
	}
	events := make(chan awgTun.Event, 4)
	go func() {
		defer close(events)
		for event := range tun.Events() {
			events <- awgTun.Event(event)
		}
	}()
	bind := amneziaBind{loopbackBind: &loopbackBind{}}
	if len(args) >= 6 {
		bind.cookie, err = newAmneziaCookieChallenge(args[1], args[3:])
		if err != nil {
			log.Fatal(err)
		}
	}
	var dev interface {
		IpcSet(string) error
		Up() error
		Close()
	}
	logger := device.NewLogger(device.LogLevelError, "amnezia fixture: ")
	deviceTun := amneziaTun{tun, events}
	if versionThree {
		dev = awgV3.NewDevice(deviceTun, bind, logger, 0)
	} else {
		dev = awg.NewDevice(deviceTun, bind, logger, 0)
	}
	defer dev.Close()
	config := "private_key=" + args[1] + "\n" + string(settings) +
		"public_key=" + proxyPublicKey + "\nallowed_ip=10.88.0.2/32\nallowed_ip=fd88::2/128\n"
	if err := dev.IpcSet(config); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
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
	}
	fmt.Println("ready", bind.socket.LocalAddr().(*net.UDPAddr).Port)
	select {}
}
