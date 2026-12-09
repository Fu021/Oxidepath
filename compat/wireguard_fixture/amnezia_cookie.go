package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"

	awg "github.com/metacubex/amneziawg-go/device_v1"
)

type amneziaCookieChallenge struct {
	checker           awg.CookieChecker
	initiationPadding int
	replyPadding      int
	replyType         uint32
}

func newAmneziaCookieChallenge(private string, args []string) (*amneziaCookieChallenge, error) {
	initiationPadding, err := strconv.ParseUint(args[0], 10, 16)
	if err != nil {
		return nil, err
	}
	replyPadding, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil {
		return nil, err
	}
	replyType, err := strconv.ParseUint(args[2], 10, 32)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(private)
	if err != nil {
		return nil, err
	}
	secret, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return nil, err
	}
	challenge := &amneziaCookieChallenge{
		initiationPadding: int(initiationPadding), replyPadding: int(replyPadding), replyType: uint32(replyType),
	}
	challenge.checker.Init(awg.NoisePublicKey(secret.PublicKey().Bytes()))
	return challenge, nil
}

func (c *amneziaCookieChallenge) reply(socket *net.UDPConn, frame []byte, peer *endpoint) (bool, error) {
	if len(frame) != c.initiationPadding+awg.MessageInitiationSize {
		return false, nil
	}
	packet := frame[c.initiationPadding:]
	source := peer.DstToBytes()
	if !c.checker.CheckMAC1(packet) || c.checker.CheckMAC2(packet, source) {
		return false, nil
	}
	receiver := binary.LittleEndian.Uint32(packet[4:8])
	reply, err := c.checker.CreateReply(packet, receiver, source, c.replyType)
	if err != nil {
		return false, err
	}
	prefix := make([]byte, c.replyPadding)
	if _, err := rand.Read(prefix); err != nil {
		return false, err
	}
	buffer := bytes.NewBuffer(prefix)
	if err := binary.Write(buffer, binary.LittleEndian, reply); err != nil {
		return false, err
	}
	_, err = socket.WriteToUDPAddrPort(buffer.Bytes(), peer.address)
	return true, err
}
