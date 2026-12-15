package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"

	awg "github.com/metacubex/amneziawg-go/device_v1"
	"golang.org/x/crypto/chacha20"
)

type amneziaCookieChallenge struct {
	checker           awg.CookieChecker
	initiationPadding int
	replyPadding      int
	replyType         uint32
	headerKey         []byte
	allowTrailers     bool
	cookieTrailer     int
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
	var headerKey []byte
	var allowTrailers bool
	var cookieTrailer int
	if len(args) == 6 {
		if args[3] != "" && args[3] != "-" {
			headerKey, err = hex.DecodeString(args[3])
			if err != nil {
				return nil, err
			}
			if len(headerKey) != 32 {
				return nil, fmt.Errorf("header protection key must be 32 bytes")
			}
		}
		allowTrailers, err = strconv.ParseBool(args[4])
		if err != nil {
			return nil, err
		}
		trailer, err := strconv.ParseUint(args[5], 10, 16)
		if err != nil {
			return nil, err
		}
		cookieTrailer = int(trailer)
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
		initiationPadding: int(initiationPadding),
		replyPadding:      int(replyPadding),
		replyType:         uint32(replyType),
		headerKey:         headerKey,
		allowTrailers:     allowTrailers,
		cookieTrailer:     cookieTrailer,
	}
	challenge.checker.Init(awg.NoisePublicKey(secret.PublicKey().Bytes()))
	return challenge, nil
}

func (c *amneziaCookieChallenge) reply(socket *net.UDPConn, frame []byte, peer *endpoint) (bool, error) {
	expected := c.initiationPadding + awg.MessageInitiationSize
	if (!c.allowTrailers && len(frame) != expected) || (c.allowTrailers && len(frame) < expected) {
		return false, nil
	}
	packet := make([]byte, awg.MessageInitiationSize)
	copy(packet, frame[c.initiationPadding:expected])
	if len(c.headerKey) == 32 {
		if len(frame) < 12 {
			return false, nil
		}
		cip, err := chacha20.NewUnauthenticatedCipher(c.headerKey, frame[:12])
		if err != nil {
			return false, err
		}
		cip.XORKeyStream(packet, packet)
	}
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
	body := bytes.NewBuffer(make([]byte, 0, awg.MessageCookieReplySize))
	if err := binary.Write(body, binary.LittleEndian, reply); err != nil {
		return false, err
	}
	replyBytes := body.Bytes()
	if len(c.headerKey) == 32 {
		cip, err := chacha20.NewUnauthenticatedCipher(c.headerKey, prefix[:12])
		if err != nil {
			return false, err
		}
		cip.XORKeyStream(replyBytes, replyBytes)
	}
	out := make([]byte, 0, c.replyPadding+len(replyBytes)+c.cookieTrailer)
	out = append(out, prefix...)
	out = append(out, replyBytes...)
	if c.cookieTrailer > 0 {
		trailer := make([]byte, c.cookieTrailer)
		if _, err := rand.Read(trailer); err != nil {
			return false, err
		}
		out = append(out, trailer...)
	}
	_, err = socket.WriteToUDPAddrPort(out, peer.address)
	return true, err
}
