package rdp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"

	"github.com/evalab/honeyport/internal/module"
)

const (
	udpSequenceSize = 4
	udpHeaderSize   = 8
	udpSynSize      = 16
	udpAckSize      = 12
	udpMinMTU       = 1132
	udpMaxMTU       = 1232
	udpWindow       = 64
	udpSynFlag      = 0x0001
	udpAckFlag      = 0x0004
	udpSynLossy     = 0x0200
	udpMaxSessions  = 256
	udpSessionTTL   = 30 * time.Second
)

func (h Handler) ServePacket(_ context.Context, packet []byte, peer net.Addr, session *module.Session) (resultBytes []byte) {
	if h.udp == nil || len(packet) < udpHeaderSize {
		return nil
	}

	flags := binary.LittleEndian.Uint16(packet[6:8])
	if flags&udpSynFlag != 0 {
		return h.udpSyn(packet, peer, session)
	}

	if flags == udpAckFlag {
		h.udpAck(packet, peer, session)
	}

	return nil
}

func (h Handler) udpSyn(packet []byte, peer net.Addr, session *module.Session) (resultBytes []byte) {
	if !validSyn(packet) {
		return nil
	}

	sequence := make([]byte, udpSequenceSize)

	_, err := rand.Read(sequence)
	if err != nil {
		session.Event("random_error", "failed", err.Error())

		return nil
	}

	serverSequence := binary.LittleEndian.Uint32(sequence)
	if !h.udp.track(peer.String(), serverSequence, session.ID) {
		return nil
	}

	clientSequence := binary.LittleEndian.Uint32(packet[udpHeaderSize:udpAckSize])
	reply := make([]byte, udpMinMTU)
	binary.LittleEndian.PutUint32(reply[:4], clientSequence)
	binary.LittleEndian.PutUint16(reply[4:6], udpWindow)
	binary.LittleEndian.PutUint16(reply[6:8], udpSynFlag|udpAckFlag)
	binary.LittleEndian.PutUint32(reply[udpAckSize:udpSynSize], serverSequence)
	binary.LittleEndian.PutUint16(reply[udpSynSize:udpSynSize+2], udpMinMTU)
	binary.LittleEndian.PutUint16(reply[udpSynSize+2:udpSynSize+4], udpMinMTU)
	session.Event("udp_syn", "responded", "")

	return reply
}

func validSyn(packet []byte) (resultOK bool) {
	if len(packet) < udpMinMTU || binary.LittleEndian.Uint32(packet[:4]) != ^uint32(0) {
		return false
	}

	flags := binary.LittleEndian.Uint16(packet[6:8])
	if flags != udpSynFlag && flags != udpSynFlag|udpSynLossy {
		return false
	}

	upstream := binary.LittleEndian.Uint16(packet[udpAckSize : udpAckSize+2])
	downstream := binary.LittleEndian.Uint16(packet[udpAckSize+2 : udpSynSize])

	return upstream >= udpMinMTU && upstream <= udpMaxMTU && downstream >= udpMinMTU && downstream <= udpMaxMTU
}

func (h Handler) udpAck(packet []byte, peer net.Addr, session *module.Session) {
	if len(packet) < udpAckSize {
		return
	}

	state, ok := h.udp.pop(peer.String())
	if !ok || binary.LittleEndian.Uint32(packet[:4]) != state.sequence {
		return
	}

	session.ID = state.id
	session.Event("udp_handshake", "accepted", "")
}

func (sessions *udpSessions) track(peer string, sequence uint32, id string) (resultOK bool) {
	sessions.mu.Lock()
	defer sessions.mu.Unlock()

	now := time.Now()
	for address, state := range sessions.active {
		if now.Sub(state.created) > udpSessionTTL {
			delete(sessions.active, address)
		}
	}

	if len(sessions.active) >= udpMaxSessions {
		return false
	}

	sessions.active[peer] = udpSession{sequence: sequence, created: now, id: id}

	return true
}

func (sessions *udpSessions) pop(peer string) (resultUDPSession udpSession, resultOK bool) {
	sessions.mu.Lock()
	defer sessions.mu.Unlock()

	state, ok := sessions.active[peer]
	delete(sessions.active, peer)

	if !ok || time.Since(state.created) > udpSessionTTL {
		return udpSession{}, false
	}

	return state, true
}
