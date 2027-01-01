package rdp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"

	"github.com/evalab/honeyport/internal/module"
)

const (
	ntlmNegotiate     = 1
	ntlmChallengeType = 2
	ntlmAuthenticate  = 3
	derContext0       = 0xa0
	derContext1       = 0xa1
	derContext2       = 0xa2
	derContext4       = 0xa4
	derSequence       = 0x30
	derInteger        = 0x02
	derOctets         = 0x04
	derOID            = 0x06
	derEnumerated     = 0x0a
	derShortLimit     = 0x80
	derByteLimit      = 0x100
	derLongOne        = 0x81
	derLongTwo        = 0x82
	derMaxHeader      = 4
	derByteBits       = 8
	ntlmSignatureLen  = 8
	ntlmTypeSize      = 4
	ntlmChallengeLen  = 52
	ntlmFlags         = 0x00888205
	ntlmTargetOffset  = 48
	ntlmTargetLength  = 4
)

var errUnsupportedCredSSP = errors.New("unsupported CredSSP authentication")

const ntlmSignature = "NTLMSSP\x00"

func serveCredSSP(conn net.Conn, session *module.Session) (err error) {
	first, localErr := readTSRequest(conn)
	if localErr != nil {
		return localErr
	}

	if ntlmMessageType(first) != ntlmNegotiate {
		session.Event("auth_attempt", "denied", "unsupported CredSSP mechanism")

		return writeCredSSPError(conn)
	}

	var challenge []byte

	challenge, localErr = ntlmChallenge()
	if localErr != nil {
		return localErr
	}

	_, localErr = conn.Write(credSSPChallenge(challenge))
	if localErr != nil {
		return localErr
	}

	var second []byte

	second, localErr = readTSRequest(conn)
	if localErr != nil {
		return localErr
	}

	if ntlmMessageType(second) != ntlmAuthenticate {
		return errUnsupportedCredSSP
	}

	session.Event("auth_attempt", "denied", "NTLM authentication")

	return writeCredSSPError(conn)
}

func ntlmMessageType(packet []byte) (resultUint32 uint32) {
	position := bytes.Index(packet, []byte(ntlmSignature))
	if position < 0 || len(packet) < position+ntlmSignatureLen+ntlmTypeSize {
		return 0
	}

	return binary.LittleEndian.Uint32(packet[position+ntlmSignatureLen:])
}

func ntlmChallenge() (resultBytes []byte, err error) {
	packet := make([]byte, ntlmChallengeLen)
	copy(packet, ntlmSignature)
	binary.LittleEndian.PutUint32(packet[ntlmSignatureLen:], ntlmChallengeType)
	binary.LittleEndian.PutUint32(packet[16:20], ntlmTargetOffset)
	binary.LittleEndian.PutUint32(packet[20:24], ntlmFlags)

	_, localErr := io.ReadFull(rand.Reader, packet[24:32])
	if localErr != nil {
		return nil, localErr
	}

	binary.LittleEndian.PutUint16(packet[40:42], ntlmTargetLength)
	binary.LittleEndian.PutUint16(packet[42:44], ntlmTargetLength)
	binary.LittleEndian.PutUint32(packet[44:48], ntlmTargetOffset)

	return packet, nil
}

func credSSPChallenge(challenge []byte) (resultBytes []byte) {
	state := der(derContext0, der(derEnumerated, []byte{1}))
	mechanism := der(derContext1, der(derOID, []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}))
	response := der(derContext2, der(derOctets, challenge))
	spnego := der(derContext1, der(derSequence, append(append(state, mechanism...), response...)))

	return credSSPToken(spnego)
}

func credSSPToken(token []byte) (resultBytes []byte) {
	version := der(derContext0, der(derInteger, []byte{6}))
	nego := der(derContext1, der(derSequence, der(derSequence, der(derContext0, der(derOctets, token)))))

	return der(derSequence, append(version, nego...))
}

func writeCredSSPError(conn net.Conn) (err error) {
	version := der(derContext0, der(derInteger, []byte{6}))
	status := der(derContext4, der(derInteger, []byte{0, 0xc0, 0, 0, 0x6d}))
	_, localErr := conn.Write(der(derSequence, append(version, status...)))

	return localErr
}

func der(tag byte, payload []byte) (resultBytes []byte) {
	encoded := make([]byte, 0, len(payload)+derMaxHeader)
	encoded = append(encoded, tag)

	size := len(payload)
	switch {
	case size < derShortLimit:
		encoded = append(encoded, byte(size))
	case size < derByteLimit:
		encoded = append(encoded, derLongOne, byte(size))
	default:
		encoded = append(encoded, derLongTwo, byte(size>>derByteBits), byte(size))
	}

	return append(encoded, payload...)
}
