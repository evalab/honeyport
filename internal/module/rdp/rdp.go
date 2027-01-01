package rdp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/core"
	"github.com/evalab/honeyport/internal/module"
)

const (
	tpktHeaderSize   = 4
	maxRequestSize   = 1024
	maxTokenSize     = 1 << 16
	negotiationSize  = 8
	protocolHybrid   = 2
	protocolHybridEx = 8
	serverReplySize  = 19
	certLifetime     = 24 * time.Hour
	tpktVersion      = 3
	serialBits       = 128
	derHeaderSize    = 2
	derSequenceTag   = 0x30
	derLengthMask    = 0x7f
	bitsPerByte      = 8
)

var errPacket = errors.New("invalid RDP packet")

type Handler struct {
	tlsConfig *tls.Config
	udp       *udpSessions
}

type udpSessions struct {
	mu     sync.Mutex
	active map[string]udpSession
}

type udpSession struct {
	sequence uint32
	created  time.Time
	id       string
}

func Registry() (resultMap map[string]core.Factory) { return map[string]core.Factory{"rdp": New} }

func New(listener config.Listener) (resultValue any, err error) {
	if listener.Transport == "udp" {
		return Handler{udp: &udpSessions{active: make(map[string]udpSession)}}, nil
	}

	var certificate tls.Certificate

	if listener.StartTLS != nil {
		loaded, localErr := tls.LoadX509KeyPair(listener.StartTLS.Cert, listener.StartTLS.Key)
		if localErr != nil {
			return nil, localErr
		}

		certificate = loaded
	} else {
		generated, localErr := selfSignedCertificate()
		if localErr != nil {
			return nil, localErr
		}

		certificate = generated
	}

	return Handler{tlsConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}}, nil
}

func (h Handler) ServeConn(ctx context.Context, conn net.Conn, session *module.Session) (err error) {
	request, localErr := readRequest(conn)
	if localErr != nil {
		return localErr
	}

	if !supportsHybrid(request) {
		return errPacket
	}

	response := []byte{
		3, 0, 0, serverReplySize, 14, 0xd0, 0, 0, 0, 0,
		0, 2, 0, negotiationSize, 0, protocolHybrid, 0, 0, 0,
	}

	_, localErr = conn.Write(response)
	if localErr != nil {
		return localErr
	}

	secure := tls.Server(conn, h.tlsConfig)

	localErr = secure.HandshakeContext(ctx)
	if localErr != nil {
		return localErr
	}

	return serveCredSSP(secure, session)
}

func readRequest(conn net.Conn) (resultBytes []byte, err error) {
	header := make([]byte, tpktHeaderSize)

	_, localErr := io.ReadFull(conn, header)
	if localErr != nil {
		return nil, localErr
	}

	if header[0] != tpktVersion {
		return nil, errPacket
	}

	size := int(binary.BigEndian.Uint16(header[2:4]))
	if size < tpktHeaderSize+negotiationSize || size > maxRequestSize {
		return nil, errPacket
	}

	request := make([]byte, size-tpktHeaderSize)
	_, localErr = io.ReadFull(conn, request)

	return request, localErr
}

func supportsHybrid(request []byte) (resultOK bool) {
	for index := 0; index+negotiationSize <= len(request); index++ {
		if request[index] != 1 || binary.LittleEndian.Uint16(request[index+2:index+4]) != negotiationSize {
			continue
		}

		protocols := binary.LittleEndian.Uint32(request[index+4 : index+negotiationSize])
		if protocols&(protocolHybrid|protocolHybridEx) != 0 {
			return true
		}
	}

	return false
}

func readTSRequest(conn net.Conn) (resultBytes []byte, err error) {
	header := make([]byte, derHeaderSize, maxTokenSize+derHeaderSize+derHeaderSize)

	_, localErr := io.ReadFull(conn, header)
	if localErr != nil {
		return nil, localErr
	}

	if header[0] != derSequenceTag {
		return nil, errPacket
	}

	length := int(header[1])
	if header[1]&0x80 != 0 {
		var encoded []byte

		length, encoded, localErr = readDERLength(conn, int(header[1]&derLengthMask))
		if localErr != nil {
			return nil, localErr
		}

		header = append(header, encoded...)
	}

	if length < 1 || length > maxTokenSize {
		return nil, errPacket
	}

	body := make([]byte, length)

	_, localErr = io.ReadFull(conn, body)
	if localErr != nil {
		return nil, localErr
	}

	var token asn1.RawValue

	_, localErr = asn1.Unmarshal(append(header, body...), &token)
	if localErr != nil || token.Tag != asn1.TagSequence {
		return nil, errPacket
	}

	return token.Bytes, nil
}

func readDERLength(conn net.Conn, count int) (decodedLength int, lengthBytes []byte, err error) {
	if count < 1 || count > 2 {
		return 0, nil, errPacket
	}

	encoded := make([]byte, count)

	_, localErr := io.ReadFull(conn, encoded)
	if localErr != nil {
		return 0, nil, localErr
	}

	length := 0
	for _, value := range encoded {
		length = length<<bitsPerByte | int(value)
	}

	return length, encoded, nil
}

func selfSignedCertificate() (resultCertificate tls.Certificate, err error) {
	key, localErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if localErr != nil {
		return tls.Certificate{}, localErr
	}

	var serial *big.Int

	serial, localErr = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if localErr != nil {
		return tls.Certificate{}, localErr
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(certLifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"honeyport.invalid"},
	}

	var encoded []byte

	encoded, localErr = x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)
	if localErr != nil {
		return tls.Certificate{}, localErr
	}

	return tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key}, nil
}
