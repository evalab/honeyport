package testcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/evalab/honeyport/internal/config"
)

const keyFileMode = 0o600

func Create(directory string) (resultTLS config.TLS, err error) {
	key, localErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if localErr != nil {
		return config.TLS{}, localErr
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"honeyport.invalid"},
	}

	var certDER []byte

	certDER, localErr = x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)
	if localErr != nil {
		return config.TLS{}, localErr
	}

	var keyDER []byte

	keyDER, localErr = x509.MarshalPKCS8PrivateKey(key)
	if localErr != nil {
		return config.TLS{}, localErr
	}

	certPath := filepath.Join(directory, "cert.pem")
	keyPath := filepath.Join(directory, "key.pem")

	localErr = writePEM(certPath, "CERTIFICATE", certDER)
	if localErr != nil {
		return config.TLS{}, localErr
	}

	localErr = writePEM(keyPath, "PRIVATE KEY", keyDER)
	if localErr != nil {
		return config.TLS{}, localErr
	}

	return config.TLS{Cert: certPath, Key: keyPath}, nil
}

func writePEM(path, kind string, data []byte) (err error) {
	encoded := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data})

	return os.WriteFile(path, encoded, keyFileMode)
}
