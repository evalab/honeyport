package rdp_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/evalab/honeyport/internal/config"
	"github.com/evalab/honeyport/internal/event"
	"github.com/evalab/honeyport/internal/module/rdp"
	"github.com/evalab/honeyport/internal/testcert"
	"github.com/evalab/honeyport/internal/testutil"
)

func TestNTLMChallengeAndDenial(t *testing.T) {
	t.Parallel()

	certificate, err := testcert.Create(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	value, err := rdp.New(config.Listener{StartTLS: &certificate})
	if err != nil {
		t.Fatal(err)
	}

	handler, ok := value.(rdp.Handler)
	if !ok {
		t.Fatal("unexpected handler")
	}

	client, server := net.Pipe()
	defer testutil.Close(t, client)

	testutil.SetDeadline(t, client, time.Now().Add(3*time.Second))

	events := make(chan event.Event, 1)
	serverDone := serveTestConn(handler, server, events)

	secure := exchangeCredSSP(
		t,
		client,
		certificate.Cert,
		ntlmRequest(1),
	)
	checkChallenge(t, readDER(t, secure))

	_, err = secure.Write(ntlmRequest(3))
	if err != nil {
		t.Fatal(err)
	}

	denial := readDER(t, secure)
	if !bytes.Contains(denial, []byte{0xc0, 0, 0, 0x6d}) {
		t.Fatalf("missing logon failure: %x", denial)
	}

	select {
	case entry := <-events:
		if entry.Event != "auth_attempt" || entry.Detail != "NTLM authentication" {
			t.Fatalf("unexpected event: %+v", entry)
		}
	case <-time.After(time.Second):
		t.Fatal("no auth event")
	}

	testutil.Close(t, client)
	testutil.Wait(t, serverDone)
}

func ntlmRequest(kind uint32) (resultBytes []byte) {
	message := make([]byte, 12)
	copy(message, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(message[8:], kind)

	version := testDER(0xa0, []byte{0x02, 0x01, 0x06})
	nego := testDER(0xa1, testDER(0x30, testDER(0x30, testDER(0xa0, testDER(0x04, message)))))

	return testDER(0x30, append(version, nego...))
}

func testDER(tag byte, value []byte) (resultBytes []byte) {
	return append([]byte{tag, byte(len(value))}, value...)
}

func readDER(t *testing.T, reader io.Reader) (resultBytes []byte) {
	t.Helper()

	header := make([]byte, 2)

	_, err := io.ReadFull(reader, header)
	if err != nil {
		t.Fatal(err)
	}

	body := make([]byte, header[1])

	_, err = io.ReadFull(reader, body)
	if err != nil {
		t.Fatal(err)
	}

	return body
}

func checkChallenge(t *testing.T, challenge []byte) {
	t.Helper()

	_, payload, ok := bytes.Cut(challenge, []byte("NTLMSSP\x00"))
	if !ok || len(payload) < 4 || binary.LittleEndian.Uint32(payload) != 2 {
		t.Fatalf("missing NTLM challenge: %x", challenge)
	}
}
