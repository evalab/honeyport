package registry_test

import (
	"encoding/binary"
	"io"
	"net"
	"net/textproto"
	"testing"

	"github.com/evalab/honeyport/internal/testutil"
)

func TestPostgresPasswordExchange(t *testing.T) {
	t.Parallel()

	conn, events := serve(t, "postgres")
	defer testutil.Close(t, conn)

	postgresStartup(t, conn)

	request := make([]byte, 9)

	_, err := io.ReadFull(conn, request)
	if err != nil || request[0] != 'R' || binary.BigEndian.Uint32(request[5:]) != 3 {
		t.Fatalf("password request: %x, %v", request, err)
	}

	password := []byte{'p', 0, 0, 0, 11, 's', 'e', 'c', 'r', 'e', 't', 0}

	_, err = conn.Write(password)
	if err != nil {
		t.Fatal(err)
	}

	message := make([]byte, 5)

	_, err = io.ReadFull(conn, message)
	if err != nil || message[0] != 'E' {
		t.Fatalf("denial: %x, %v", message, err)
	}

	testutil.Close(t, conn)

	hasAuth(t, events)
}

func postgresStartup(t *testing.T, conn net.Conn) {
	t.Helper()

	_, err := conn.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47})
	if err != nil {
		t.Fatal(err)
	}

	sslDecision := make([]byte, 1)

	_, err = io.ReadFull(conn, sslDecision)
	if err != nil || sslDecision[0] != 'N' {
		t.Fatalf("SSL decision: %q, %v", sslDecision, err)
	}

	startupFields := []byte("user\x00demo\x00\x00")
	startup := make([]byte, 8, 8+len(startupFields))
	startup[5] = 3
	startup = append(startup, startupFields...)
	binary.BigEndian.PutUint32(startup[:4], uint32(len(startup)))

	_, err = conn.Write(startup)
	if err != nil {
		t.Fatal(err)
	}
}

func TestMySQLPasswordExchange(t *testing.T) {
	t.Parallel()

	conn, events := serve(t, "mysql")
	defer testutil.Close(t, conn)

	header := make([]byte, 4)

	_, err := io.ReadFull(conn, header)
	if err != nil {
		t.Fatal(err)
	}

	size := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	greeting := make([]byte, size)

	_, err = io.ReadFull(conn, greeting)
	if err != nil || greeting[0] != 10 {
		t.Fatalf("greeting: %x, %v", greeting, err)
	}

	loginFields := []byte("demo\x00\x06secret\x00mysql_native_password\x00")
	login := make([]byte, 32, 32+len(loginFields))
	binary.LittleEndian.PutUint32(login[:4], 0x00088201)
	login = append(login, loginFields...)
	request := append([]byte{byte(len(login)), 0, 0, 1}, login...)

	_, err = conn.Write(request)
	if err != nil {
		t.Fatal(err)
	}

	_, err = io.ReadFull(conn, header)
	if err != nil {
		t.Fatal(err)
	}

	response := make([]byte, header[0])

	_, err = io.ReadFull(conn, response)
	if err != nil || response[0] != 0xff {
		t.Fatalf("denial: %x, %v", response, err)
	}

	testutil.Close(t, conn)

	hasAuth(t, events)
}

func TestIMAPLogin(t *testing.T) {
	t.Parallel()

	conn, events := serve(t, "imap")
	defer testutil.Close(t, conn)

	client := textproto.NewConn(conn)

	banner, err := client.ReadLine()
	if err != nil || banner != "* OK IMAP4rev1 ready" {
		t.Fatalf("banner: %q, %v", banner, err)
	}

	err = client.PrintfLine("A1 LOGIN demo secret")
	if err != nil {
		t.Fatal(err)
	}

	response, err := client.ReadLine()
	if err != nil || response != "A1 NO authentication failed" {
		t.Fatalf("login: %q, %v", response, err)
	}

	testutil.Close(t, conn)

	hasAuth(t, events)
}
