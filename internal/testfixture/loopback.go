package testfixture

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func ServeOnce(t testing.TB, handle func(net.Conn) error) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			done <- err
			return
		}
		done <- handle(conn)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		if err := <-done; err != nil {
			t.Errorf("loopback server: %v", err)
		}
	})
	return listener.Addr().String()
}

func ServeTLS(t testing.TB, chain Chain, includeRoot bool, version uint16, group tls.CurveID) string {
	t.Helper()
	return ServeOnce(t, func(conn net.Conn) error {
		server := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{chain.TLS(includeRoot)},
			MinVersion:   version, MaxVersion: version, CurvePreferences: []tls.CurveID{group},
		})
		return server.Handshake()
	})
}

// SSHPacket frames the supplied ten SSH_MSG_KEXINIT name-lists.
func SSHPacket(lists [10]string) []byte {
	payload := make([]byte, 17)
	payload[0] = 20
	copy(payload[1:], "fixture-cookie!!")
	for _, list := range lists {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(list)))
		payload = append(payload, list...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	return append(packet, make([]byte, padding)...)
}

func ServeSSH(t testing.TB, packet []byte) string {
	t.Helper()
	return ServeOnce(t, func(conn net.Conn) error {
		reader := bufio.NewReader(conn)
		banner, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(banner, "SSH-2.0-") {
			return fmt.Errorf("invalid client SSH banner")
		}
		if _, err := io.WriteString(conn, "notice: mlkem768x25519-sha256 is banner text\r\nSSH-2.0-test-fixture\r\n"); err != nil {
			return err
		}
		var header [5]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return err
		}
		length := binary.BigEndian.Uint32(header[:4])
		if length < 6 || length > 35000 || header[4] < 4 {
			return fmt.Errorf("invalid client SSH packet framing")
		}
		payload := make([]byte, length-1)
		if _, err := io.ReadFull(reader, payload); err != nil {
			return err
		}
		if payload[0] != 20 {
			return fmt.Errorf("expected client SSH_MSG_KEXINIT")
		}
		_, err = conn.Write(packet)
		return err
	})
}

func SSHLists(kex string) [10]string {
	return [10]string{
		kex, "ssh-ed25519,rsa-sha2-256", "chacha20-poly1305@openssh.com,aes128-ctr", "aes256-gcm@openssh.com",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "",
	}
}
