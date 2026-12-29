package network

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/evidence"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const (
	maxSSHPacket   = 35000
	sshMsgKEXInit  = 20
	sshNameLists   = 10
	sshCookieBytes = 16
)

func (p *Prober) probeSSH(conn net.Conn, endpoint string) ([]contracts.CryptoObservation, error) {
	if _, err := io.WriteString(conn, "SSH-2.0-pqc-auditor\r\n"); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(conn, 1024)
	version, err := readSSHVersion(reader)
	if err != nil {
		return nil, err
	}
	if err := writeSSHOffer(conn); err != nil {
		return nil, err
	}
	offer, err := readSSHOffer(reader)
	if err != nil {
		return nil, err
	}
	offer.Version = version
	capture := evidence.Capture{Source: contracts.SourceNetworkSSH, Location: contracts.SourceLocation{Endpoint: endpoint}, Agility: contracts.AgilityUnknown, Time: time.Now()}
	observation := capture.Observation(contracts.AssetProtocol, "ssh", contracts.CanonicalCrypto{Name: "SSH"}, "ssh:"+version)
	observation.SSH = &offer
	result := []contracts.CryptoObservation{observation}
	for _, field := range []struct {
		name   string
		values []string
	}{
		{"kex", offer.KeyExchanges}, {"hostKey", offer.HostKeyAlgorithms},
		{"cipher", slices.Concat(offer.CiphersClientToServer, offer.CiphersServerToClient)},
	} {
		seen := make(map[string]bool)
		for _, name := range field.values {
			if seen[name] {
				continue
			}
			seen[name] = true
			if algorithm, ok := p.resolver.ResolveSSHOffer(field.name, name); ok {
				result = capture.WithAlgorithm(result, p.resolver, name, algorithm, observation.ID, field.name)
			}
		}
	}
	return result, nil
}

func readSSHVersion(reader *bufio.Reader) (string, error) {
	for range 16 {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return "", err
		}
		if !strings.HasPrefix(string(line), "SSH-") {
			continue
		}
		if len(line) > 255 {
			return "", errors.New("SSH identification exceeds 255 bytes")
		}
		identification := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
		for _, ch := range identification {
			if ch < 32 || ch > 126 {
				return "", errors.New("invalid SSH identification character")
			}
		}
		version, software, _ := strings.Cut(strings.TrimPrefix(identification, "SSH-"), "-")
		if (version == "2.0" || version == "1.99") && software != "" && software[0] != ' ' {
			return version, nil
		}
		return "", errors.New("unsupported SSH identification")
	}
	return "", errors.New("SSH identification not found")
}

func writeSSHOffer(w io.Writer) error {
	// Send the initial proposal so peers that wait for a client packet can
	// respond. The probe ends before algorithm selection or authentication.
	payload := make([]byte, 1+sshCookieBytes)
	payload[0] = sshMsgKEXInit
	if _, err := rand.Read(payload[1:]); err != nil {
		return err
	}
	for _, nameList := range []string{
		"mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256",
		"ssh-ed25519,rsa-sha2-256,ecdsa-sha2-nistp256", "aes128-ctr", "aes128-ctr",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "",
	} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(nameList)))
		payload = append(payload, nameList...)
	}
	payload = append(payload, make([]byte, 5)...)
	padding := 8 - ((5 + len(payload)) % 8)
	if padding < 4 {
		padding += 8
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, padding)...)
	if _, err := rand.Read(packet[len(packet)-padding:]); err != nil {
		return err
	}
	n, err := w.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func readSSHOffer(r io.Reader) (contracts.SSHOfferEvidence, error) {
	for range 8 {
		payload, err := readSSHPacket(r)
		if err != nil {
			return contracts.SSHOfferEvidence{}, err
		}
		switch payload[0] {
		case sshMsgKEXInit:
			return decodeSSHOffer(payload)
		case 2, 4: // SSH_MSG_IGNORE and SSH_MSG_DEBUG
			continue
		default:
			return contracts.SSHOfferEvidence{}, errors.New("unexpected packet before SSH_MSG_KEXINIT")
		}
	}
	return contracts.SSHOfferEvidence{}, errors.New("SSH_MSG_KEXINIT not received")
}

func readSSHPacket(r io.Reader) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length, padding := int(binary.BigEndian.Uint32(header[:4])), int(header[4])
	if length < 6 || length > maxSSHPacket-4 || (length+4)%8 != 0 || padding < 4 || padding >= length-1 {
		return nil, errors.New("invalid SSH packet length or padding")
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:len(body)-padding], nil
}

func decodeSSHOffer(payload []byte) (contracts.SSHOfferEvidence, error) {
	var offer contracts.SSHOfferEvidence
	if len(payload) < 1+sshCookieBytes || payload[0] != sshMsgKEXInit {
		return offer, errors.New("invalid SSH_MSG_KEXINIT header")
	}
	payload = payload[1+sshCookieBytes:]
	var lists [sshNameLists][]string
	for i := range lists {
		if len(payload) < 4 {
			return offer, errors.New("truncated SSH name-list")
		}
		length := binary.BigEndian.Uint32(payload[:4])
		payload = payload[4:]
		if length > uint32(len(payload)) || length == 0 && i < 8 {
			return offer, errors.New("invalid SSH name-list length")
		}
		if length != 0 {
			lists[i] = strings.Split(string(payload[:length]), ",")
			for _, name := range lists[i] {
				if !validSSHName(name) {
					return offer, errors.New("invalid SSH algorithm name")
				}
			}
		}
		payload = payload[length:]
	}
	if len(payload) != 5 || binary.BigEndian.Uint32(payload[1:]) != 0 {
		return offer, errors.New("invalid SSH_MSG_KEXINIT trailer")
	}
	offer.KeyExchanges = lists[0]
	offer.HostKeyAlgorithms = lists[1]
	offer.CiphersClientToServer = lists[2]
	offer.CiphersServerToClient = lists[3]
	return offer, nil
}

func validSSHName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, ch := range name {
		if ch < 33 || ch > 126 {
			return false
		}
	}
	return true
}
