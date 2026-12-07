package ssh

import (
	// Standard
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	// External
	commonprotocolfern "github.com/Method-Security/networkscan/generated/go/common/protocol"
	"github.com/Method-Security/networkscan/internal/netdial"
	ssh "golang.org/x/crypto/ssh"
)

// readSSHVersion preserves any following packet bytes in the shared reader.
// Limits bound both pre-identification banners and malformed identification lines.
func readSSHVersion(reader *bufio.Reader) (string, error) {
	for range 50 {
		raw, err := reader.ReadSlice('\n')
		if err != nil {
			return "", fmt.Errorf("read SSH identification: %w", err)
		}
		if len(raw) > 255 {
			return "", fmt.Errorf("SSH identification line exceeds 255 bytes")
		}
		line := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return "", fmt.Errorf("unsupported SSH identification %q", line)
			}
			return line, nil
		}
	}
	return "", fmt.Errorf("SSH identification not found")
}

// kexInit follows RFC 4253 section 7.1, preserving the ten distinct name lists.
type kexInit struct {
	Cookie                  [16]byte
	Kex                     []string
	HostKey                 []string
	CipherClientServer      []string
	CipherServerClient      []string
	MACClientServer         []string
	MACServerClient         []string
	CompressionClientServer []string
	CompressionServerClient []string
	LanguageClientServer    []string
	LanguageServerClient    []string
	FirstKexPacketFollows   bool
	Reserved                uint32
}

// readKexInit consumes a complete unencrypted SSH packet across fragmented reads.
// Servers send KEXINIT after identification, without requiring a client KEXINIT.
func readKexInit(reader io.Reader) (*kexInit, string, error) {
	for range 16 {
		var header [5]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return nil, "", fmt.Errorf("read SSH packet header: %w", err)
		}
		length := binary.BigEndian.Uint32(header[:4])
		padding := uint32(header[4])
		if length < 6 || length > 256*1024 || padding < 4 || padding+2 > length || (length+4)%8 != 0 {
			return nil, "", fmt.Errorf("invalid SSH packet length or padding")
		}
		body := make([]byte, int(length)-1)
		if _, err := io.ReadFull(reader, body); err != nil {
			return nil, "", fmt.Errorf("read SSH packet: %w", err)
		}
		payload := body[:uint32(len(body))-padding]
		switch payload[0] {
		case 2, 4: // SSH_MSG_IGNORE / SSH_MSG_DEBUG
			continue
		case 20: // SSH_MSG_KEXINIT
			var kex kexInit
			if err := ssh.Unmarshal(payload[1:], &kex); err != nil {
				return nil, "", fmt.Errorf("decode SSH KEXINIT: %w", err)
			}
			return &kex, bytesToASCII(append(header[:], body...)), nil
		default:
			return nil, "", fmt.Errorf("expected SSH KEXINIT, received message %d", payload[0])
		}
	}
	return nil, "", fmt.Errorf("SSH KEXINIT not found")
}

func bytesToASCII(data []byte) string {
	var result strings.Builder
	for _, b := range data {
		if b >= 32 && b <= 126 {
			result.WriteByte(b)
		} else {
			result.WriteByte('.')
		}
	}
	return result.String()
}

// extractAlgorithms matches complete names in advertised order. The report
// exposes the deduplicated union of both traffic directions, not preference ranks.
func extractAlgorithms[T comparable](known map[string]T, lists ...[]string) []T {
	var found []T
	seen := make(map[T]bool)
	for _, names := range lists {
		for _, name := range names {
			if value, ok := known[name]; ok && !seen[value] {
				found = append(found, value)
				seen[value] = true
			}
		}
	}
	return found
}

func setAlgorithmCapabilities(info *commonprotocolfern.SshServerInfo, kex *kexInit) {
	info.SupportedKex = extractAlgorithms(commonKeyExchangeAlgos, kex.Kex)
	info.HostKeyAlgos = extractAlgorithms(commonHostKeyAlgos, kex.HostKey)
	info.SupportedCiphers = extractAlgorithms(commonCiphers, kex.CipherClientServer, kex.CipherServerClient)
	info.SupportedMacs = extractAlgorithms(commonMACs, kex.MACClientServer, kex.MACServerClient)
	strict := slices.Contains(kex.Kex, "kex-strict-s-v00@openssh.com")
	info.StrictKexSupported = &strict
}

// advertisedAuthMethods asks which methods may continue for username "method".
// x/crypto/ssh sends "none" first. The callback captures the structured response
// and aborts before any credential method; no session or command is requested.
func advertisedAuthMethods(ctx context.Context, target string) ([]commonprotocolfern.SshAuthMethod, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := netdial.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("connect for SSH authentication discovery: %w", err)
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	discoveryComplete := errors.New("SSH authentication methods collected")
	var methods []commonprotocolfern.SshAuthMethod
	config := &ssh.ClientConfig{
		User:            "method",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		// Auth stays empty: never configure a password, public key, or interactive response.
		AuthCallback: func(auth *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			if auth.AllowedMethods == nil {
				// A transport/protocol error provides no method list. Let the
				// library return its original error rather than claiming discovery.
				return nil, nil
			}
			methods = extractAlgorithms(map[string]commonprotocolfern.SshAuthMethod{
				"password":  commonprotocolfern.SshAuthMethodPassword,
				"publickey": commonprotocolfern.SshAuthMethodPublicKey,
			}, auth.AllowedMethods)
			return nil, discoveryComplete
		},
	}
	client, _, _, err := ssh.NewClientConn(conn, target, config)
	if client != nil {
		// The server accepted "none". Disconnect without opening any channel;
		// no password/public-key method was advertised, so leave those unset.
		_ = client.Close()
	}
	if errors.Is(err, discoveryComplete) || err == nil {
		return methods, nil
	}
	return nil, fmt.Errorf("discover SSH authentication methods: %w", err)
}
