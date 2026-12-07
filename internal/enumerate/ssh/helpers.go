package ssh

import (
	// Standard
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	// External
	commonprotocolfern "github.com/Method-Security/networkscan/generated/go/common/protocol"
	"github.com/Method-Security/networkscan/internal/netdial"
	svc1log "github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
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

// passwordAuthSupported performs a password fallback check on the target.
func passwordAuthSupported(ctx context.Context, target string) (*bool, error) {
	// Initialize
	log := svc1log.FromContext(ctx)

	config := &ssh.ClientConfig{
		User:            "test",
		Timeout:         30 * time.Second,
		Auth:            []ssh.AuthMethod{ssh.Password("test")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	log.Debug("Attempting to connect to %s", svc1log.SafeParam("target", target))
	conn, err := netdial.DialContext(ctx, "tcp", target, netdial.WithTimeout(config.Timeout))
	if err == nil && config.Timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(config.Timeout))
	}
	if conn != nil {
		defer func() { _ = conn.Close() }()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
	}
	var client *ssh.Client
	if err == nil {
		clientConn, chans, reqs, clientErr := ssh.NewClientConn(conn, target, config)
		if clientErr != nil {
			_ = conn.Close()
			err = clientErr
		} else {
			// Keep the deadline for the authentication probe session.
			client = ssh.NewClient(clientConn, chans, reqs)
		}
	}
	if err != nil {
		if strings.Contains(err.Error(), "no supported methods remain") && strings.Contains(err.Error(), "password") {
			log.Error("Password support but username/password not correct for %s", svc1log.SafeParam("error", err.Error()))
			fallback := true
			return &fallback, fmt.Errorf("password support but username/password not correct for %s: %w", target, err)
		}
		log.Error("Failed to connect to %s", svc1log.SafeParam("error", err.Error()))
		return nil, fmt.Errorf("failed to connect to %s: %w", target, err)
	}

	session, err := client.NewSession()
	if err != nil {
		log.Error("Failed to create session for %s", svc1log.SafeParam("error", err.Error()))
		return nil, fmt.Errorf("failed to create session for %s: %w", target, err)
	}

	log.Debug("Running a simple command on %s to test password authentication", svc1log.SafeParam("target", target))
	err = session.Run("true")
	if err != nil {
		log.Error("Password authentication failed for %s", svc1log.SafeParam("error", err.Error()))
		return nil, fmt.Errorf("password authentication failed for %s: %w", target, err)
	}

	err = session.Close()
	if err != nil {
		log.Error("Failed to close session for %s", svc1log.SafeParam("error", err.Error()))
		return nil, fmt.Errorf("failed to close session for %s: %w", target, err)
	}

	err = client.Close()
	if err != nil {
		log.Error("Failed to close client for %s", svc1log.SafeParam("error", err.Error()))
		return nil, fmt.Errorf("failed to close client for %s: %w", target, err)
	}

	fallback := true
	log.Debug("Password authentication supported for %s", svc1log.SafeParam("target", target))
	return &fallback, nil
}
