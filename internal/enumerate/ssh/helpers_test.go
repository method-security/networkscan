package ssh

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	commonprotocolfern "github.com/Method-Security/networkscan/generated/go/common/protocol"
	cryptossh "golang.org/x/crypto/ssh"
)

func kexPacket(kex kexInit) []byte {
	payload := append([]byte{20}, cryptossh.Marshal(&kex)...)
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	packet := make([]byte, 5+len(payload)+padding)
	binary.BigEndian.PutUint32(packet[:4], uint32(len(packet)-4))
	packet[4] = byte(padding)
	copy(packet[5:], payload)
	return packet
}

type fragmentedReader struct{ io.Reader }

func (r fragmentedReader) Read(p []byte) (int, error) {
	if len(p) > 3 {
		p = p[:3]
	}
	return r.Reader.Read(p)
}

func TestIdentificationAndKexPacket(t *testing.T) {
	want := kexInit{
		Kex:                  []string{"mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-s-v00@openssh.com"},
		HostKey:              []string{"ssh-ed25519"},
		CipherClientServer:   []string{"aes256-ctr", "3des-cbc"},
		CipherServerClient:   []string{"aes256-ctr", "aes128-ctr"},
		MACClientServer:      []string{"hmac-sha2-256-etm@openssh.com"},
		MACServerClient:      []string{"hmac-sha2-512"},
		LanguageClientServer: []string{strings.Repeat("x", 2000)},
	}
	stream := append([]byte("Welcome\r\nSSH-2.0-test\r\n"), kexPacket(want)...)
	for _, fragmented := range []bool{false, true} {
		t.Run(map[bool]string{false: "coalesced", true: "fragmented"}[fragmented], func(t *testing.T) {
			var input io.Reader = bytes.NewReader(stream)
			if fragmented {
				input = fragmentedReader{input}
			}
			reader := bufio.NewReader(input)
			version, err := readSSHVersion(reader)
			if err != nil || version != "SSH-2.0-test" {
				t.Fatalf("version=%q err=%v", version, err)
			}
			got, _, err := readKexInit(reader)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(cryptossh.Marshal(got), cryptossh.Marshal(&want)) {
				t.Fatal("KEXINIT mismatch")
			}
			var info commonprotocolfern.SshServerInfo
			setAlgorithmCapabilities(&info, got)
			if !reflect.DeepEqual(info.SupportedKex, []commonprotocolfern.KeyExchangeAlgorithm{"MLKEM768_X25519_SHA256", "CURVE25519_SHA256"}) {
				t.Fatalf("KEX: %v", info.SupportedKex)
			}
			if !reflect.DeepEqual(info.HostKeyAlgos, []commonprotocolfern.HostKeyAlgorithm{"SSH_ED25519"}) {
				t.Fatalf("keys: %v", info.HostKeyAlgos)
			}
			if !reflect.DeepEqual(info.SupportedCiphers, []commonprotocolfern.CipherAlgorithm{"AES_256_CTR", "TRIPLE_DES_CBC", "AES_128_CTR"}) {
				t.Fatalf("ciphers: %v", info.SupportedCiphers)
			}
			if !reflect.DeepEqual(info.SupportedMacs, []commonprotocolfern.MacAlgorithm{"HMAC_SHA2_256_ETM_OPENSSH", "HMAC_SHA2_512"}) {
				t.Fatalf("MACs: %v", info.SupportedMacs)
			}
			if info.StrictKexSupported == nil || !*info.StrictKexSupported {
				t.Fatal("strict KEX missing")
			}
		})
	}
}

func TestExactNamesAndCategories(t *testing.T) {
	var info commonprotocolfern.SshServerInfo
	setAlgorithmCapabilities(&info, &kexInit{
		Kex:                []string{"prefix-curve25519-sha256", "curve25519-sha256@unrecognized.example", "ssh-ed25519", "kex-strict-c-v00@openssh.com"},
		HostKey:            []string{"rsa-sha2-256", "rsa-sha2-256"},
		CipherClientServer: []string{"aes256-ctr@unrecognized.example", "3des-ede3-cbc"},
		MACClientServer:    []string{"umac-1"},
	})
	if len(info.SupportedKex) != 0 || len(info.SupportedCiphers) != 0 || len(info.SupportedMacs) != 0 {
		t.Fatal("unexpected algorithm match")
	}
	if !reflect.DeepEqual(info.HostKeyAlgos, []commonprotocolfern.HostKeyAlgorithm{"RSA_SHA2_256"}) {
		t.Fatalf("keys: %v", info.HostKeyAlgos)
	}
	if info.StrictKexSupported == nil || *info.StrictKexSupported {
		t.Fatal("client marker must not signal server strict KEX")
	}
}

func TestMalformedKexPackets(t *testing.T) {
	valid := kexPacket(kexInit{})
	padding := bytes.Clone(valid)
	padding[4] = 255
	names := bytes.Clone(valid)
	binary.BigEndian.PutUint32(names[22:26], 0xffffffff)
	message := bytes.Clone(valid)
	message[5] = 1
	for name, packet := range map[string][]byte{
		"header": {0, 0}, "oversized": {0, 8, 0, 0, 4}, "padding": padding,
		"truncated": valid[:len(valid)-1], "name list": names, "message": message,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := readKexInit(bytes.NewReader(packet)); err == nil {
				t.Fatal("accepted malformed packet")
			}
		})
	}
}

func TestIdentificationLimits(t *testing.T) {
	for _, input := range []string{"SSH-1.5-old\r\n", strings.Repeat("x", 5000) + "\n", strings.Repeat("banner\n", 51), "SSH-2.0-incomplete"} {
		if _, err := readSSHVersion(bufio.NewReader(strings.NewReader(input))); err == nil {
			t.Fatal("accepted invalid identification")
		}
	}
}

func checkCatalog[T ~string](t *testing.T, catalog map[string]T, parse func(string) (T, error)) {
	t.Helper()
	for wire, value := range catalog {
		if _, err := parse(string(value)); err != nil {
			t.Errorf("%s maps to an undeclared enum %q: %v", wire, value, err)
		}
	}
}

func TestCatalogMatchesGeneratedSchema(t *testing.T) {
	checkCatalog(t, commonKeyExchangeAlgos, commonprotocolfern.NewKeyExchangeAlgorithmFromString)
	checkCatalog(t, commonHostKeyAlgos, commonprotocolfern.NewHostKeyAlgorithmFromString)
	checkCatalog(t, commonCiphers, commonprotocolfern.NewCipherAlgorithmFromString)
	checkCatalog(t, commonMACs, commonprotocolfern.NewMacAlgorithmFromString)
	if _, err := commonprotocolfern.NewKeyExchangeAlgorithmFromString("CURVE25519SHA256"); err != nil {
		t.Fatal("historical report identifiers must remain readable", err)
	}
}

// An independent SSH implementation exercises real identification and KEXINIT framing.
func TestReadCapabilitiesFromSSHServer(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &cryptossh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		// The scanner intentionally disconnects after the advertised capabilities.
		_, _, _, _ = cryptossh.NewServerConn(conn, config)
	}()
	conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = conn.Write([]byte("SSH-2.0-enum-test\r\n")); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	if _, err = readSSHVersion(reader); err != nil {
		t.Fatal(err)
	}
	kex, _, err := readKexInit(reader)
	if err != nil {
		t.Fatal(err)
	}
	var info commonprotocolfern.SshServerInfo
	setAlgorithmCapabilities(&info, kex)
	if !reflect.DeepEqual(info.HostKeyAlgos, []commonprotocolfern.HostKeyAlgorithm{"SSH_ED25519"}) {
		t.Fatalf("keys: %v", info.HostKeyAlgos)
	}
	if len(info.SupportedKex) == 0 || len(info.SupportedCiphers) == 0 {
		t.Fatal("missing advertised capabilities")
	}
	_ = conn.Close()
	<-done
}
