package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"

	commonprotocolfern "github.com/Method-Security/networkscan/generated/go/common/protocol"
	cryptossh "golang.org/x/crypto/ssh"
)

func TestAuthenticationDiscoverySendsOnlyNone(t *testing.T) {
	for _, tc := range []struct {
		name                                     string
		password, publicKey, noAuth, interactive bool
		want                                     []commonprotocolfern.SshAuthMethod
	}{
		{name: "password", password: true, want: []commonprotocolfern.SshAuthMethod{"PASSWORD"}},
		{name: "public key", publicKey: true, want: []commonprotocolfern.SshAuthMethod{"PUBLIC_KEY"}},
		{name: "both", password: true, publicKey: true, want: []commonprotocolfern.SshAuthMethod{"PASSWORD", "PUBLIC_KEY"}},
		{name: "none accepted", noAuth: true},
		{name: "unmodeled method", interactive: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := cryptossh.NewSignerFromKey(private)
			if err != nil {
				t.Fatal(err)
			}
			type observed struct {
				attempts, users                 []string
				credentials, channels, requests int
				err                             error
			}
			result := make(chan observed, 1)
			obs := observed{}
			config := &cryptossh.ServerConfig{
				NoClientAuth: tc.noAuth,
				AuthLogCallback: func(conn cryptossh.ConnMetadata, method string, _ error) {
					obs.attempts = append(obs.attempts, method)
					obs.users = append(obs.users, conn.User())
				},
			}
			reject := errors.New("unexpected credential attempt")
			if tc.password {
				config.PasswordCallback = func(cryptossh.ConnMetadata, []byte) (*cryptossh.Permissions, error) {
					obs.credentials++
					return nil, reject
				}
			}
			if tc.publicKey {
				config.PublicKeyCallback = func(cryptossh.ConnMetadata, cryptossh.PublicKey) (*cryptossh.Permissions, error) {
					obs.credentials++
					return nil, reject
				}
			}
			if tc.interactive {
				config.KeyboardInteractiveCallback = func(cryptossh.ConnMetadata, cryptossh.KeyboardInteractiveChallenge) (*cryptossh.Permissions, error) {
					obs.credentials++
					return nil, reject
				}
			}
			config.AddHostKey(signer)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					obs.err = err
					result <- obs
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				server, channels, requests, err := cryptossh.NewServerConn(conn, config)
				if err == nil {
					defer func() { _ = server.Close() }()
					for channel := range channels {
						obs.channels++
						_ = channel.Reject(cryptossh.Prohibited, "no sessions")
					}
					for request := range requests {
						obs.requests++
						if request.WantReply {
							_ = request.Reply(false, nil)
						}
					}
				}
				result <- obs
			}()
			methods, err := advertisedAuthMethods(context.Background(), listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			if len(methods) != len(tc.want) {
				t.Fatalf("methods=%v want=%v", methods, tc.want)
			}
			for _, want := range tc.want {
				if !slices.Contains(methods, want) {
					t.Fatalf("methods=%v missing=%v", methods, want)
				}
			}

			select {
			case got := <-result:
				if got.err != nil {
					t.Fatal(got.err)
				}
				if !reflect.DeepEqual(got.attempts, []string{"none"}) || !reflect.DeepEqual(got.users, []string{"method"}) {
					t.Fatalf("attempts=%v users=%v", got.attempts, got.users)
				}
				if got.credentials != 0 || got.channels != 0 || got.requests != 0 {
					t.Fatalf("unexpected activity: %#v", got)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("probe did not disconnect")
			}
		})
	}
}

func TestAuthenticationDiscoveryCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	methods, err := advertisedAuthMethods(ctx, "127.0.0.1:1")
	if err == nil || methods != nil {
		t.Fatalf("methods=%v err=%v", methods, err)
	}
}
