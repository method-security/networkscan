package postgres

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// Exercise the two independent connections used by enumeration, including the
// exact combination of SSL refusal and HBA rejection reported in production.
func TestEnumerateSSLRequirement(t *testing.T) {
	for _, tc := range []struct {
		name, message string
		sslReply      byte
		required      bool
	}{
		{"hba-no-encryption", `no pg_hba.conf entry for host "3.146.120.194", user "networkscan", database "postgres", no encryption`, 'N', false},
		{"hba-ssl-off", `no pg_hba.conf entry for host "127.0.0.1", user "postgres", database "template1", SSL off`, 'S', false},
		{"ssl-unavailable", "SSL is not enabled on the server", 'N', false},
		{"ssl-in-name", `database "ssl_required" does not exist`, 'S', false},
		{"ssl-error", "SSL configuration error", 'S', false},
		{"explicit-requirement", "SSL connection is required", 'S', true},
		{"explicit-provider-requirement", "SSL connection is required. Please specify SSL options and retry.", 'S', true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			t.Cleanup(func() { _ = listener.Close(); <-done })
			go func() {
				defer close(done)
				for _, ssl := range []bool{true, false} {
					conn, err := listener.Accept()
					if err != nil {
						t.Error(err)
						return
					}
					func() {
						defer func() { _ = conn.Close() }()
						_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
						var header [4]byte
						if _, err := io.ReadFull(conn, header[:]); err != nil {
							t.Error(err)
							return
						}
						n := binary.BigEndian.Uint32(header[:])
						if n < 8 || n > 1024 {
							t.Errorf("invalid request length: %d", n)
							return
						}
						request := make([]byte, n-4)
						if _, err := io.ReadFull(conn, request); err != nil {
							t.Error(err)
							return
						}
						if ssl {
							if n != 8 || binary.BigEndian.Uint32(request) != uint32(sslRequestCode) {
								t.Error("expected SSLRequest")
							}
							_, err = conn.Write([]byte{tc.sslReply})
						} else {
							if binary.BigEndian.Uint32(request) != uint32(protocolVersion) {
								t.Error("expected StartupMessage")
							}
							body := []byte("SFATAL\x00C28000\x00M" + tc.message + "\x00\x00")
							packet := binary.BigEndian.AppendUint32([]byte{'E'}, uint32(len(body)+4))
							_, err = conn.Write(append(packet, body...))
						}
						if err != nil {
							t.Error(err)
						}
					}()
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result, errs := (&LibraryEnumeratePostgres{}).EnumerateTarget(ctx, listener.Addr().String())
			details := result.EnumeratePostgresDetails
			if details.SslSupported == nil || *details.SslSupported != (tc.sslReply == 'S') {
				t.Errorf("SSL support: %v", details.SslSupported)
			}
			if tc.required {
				if details.SslRequired == nil || !*details.SslRequired || len(errs) != 0 {
					t.Errorf("explicit requirement: %+v; errors %v", details, errs)
				}
			} else {
				if details.SslRequired != nil {
					t.Errorf("ambiguous response must leave SSL requirement unknown: %v", *details.SslRequired)
				}
				want := "server error: " + tc.message
				if details.Error == nil || *details.Error != want || len(errs) != 1 || errs[0] != want {
					t.Errorf("server error not preserved: %+v; errors %v", details, errs)
				}
			}
		})
	}
}
