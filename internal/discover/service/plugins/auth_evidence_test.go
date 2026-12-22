package plugins

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPostgresErrorDoesNotEstablishAuthentication(t *testing.T) {
	for _, tc := range []struct{ code, message string }{
		{"28000", `no pg_hba.conf entry for host "127.0.0.1", user "networkscan", database "postgres", no encryption`},
		{"28000", `role "networkscan" is not permitted to log in`},
		{"3D000", `database "postgres" does not exist`},
		{"53300", "too many connections"},
	} {
		t.Run(tc.message, func(t *testing.T) {
			packet := nativeDatabasePG('E', []byte("SFATAL\x00C"+tc.code+"\x00M"+tc.message+"\x00\x00"))
			_, meta, err := postgresStartupReply(bytes.NewReader(packet))
			if err != nil {
				t.Fatal(err)
			}
			if _, present := meta["authRequired"]; present {
				t.Errorf("error alone must not set authRequired: %v", meta)
			}
			if meta["sqlState"] != tc.code || meta["errorMsg"] != tc.message {
				t.Errorf("error evidence lost: %v", meta)
			}
		})
	}
}

func TestSybasePacketOrderDoesNotEstablishAuthentication(t *testing.T) {
	// Strip the TDS packet header, as Detect does before parsing the token.
	meta, err := sybasePreauthError(nativeDatabaseSybase()[8:])
	if err != nil {
		t.Fatal(err)
	}
	if _, present := meta["authRequired"]; present {
		t.Errorf("packet order error must not set authRequired: %v", meta)
	}
	if meta["errorCode"] != "1621" || meta["errorMsg"] == "" {
		t.Errorf("error evidence lost: %v", meta)
	}
}

func TestElasticsearchAuthenticationVersusAuthorization(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			reason := "action is unauthorized for anonymous user"
			if status == http.StatusUnauthorized {
				reason = "missing authentication credentials"
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, fmt.Sprintf(`{"error":{"type":"security_exception","reason":%q},"status":%d}`, reason, status))
			}))
			defer server.Close()
			addr := server.Listener.Addr().(*net.TCPAddr)
			result, err := (ElasticsearchFingerprinter{}).Detect(context.Background(), addr.IP, addr.Port, "localhost", 2)
			if err != nil || result == nil {
				t.Fatalf("detection failed: %v", err)
			}
			meta := result.Metadata.Generic.Metadata
			if status == http.StatusUnauthorized {
				if meta["authRequired"] != "true" {
					t.Errorf("authentication challenge lost: %v", meta)
				}
			} else if _, present := meta["authRequired"]; present {
				t.Errorf("authorization denial must not set authRequired: %v", meta)
			}
			if meta["errorType"] != "security_exception" || meta["errorMsg"] != reason {
				t.Errorf("error evidence lost: %v", meta)
			}
		})
	}
}
