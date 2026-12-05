package discover

import (
	"context"
	"crypto/tls"
	"net/http/httptest"
	"testing"
	"time"
)

func TestP256KeyExchangeProbe(t *testing.T) {
	for _, group := range []tls.CurveID{tls.CurveP256, tls.X25519} {
		t.Run(group.String(), func(t *testing.T) {
			server := httptest.NewUnstartedServer(nil)
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{group}}
			server.StartTLS()
			defer server.Close()
			for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
				probe := probeP256(context.Background(), server.Listener.Addr().String(), "localhost", version, 3*time.Second)
				if probe.OfferedGroupId != 23 {
					t.Fatalf("TLS %x: unexpected offer %d", version, probe.OfferedGroupId)
				}
				if group == tls.CurveP256 {
					if probe.Error != nil || probe.NegotiatedGroupId == nil || *probe.NegotiatedGroupId != 23 || probe.NegotiatedCipherSuite == nil {
						t.Fatalf("TLS %x: unexpected successful probe %+v", version, probe)
					}
				} else if probe.Error == nil || probe.NegotiatedGroupId != nil || probe.NegotiatedCipherSuite != nil {
					t.Fatalf("TLS %x: unexpected failed probe %+v", version, probe)
				}
			}
		})
	}
}
