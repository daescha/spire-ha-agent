package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
	"time"

	discovery_v3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	broker "github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	workload "github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// A side without an entry for the workload answers with no SVIDs, which must not remove the other side's.
func TestBrokerEmptySideKeepsSVIDs(t *testing.T) {
	dir := failoverDir(t)
	sideA, sideB := failoverSides(t, dir)
	startFakeSide(t, sideA)
	startFakeSide(t, sideB)
	sideB.fb.setSVIDResp(&broker.SubscribeToX509SVIDResponse{})
	haSock := dir + "/main/api.sock"
	epSock := dir + "/ep/broker.sock"
	bootBroker(t, writeFailoverConfig(t, dir, sideA, sideB, ""), haSock, epSock)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	td := spiffeid.RequireTrustDomainFromString("example.org")

	wlStream, err := dialWorkload(t, haSock).FetchX509SVID(ctx, &workload.X509SVIDRequest{})
	if err != nil {
		t.Fatalf("FetchX509SVID: %v", err)
	}
	ec := dialEndpoint(t, "unix://"+epSock, spiffeid.RequireFromPath(td, "/downstream"), sideA.ca,
		[]*x509.Certificate{sideA.ca.cert, sideB.ca.cert})
	epStream, err := ec.SubscribeToX509SVID(brokerMD(ctx), &broker.SubscribeToX509SVIDRequest{Reference: pidWorkloadReference(os.Getpid())})
	if err != nil {
		t.Fatalf("ep SubscribeToX509SVID: %v", err)
	}
	sdsStream, err := dialSDS(t, haSock).StreamSecrets(ctx)
	if err != nil {
		t.Fatalf("StreamSecrets: %v", err)
	}
	if err := sdsStream.Send(&discovery_v3.DiscoveryRequest{}); err != nil {
		t.Fatalf("StreamSecrets send: %v", err)
	}

	// Each returns the DER leaf of the next message, or "" if it has no SVID.
	streams := map[string]func() (string, error){
		"workload API": func() (string, error) {
			r, err := wlStream.Recv()
			if err != nil || len(r.Svids) == 0 {
				return "", err
			}
			return string(r.Svids[0].X509Svid), nil
		},
		"broker endpoint": func() (string, error) {
			r, err := epStream.Recv()
			if err != nil || len(r.Svids) == 0 {
				return "", err
			}
			return string(r.Svids[0].X509Svid), nil
		},
		"SDS": func() (string, error) {
			r, err := sdsStream.Recv()
			if err != nil {
				return "", err
			}
			block, _ := pem.Decode(sdsByName(t, r)["spiffe://example.org/myworkload"].GetTlsCertificate().GetCertificateChain().GetInlineBytes())
			if block == nil {
				return "", nil
			}
			return string(block.Bytes), nil
		},
	}
	hasSVID := func(leaf string) bool { return leaf != "" }
	for name, recv := range streams {
		recvUntil(t, name+" first SVID", recv, hasSVID)
	}

	sideB.fb.setSVIDResp(&broker.SubscribeToX509SVIDResponse{})
	time.Sleep(500 * time.Millisecond)
	id := spiffeid.RequireFromPath(td, "/myworkload")
	leaf := sideA.ca.issue(t, id)
	sideA.fb.setSVIDResp(&broker.SubscribeToX509SVIDResponse{Svids: []*broker.X509SVID{{
		SpiffeId: id.String(), X509Svid: leaf.cert.Raw, X509SvidKey: pkcs8(t, leaf.key), Bundle: sideA.ca.cert.Raw,
	}}})
	for name, recv := range streams {
		recvUntil(t, name+" rotated SVID", recv, func(got string) bool {
			if got == "" {
				t.Errorf("%s: an empty side replaced the SVID", name)
			}
			return got == string(leaf.cert.Raw)
		})
	}

	// Once neither side has an SVID, the workload must lose it.
	sideA.fb.setSVIDResp(&broker.SubscribeToX509SVIDResponse{})
	for name, recv := range streams {
		recvUntil(t, name+" removal", recv, func(got string) bool { return !hasSVID(got) })
	}
}

func TestSVIDSidesUpdate(t *testing.T) {
	ca := newTestCA(t, "CA")
	leaf := ca.issue(t, spiffeid.RequireFromString("spiffe://example.org/myworkload"))
	template := *leaf.cert
	template.NotAfter = time.Now().Add(-time.Minute)
	expiredDER, err := x509.CreateCertificate(rand.Reader, &template, ca.cert, leaf.cert.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create expired cert: %v", err)
	}
	answer := func(der []byte) *broker.SubscribeToX509SVIDResponse {
		return &broker.SubscribeToX509SVIDResponse{Svids: []*broker.X509SVID{{X509Svid: der}}}
	}
	live, live2, expired := answer(leaf.cert.Raw), answer(leaf.cert.Raw), answer(expiredDER)
	empty := &broker.SubscribeToX509SVIDResponse{}

	for name, tc := range map[string]struct {
		other *broker.SubscribeToX509SVIDResponse
		resp  *broker.SubscribeToX509SVIDResponse
		want  *broker.SubscribeToX509SVIDResponse
	}{
		"empty, other side unknown": {nil, empty, empty},
		"empty, other side live":    {live, empty, live},
		"empty, other side expired": {expired, empty, empty},
		"both live, latest wins":    {live, live2, live2},
	} {
		for id := range 2 {
			var sides svidSides
			sides[1-id] = tc.other
			if got := sides.update(id, tc.resp); got != tc.want {
				t.Errorf("%s, side %s: served the wrong answer", name, sideName(id))
			}
		}
	}
}
