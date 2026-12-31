package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestEnrollmentProofAndApproval(t *testing.T) {
	db, e := openDB(filepath.Join(t.TempDir(), "test.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	controller, e := managedIdentity(db)
	if e != nil {
		t.Fatal(e)
	}
	h := (&app{db: db, controllerKey: controller}).handler("100.64.90.10:19092")
	call := func(method, path string, body any, status int, local bool) []byte {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "https://100.64.90.10:19092"+path, bytes.NewReader(b))
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		r.RemoteAddr = "100.70.1.2:1234"
		if local {
			r.RemoteAddr = "100.64.90.10:1234"
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s want %d got %d: %s", method, path, status, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	decodeConfig := func(raw []byte, p *managedConfig) {
		t.Helper()
		var signed signedConfig
		if err := json.Unmarshal(raw, &signed); err != nil {
			t.Fatal(err)
		}
		data, err := raw64.DecodeString(signed.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, p); err != nil {
			t.Fatal(err)
		}
	}
	key, e := mldsa.GenerateKey(mldsa.MLDSA87())
	if e != nil {
		t.Fatal(e)
	}
	spki, _ := x509.MarshalPKIXPublicKey(key.Public())
	makeProof := func(name string, port int, public []byte, key *mldsa.PrivateKey, report ...string) enrollmentProof {
		var c challengeResponse
		json.Unmarshal(call("POST", "/api/enrollment/challenge", map[string]any{}, 200, false), &c)
		nonce, _ := raw64.DecodeString(c.Nonce)
		if report == nil {
			report = []string{"192.0.2.1", "2001:db8::1"}
		}
		b, _ := json.Marshal(enrollmentPayload{Name: name, Addresses: report, ListenPort: port, Protocol: "h2", Version: "test"})
		signed := append([]byte(pollDomain), nonce...)
		signed = append(signed, b...)
		sig, err := key.Sign(nil, signed, nil)
		if err != nil {
			t.Fatal(err)
		}
		return enrollmentProof{Nonce: c.Nonce, PublicKey: raw64.EncodeToString(public), Payload: raw64.EncodeToString(b), Signature: raw64.EncodeToString(sig)}
	}
	p := makeProof("RN", 41000, spki, key)
	bad := p
	bad.Payload = raw64.EncodeToString([]byte(`{"name":"spoof"}`))
	call("POST", "/api/config/poll", bad, 401, false)
	var r managedConfig
	decodeConfig(call("POST", "/api/config/poll", p, 200, false), &r)
	if r.Status != "pending" || r.ID != 1 {
		t.Fatalf("pending: %+v", r)
	}
	var pendingIP string
	if e = db.QueryRow("SELECT virtual_ip FROM nodes WHERE id=1").Scan(&pendingIP); e != nil || pendingIP != "" {
		t.Fatal(pendingIP, e)
	}
	call("POST", "/api/config/poll", p, 401, false)
	// A remote enrolling node cannot approve itself or read the catalog.
	call("PUT", "/api/nodes/1/approval", map[string]string{"status": "approved", "fingerprint": fingerprintOf(spki)}, 403, false)
	call("GET", "/api/nodes", nil, 403, false)
	call("POST", "/api/transparent-access", TransparentAccess{ClientNodeIDs: []int64{1}, TargetNodeIDs: []int64{2}, Ports: []int{22}}, 409, true)
	call("PUT", "/api/nodes/1/approval", map[string]string{"status": "approved", "fingerprint": fingerprintOf(spki)}, 200, true)
	p = makeProof("untrusted new display name", 42000, spki, key)
	var r2 managedConfig
	decodeConfig(call("POST", "/api/config/poll", p, 200, false), &r2)
	if r2.ID != r.ID || r2.Status != "approved" || r.Fingerprint != r2.Fingerprint {
		t.Fatalf("identity changed: %+v %+v", r, r2)
	}
	var ns []Node
	json.Unmarshal(call("GET", "/api/nodes", nil, 200, true), &ns)
	if len(ns) != 1 || ns[0].Name != "RN" || ns[0].ListenPort != 41000 || ns[0].LastSeen == "" || ns[0].VirtualIP != "10.250.0.1" {
		t.Fatalf("metadata: %+v", ns)
	}
	// Explicit admin edits remain authoritative even if the same identity
	// continues to advertise its original dual-stack endpoint.
	n := ns[0]
	n.Addresses = []string{"2001:db8::1"}
	n.ListenPort = 41001
	call("PUT", "/api/nodes/1", n, 200, true)
	call("POST", "/api/config/poll", makeProof("RN", 42000, spki, key), 200, false)
	ns = nil
	json.Unmarshal(call("GET", "/api/nodes", nil, 200, true), &ns)
	if len(ns) != 1 || len(ns[0].Addresses) != 1 || ns[0].Addresses[0] != "2001:db8::1" || ns[0].ListenPort != 41001 || len(ns[0].ReportedAddresses) != 2 || ns[0].ReportedListenPort != 42000 {
		t.Fatalf("heartbeat overwrote configured IPv6 endpoint: %+v", ns)
	}
	call("POST", "/api/config/poll", makeProof("RN", 42000, spki, key, "198.51.100.2", "2001:db8::2"), 200, false)
	ns = nil
	json.Unmarshal(call("GET", "/api/nodes", nil, 200, true), &ns)
	if len(ns) != 1 || ns[0].Addresses[0] != "2001:db8::1" || len(ns[0].ReportedAddresses) != 2 || ns[0].ReportedAddresses[1] != "2001:db8::2" {
		t.Fatalf("reported endpoint did not update independently: %+v", ns)
	}
	n = ns[0]
	n.Addresses = []string{}
	n.ListenPort = 0
	call("PUT", "/api/nodes/1", n, 200, true)
	call("POST", "/api/config/poll", makeProof("RN", 42000, spki, key), 200, false)
	ns = nil
	json.Unmarshal(call("GET", "/api/nodes", nil, 200, true), &ns)
	if len(ns) != 1 || len(ns[0].Addresses) != 0 || ns[0].ListenPort != 0 {
		t.Fatalf("heartbeat reinstated explicitly cleared endpoint: %+v", ns)
	}
	// A different valid key with the same name gets a separate pending node,
	// not the existing approved identity.
	key2, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	spki2, _ := x509.MarshalPKIXPublicKey(key2.Public())
	var r3 managedConfig
	decodeConfig(call("POST", "/api/config/poll", makeProof("RN", 41000, spki2, key2), 200, false), &r3)
	if r3.ID == r.ID || r3.Status != "pending" {
		t.Fatalf("name conflict: %+v", r3)
	}
	call("PUT", "/api/nodes/1/approval", map[string]string{"status": "rejected", "fingerprint": fingerprintOf(spki)}, 200, true)
	decodeConfig(call("POST", "/api/config/poll", makeProof("RN", 43000, spki, key), 200, false), &r2)
	if r2.Status != "rejected" {
		t.Fatal(r2)
	}
}

func TestIdentityAlgorithmsStrict(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		k, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		_, err = parseIdentitySPKI(spki)
		if (err == nil) != (params == mldsa.MLDSA87()) {
			t.Fatalf("wrong acceptance %s: %v", params, err)
		}
		if _, err = parseIdentitySPKI(append(spki, 0)); err == nil {
			t.Fatal("noncanonical trailing bytes accepted")
		}
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseIdentitySPKI(spki); err == nil {
		t.Fatal("classical identity accepted")
	}
}
