package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedPull(t *testing.T) {
	db, e := openDB(filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	key, e := managedIdentity(db)
	if e != nil {
		t.Fatal(e)
	}
	a := &app{db: db, controllerKey: key}
	h := a.handler("127.0.0.1:19092")
	call := func(method, path string, body any, status int, tls bool) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		scheme := "http"
		if tls {
			scheme = "https"
		}
		r := httptest.NewRequest(method, scheme+"://127.0.0.1:19092"+path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d want %d: %s", method, path, w.Code, status, w.Body.String())
		}
		return w
	}
	type actor struct {
		pub      []byte
		priv     *mldsa.PrivateKey
		fp       string
		metadata enrollmentPayload
	}
	actors := []actor{}
	proof := func(who actor, domain string, data []byte) enrollmentProof {
		var c challengeResponse
		json.Unmarshal(call("POST", "/api/enrollment/challenge", map[string]any{}, 200, true).Body.Bytes(), &c)
		nonce, _ := raw64.DecodeString(c.Nonce)
		sig, err := who.priv.Sign(nil, append(append([]byte(domain), nonce...), data...), nil)
		if err != nil {
			t.Fatal(err)
		}
		return enrollmentProof{c.Nonce, raw64.EncodeToString(who.pub), raw64.EncodeToString(data), raw64.EncodeToString(sig)}
	}
	for _, name := range []string{"a", "b", "c"} {
		k, _ := mldsa.GenerateKey(mldsa.MLDSA87())
		spki, _ := x509.MarshalPKIXPublicKey(k.Public())
		who := actor{spki, k, fingerprintOf(spki), enrollmentPayload{Name: name, Addresses: []string{"192.0.2." + string(rune('2'+len(actors)))}, ListenPort: 41000, Protocol: "h2"}}
		actors = append(actors, who)
		md, _ := json.Marshal(who.metadata)
		call("POST", "/api/config/poll", proof(who, pollDomain, md), 200, true)
	}
	pullWithRevision := func(who actor, revision string) managedConfig {
		md := who.metadata
		md.KnownRevision = revision
		payload, _ := json.Marshal(md)
		req := proof(who, pollDomain, payload)
		w := call("POST", "/api/config/poll", req, 200, true)
		var s signedConfig
		json.Unmarshal(w.Body.Bytes(), &s)
		data, _ := raw64.DecodeString(s.Payload)
		sig, _ := raw64.DecodeString(s.Signature)
		pub, _ := raw64.DecodeString(s.PublicKey)
		if mldsa.Verify(key.PublicKey(), append([]byte(configDomain), data...), sig, nil) != nil || fingerprintOf(pub) != controllerFingerprint(key) {
			t.Fatal("bad signature")
		}
		var p managedConfig
		json.Unmarshal(data, &p)
		if p.Nonce != req.Nonce || p.Fingerprint != who.fp {
			t.Fatal("incorrect binding")
		}
		call("POST", "/api/config/poll", req, 401, true)
		return p
	}
	pull := func(who actor) managedConfig { return pullWithRevision(who, "") }

	if p := pull(actors[0]); p.Status != "pending" || p.Config != "" {
		t.Fatal(p)
	}
	for i, id := range []string{"1", "2", "3"} {
		call("PUT", "/api/nodes/"+id+"/approval", map[string]string{"status": "approved", "fingerprint": actors[i].fp}, 200, true)
	}
	call("POST", "/api/transparent-access", TransparentAccess{ClientNodeIDs: []int64{1}, TargetNodeIDs: []int64{2}, Ports: []int{22, 443}, UDPPorts: []int{53, 123}}, 201, true)
	call("POST", "/api/transparent-access", TransparentAccess{ClientNodeIDs: []int64{1}, TargetNodeIDs: []int64{2, 3}, Ports: []int{1080}, UDPPorts: []int{53}}, 201, true)
	aconf, bconf, cconf := pull(actors[0]), pull(actors[1]), pull(actors[2])
	if !strings.Contains(aconf.Config, "[peers.node_2]") || !strings.Contains(aconf.Config, "[peers.node_3]") || strings.Contains(aconf.Config, "[listen]") {
		t.Fatal("wrong outbound peers")
	}
	if !strings.Contains(bconf.Config, "ports = [22,443,1080]") || !strings.Contains(cconf.Config, "ports = [1080]") || strings.Contains(bconf.Config, actors[2].fp) {
		t.Fatal("wrong inbound ACL")
	}
	if !strings.Contains(aconf.Config, "udp_ports = [53,123]") || !strings.Contains(bconf.Config, "udp_ports = [53,123]") || !strings.Contains(cconf.Config, "udp_ports = [53]") {
		t.Fatal("UDP ACL missing or leaked")
	}
	call("POST", "/api/transparent-access", TransparentAccess{ClientNodeIDs: []int64{2}, TargetNodeIDs: []int64{3}, UDPPorts: []int{5353}}, 201, true)
	if !strings.Contains(pull(actors[2]).Config, "udp_ports = [5353]") {
		t.Fatal("UDP-only ACL missing")
	}
	if unchanged := pullWithRevision(actors[0], aconf.Revision); !unchanged.Unchanged || unchanged.Config != "" || unchanged.Revision != aconf.Revision {
		t.Fatal("unchanged config sent again")
	}
	if p := pullWithRevision(actors[1], bconf.Revision); p.Unchanged || p.Revision == bconf.Revision || p.Config == "" {
		t.Fatal("affected peer did not receive changed config")
	}
	if aconf.Config != pull(actors[0]).Config {
		t.Fatal("unstable config")
	}
	// A has no public listener. B->A can use the reverse direction on A's
	// existing authenticated outbound H2 connection to B.
	var nodes []Node
	json.Unmarshal(call("GET", "/api/nodes", nil, 200, true).Body.Bytes(), &nodes)
	aNode := nodes[0]
	aNode.Addresses = []string{}
	aNode.ListenPort = 0
	call("PUT", "/api/nodes/1", aNode, 200, true)
	call("POST", "/api/transparent-access", TransparentAccess{ClientNodeIDs: []int64{2}, TargetNodeIDs: []int64{1}, Ports: []int{80}, UDPPorts: []int{53}}, 201, true)
	reverseA, reverseB := pull(actors[0]), pull(actors[1])
	if strings.Contains(reverseA.Config, "[listen]") || strings.Count(reverseA.Config, "[peers.node_2]") != 1 ||
		!strings.Contains(reverseA.Config, "reverse_ports = [80]") || !strings.Contains(reverseA.Config, "virtual_ip = ") {
		t.Fatal("reverse registration did not share outbound peer")
	}
	if !strings.Contains(reverseB.Config, "reverse_ip = \""+aNode.VirtualIP+"\"") ||
		!strings.Contains(reverseB.Config, "reverse_ports = [80]") ||
		!strings.Contains(reverseB.Config, "ports = [22,443,1080]") {
		t.Fatal("listener did not create scoped reverse ingress")
	}
	// A->B direct grant removed, but the reverse-only dial must remain,
	// without inventing access to B's virtual IP.
	call("DELETE", "/api/transparent-access/1", nil, 204, true)
	call("DELETE", "/api/transparent-access/2", nil, 204, true)
	only := pull(actors[0])
	if !strings.Contains(only.Config, "reverse_ports = [80]") || strings.Contains(only.Config, "virtual_ip = ") {
		t.Fatal("reverse-only target missing or got unintended direct access")
	}
	call("POST", "/api/config/poll", proof(actors[0], pollDomain, []byte("{}")), 403, false)
	call("PUT", "/api/nodes/1/approval", map[string]string{"status": "rejected", "fingerprint": actors[0].fp}, 200, true)
	if p := pullWithRevision(actors[0], aconf.Revision); p.Status != "rejected" || p.Config != "" || p.Unchanged || p.Revision == aconf.Revision {
		t.Fatal("revocation failed")
	}
	if p := pull(actors[1]); strings.Contains(p.Config, "[listen]") || !strings.Contains(p.Config, "udp_ports = [5353]") {
		t.Fatal("peer revocation failed")
	}
}

func TestManagedListenerFamilyUsesSelectedAddresses(t *testing.T) {
	for _, tc := range []struct {
		addresses []string
		expected  string
	}{
		{[]string{"192.0.2.1"}, "0.0.0.0"},
		{[]string{"2001:db8::1"}, "::"},
		{[]string{"192.0.2.1", "2001:db8::1"}, ""},
	} {
		if got := listenerFamily(Node{Addresses: tc.addresses, ReportedAddresses: []string{"192.0.2.1", "2001:db8::1"}}); got != tc.expected {
			t.Fatalf("selected %v: got %q want %q", tc.addresses, got, tc.expected)
		}
	}
}

func TestControllerIdentityUsesIndependentPersistentMLDSASeed(t *testing.T) {
	db, err := openDB(filepath.Join(t.TempDir(), "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	legacy := bytes.Repeat([]byte{0x42}, mldsa.PrivateKeySize)
	if _, err = db.Exec("CREATE TABLE IF NOT EXISTS controller_identity(id INTEGER PRIMARY KEY,seed BLOB NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO controller_identity(id,seed) VALUES(1,?)", legacy); err != nil {
		t.Fatal(err)
	}
	first, err := managedIdentity(db)
	if err != nil {
		t.Fatal(err)
	}
	second, err := managedIdentity(db)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Bytes(), legacy) || !first.PublicKey().Equal(second.PublicKey()) || first.PublicKey().Parameters() != mldsa.MLDSA87() {
		t.Fatal("controller identity reused a classical seed or failed to persist")
	}
	var original []byte
	if err = db.QueryRow("SELECT seed FROM controller_identity WHERE id=1").Scan(&original); err != nil || !bytes.Equal(original, legacy) {
		t.Fatal("legacy identity unexpectedly overwritten")
	}
}

func TestSHA512Fingerprint(t *testing.T) {
	const want = "SHA512:3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw"
	if got := fingerprintOf([]byte("abc")); got != want {
		t.Fatalf("fingerprint: %s", got)
	}
	for _, tc := range []struct {
		fp    string
		valid bool
	}{
		{want, true},
		{"SHA256:" + raw64.EncodeToString(make([]byte, 32)), false},
		{"SHA512:" + raw64.EncodeToString(make([]byte, 32)), false},
		{want + "=", false},
		{want[:20] + "\n" + want[20:], false},
	} {
		n := Node{Name: "node", Protocol: "h2", Fingerprint: tc.fp}
		if (n.validate() == nil) != tc.valid {
			t.Fatalf("validation: %s", tc.fp)
		}
	}
}
