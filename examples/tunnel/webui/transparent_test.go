package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
)

func TestTransparentAccess(t *testing.T) {
	db, err := openDB(filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h := (&app{db: db}).handler("127.0.0.1:19092")
	call := func(method, path string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "http://127.0.0.1:19092"+path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s got %d want %d: %s", method, path, w.Code, status, w.Body.String())
		}
		return w
	}
	for _, n := range []Node{{Name: "Mac", Protocol: "h2"}, {Name: "Gateway", Protocol: "h2"}, {Name: "RN", Protocol: "h2", Addresses: []string{"192.0.2.1"}, ListenPort: 41000}, {Name: "Vultr", Protocol: "h2", Addresses: []string{"2001:db8::1"}, ListenPort: 41000}, {Name: "TCP", Protocol: "tcp"}} {
		call("POST", "/api/nodes", n, 201)
	}
	var assigned int
	if err = db.QueryRow("SELECT count(*) FROM nodes WHERE virtual_ip<>''").Scan(&assigned); err != nil || assigned != 5 {
		t.Fatal(assigned, err)
	}
	f := TransparentAccess{ClientNodeIDs: []int64{1, 2}, TargetNodeIDs: []int64{3, 4}, Ports: []int{443, 22}, Note: "SSH 与 HTTPS"}
	w := call("POST", "/api/transparent-access", f, 201)
	var saved TransparentAccess
	if err = json.Unmarshal(w.Body.Bytes(), &saved); err != nil || saved.ID != 1 || len(saved.ClientNodeIDs) != 2 || len(saved.TargetNodeIDs) != 2 || saved.Note != f.Note {
		t.Fatal(saved, err)
	}
	bad := f
	bad.TargetNodeIDs = []int64{5}
	call("POST", "/api/transparent-access", bad, 400)
	bad = f
	bad.ClientNodeIDs = []int64{1, 1}
	call("POST", "/api/transparent-access", bad, 400)
	bad = f
	bad.ClientNodeIDs = []int64{1}
	bad.TargetNodeIDs = []int64{1}
	call("POST", "/api/transparent-access", bad, 400)
	bad = f
	bad.Ports = []int{0}
	call("POST", "/api/transparent-access", bad, 400)
	bad.Ports = []int{22, 22}
	call("POST", "/api/transparent-access", bad, 400)
	bad.Ports = nil
	call("POST", "/api/transparent-access", bad, 400)
	call("DELETE", "/api/nodes/3", nil, 409)
	f.Note = "日常运维"
	call("PUT", "/api/transparent-access/1", f, 200)
	var remarks []TransparentAccess
	w = call("GET", "/api/transparent-access", nil, 200)
	if err = json.Unmarshal(w.Body.Bytes(), &remarks); err != nil || len(remarks) != 1 || remarks[0].Note != f.Note ||
		!slices.Equal(remarks[0].ClientNodeIDs, saved.ClientNodeIDs) || !slices.Equal(remarks[0].TargetNodeIDs, saved.TargetNodeIDs) ||
		!slices.Equal(remarks[0].Ports, saved.Ports) || !slices.Equal(remarks[0].UDPPorts, saved.UDPPorts) {
		t.Fatal(remarks, err)
	}
	f.TargetNodeIDs = []int64{3, 4, 1}
	f.Ports = []int{22, 443, 80}
	call("PUT", "/api/transparent-access/1", f, 200)
	w = call("GET", "/api/transparent-access", nil, 200)
	var got []TransparentAccess
	if err = json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 || len(got[0].TargetNodeIDs) != 3 || len(got[0].ClientNodeIDs) != 2 || got[0].Ports[1] != 80 {
		t.Fatal(got, err)
	}
	call("DELETE", "/api/transparent-access/1", nil, 204)
	call("DELETE", "/api/nodes/3", nil, 204)
	r := httptest.NewRequest("GET", "http://127.0.0.1:19092/api/transparent-access", nil)
	r.RemoteAddr = "100.88.77.66:4321"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
