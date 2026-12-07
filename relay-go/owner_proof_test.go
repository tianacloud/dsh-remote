package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRelayObservesAppOwnerAndReportsPolicyMismatch(t *testing.T) {
	// Legacy/corrupted policy where ownerUserId was overwritten by non-owner admin "u2_admin"
	hub := newRelayHub(relayAccess{
		Version:       1,
		HostID:        "h1",
		HostName:      "h1",
		HostDigest:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		OwnerUserID:   "u2_admin",
		OwnerTenantID: "ten-shared",
		WebID:         "web000000001",
		Origin:        "https://web000000001.tianacloud.site",
	})

	// 1. Before any browser visit, /health has no verifiedAppOwnerId
	rec := httptest.NewRecorder()
	hub.handleHealth(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var h1 map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &h1); err != nil {
		t.Fatal(err)
	}
	if _, exists := h1["verifiedAppOwnerId"]; exists {
		t.Fatalf("expected no verifiedAppOwnerId before observation, got %v", h1["verifiedAppOwnerId"])
	}

	// 2. Non-owner u2_admin calling /status with AppOwnerId=u1_owner gets 403
	reqAdmin := httptest.NewRequest(http.MethodGet, "/status", nil)
	reqAdmin.Header.Set("Tiana-Caller-User-Id", "u2_admin")
	reqAdmin.Header.Set("Tiana-Caller-Tenant-Id", "ten-shared")
	reqAdmin.Header.Set("Tiana-Caller-App-Owner-Id", "u1_owner")
	reqAdmin.Header.Set("Tiana-Caller-Web-Id", "web000000001")
	recAdmin := httptest.NewRecorder()
	hub.handleStatus(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-owner admin, got %d", recAdmin.Code)
	}

	// 3. Real AppOwner u1_owner calling /status gets structured policyOwnerMismatch=true and teaches Relay verifiedAppOwnerId
	reqOwner := httptest.NewRequest(http.MethodGet, "/status", nil)
	reqOwner.Header.Set("Tiana-Caller-User-Id", "u1_owner")
	reqOwner.Header.Set("Tiana-Caller-Tenant-Id", "ten-shared")
	reqOwner.Header.Set("Tiana-Caller-App-Owner-Id", "u1_owner")
	reqOwner.Header.Set("Tiana-Caller-Web-Id", "web000000001")
	recOwner := httptest.NewRecorder()
	hub.handleStatus(recOwner, reqOwner)
	if recOwner.Code != http.StatusOK {
		t.Fatalf("expected 200 policyOwnerMismatch for real AppOwner, got %d: %s", recOwner.Code, recOwner.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(recOwner.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st["policyOwnerMismatch"] != true || st["policyOwnerUserId"] != "u2_admin" || st["appOwnerUserId"] != "u1_owner" {
		t.Fatalf("unexpected mismatch payload: %+v", st)
	}

	// 4. Now /healthz exposes verifiedAppOwnerId = "u1_owner" to CLI
	rec2 := httptest.NewRecorder()
	hub.handleHealth(rec2, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var h2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &h2); err != nil {
		t.Fatal(err)
	}
	if h2["verifiedAppOwnerId"] != "u1_owner" {
		t.Fatalf("expected verifiedAppOwnerId=u1_owner, got %+v", h2)
	}
}
