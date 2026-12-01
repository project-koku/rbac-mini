package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// profileLine matches the RBAC_GO_PROFILE span line (COST-8623).
var profileLine = regexp.MustCompile(`^access_profile query_ms=([0-9.]+) encode_ms=([0-9.]+) total_ms=([0-9.]+)$`)

func accessGET(t *testing.T, s *Server, header, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("X-Rh-Identity", header)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

// TestAccessQueryTimingSpanEmits: with RBAC_GO_PROFILE=1 handleAccess emits one
// parseable span line with the three additive buckets; an unknown principal
// still returns an empty list.
func TestAccessQueryTimingSpanEmits(t *testing.T) {
	t.Setenv("RBAC_GO_PROFILE", "1")
	s, header := testServerSeeded(t)
	if s.profileLog == nil {
		t.Fatal("profileLog is nil with RBAC_GO_PROFILE=1, want non-nil sink from New")
	}
	var lines []string
	s.profileLog = func(line string) { lines = append(lines, line) }

	rec := accessGET(t, s, header, "/api/rbac/v1/access/?application=app")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if len(lines) != 1 {
		t.Fatalf("span lines = %v, want exactly 1", lines)
	}
	m := profileLine.FindStringSubmatch(lines[0])
	if m == nil {
		t.Fatalf("span line %q does not match %s", lines[0], profileLine)
	}
	var v [3]float64
	for i := range v {
		f, err := strconv.ParseFloat(m[i+1], 64)
		if err != nil || f < 0 {
			t.Fatalf("field %d = %q, want float >= 0", i, m[i+1])
		}
		v[i] = f
	}
	if v[0]+v[1] > v[2]+0.001 {
		t.Errorf("query_ms+encode_ms = %v exceeds total_ms %v", v[0]+v[1], v[2])
	}

	lines = nil
	rec = accessGET(t, s, mint(t, "100001", "nobody", false), "/api/rbac/v1/access/?application=app")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"data":[]`) {
		t.Fatalf("unknown principal: status %d body %s, want 200 with empty data", rec.Code, rec.Body.String())
	}
	if len(lines) != 1 {
		t.Errorf("span lines for empty answer = %v, want 1", lines)
	}
}

// TestAccessProfileOffByDefault: without the flag nothing is logged.
func TestAccessProfileOffByDefault(t *testing.T) {
	t.Setenv("RBAC_GO_PROFILE", "")
	s, header := testServerSeeded(t)
	if s.profileLog != nil {
		t.Fatal("profileLog set although RBAC_GO_PROFILE is unset")
	}
	if rec := accessGET(t, s, header, "/api/rbac/v1/access/?application=app"); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

// TestWriteJSONTimingDoesNotChangeBody: the profile flag leaves status,
// Content-Type and body byte-identical.
func TestWriteJSONTimingDoesNotChangeBody(t *testing.T) {
	const target = "/api/rbac/v1/access/?application=app"

	t.Setenv("RBAC_GO_PROFILE", "")
	off, header := testServerSeeded(t)
	want := accessGET(t, off, header, target)

	t.Setenv("RBAC_GO_PROFILE", "1")
	on, header := testServerSeeded(t)
	on.profileLog = func(string) {}
	got := accessGET(t, on, header, target)

	if got.Code != http.StatusOK || want.Code != http.StatusOK {
		t.Fatalf("status on=%d off=%d, want 200", got.Code, want.Code)
	}
	if got.Header().Get("Content-Type") != "application/json" ||
		got.Header().Get("Content-Type") != want.Header().Get("Content-Type") {
		t.Errorf("Content-Type on=%q off=%q", got.Header().Get("Content-Type"), want.Header().Get("Content-Type"))
	}
	if got.Body.String() != want.Body.String() {
		t.Errorf("body differs with profile on:\n on: %s\noff: %s", got.Body.String(), want.Body.String())
	}
	if !strings.Contains(got.Body.String(), `"permission":"app:*:*"`) {
		t.Errorf("body missing permission: %s", got.Body.String())
	}
}

// TestProfileLoggerWritesToStdLog: the default sink is the standard logger
// (stderr in production), and it is nil unless the flag is exactly "1".
func TestProfileLoggerWritesToStdLog(t *testing.T) {
	t.Setenv("RBAC_GO_PROFILE", "true")
	if profileLogger() != nil {
		t.Fatal("profileLogger enabled for RBAC_GO_PROFILE=true, want only \"1\"")
	}
	t.Setenv("RBAC_GO_PROFILE", "1")
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	profileLogger()("access_profile query_ms=0.000 encode_ms=0.000 total_ms=0.000")
	if !strings.Contains(buf.String(), "access_profile query_ms=0.000") {
		t.Errorf("log output = %q", buf.String())
	}
}
