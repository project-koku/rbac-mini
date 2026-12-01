package server

import (
	"fmt"
	"log"
	"os"
	"time"
)

// Opt-in latency attribution for GET /access/ (COST-8623). With
// RBAC_GO_PROFILE=1 each request logs one line:
//
//	access_profile query_ms=0.312 encode_ms=0.021 total_ms=0.402
//
// query_ms is access.Query (DB + scan + attribute_filter decode), encode_ms is
// writeJSON, total_ms is the whole handler. Subtracting total_ms from the
// client-observed latency leaves the network/proxy hop. Unset by default: no
// log output and no behavior change.

// profileLogger returns the span sink, or nil when RBAC_GO_PROFILE != "1".
func profileLogger() func(string) {
	if os.Getenv("RBAC_GO_PROFILE") != "1" {
		return nil
	}
	return func(line string) { log.Print(line) }
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func (s *Server) emitAccessProfile(query, encode, total time.Duration) {
	s.profileLog(fmt.Sprintf("access_profile query_ms=%.3f encode_ms=%.3f total_ms=%.3f",
		ms(query), ms(encode), ms(total)))
}
