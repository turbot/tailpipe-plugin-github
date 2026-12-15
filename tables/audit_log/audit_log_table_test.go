package audit_log

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/turbot/tailpipe-plugin-sdk/error_types"
	"github.com/turbot/tailpipe-plugin-sdk/schema"
)

// mapAndEnrich runs one collected line through the mapper and then EnrichRow, as the SDK does.
func mapAndEnrich(t *testing.T, line string) (*AuditLog, error) {
	t.Helper()
	row, err := (&AuditLogMapper{}).Map(context.Background(), line)
	if err != nil {
		t.Fatalf("map %q: %v", line, err)
	}
	return (&AuditLogTable{}).EnrichRow(row, schema.SourceEnrichment{})
}

// A line the mapper accepts but that has no numeric @timestamp must come back as a row error, not a nil dereference.
func TestEnrichRowWithoutTimestampIsRowError(t *testing.T) {
	lines := map[string]string{
		"empty object":      `{}`,
		"null":              `null`,
		"string @timestamp": `{"@timestamp":"2024-01-02T03:04:05Z","action":"repo.create"}`,
		"null @timestamp":   `{"@timestamp":null,"action":"repo.create"}`,
		"only created_at":   `{"created_at":1704164645000,"action":"repo.create"}`,
		"unrelated fields":  `{"action":"repo.create","actor":"octocat"}`,
	}
	for name, line := range lines {
		t.Run(name, func(t *testing.T) {
			var row *AuditLog
			var err error
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("EnrichRow panicked: %v", r)
					}
				}()
				row, err = mapAndEnrich(t, line)
			}()
			if err == nil {
				t.Fatalf("expected a row error, got a row: %+v", row)
			}
			var rowErr error_types.RowError
			if !errors.As(err, &rowErr) {
				t.Fatalf("expected an error_types.RowError, got %T: %v", err, err)
			}
			if row != nil {
				t.Errorf("expected no row with the error, got %+v", row)
			}
		})
	}
}

// A valid line keeps the values it had before the check was added.
func TestEnrichRowWithTimestamp(t *testing.T) {
	row, err := mapAndEnrich(t, `{"@timestamp":1704164645000,"action":"repo.create","actor_ip":"10.0.0.1","user":"octocat"}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := time.Unix(0, 1704164645000*int64(time.Millisecond))
	if !row.TpTimestamp.Equal(want) {
		t.Errorf("TpTimestamp = %v, want %v", row.TpTimestamp, want)
	}
	if !row.TpDate.Equal(want.Truncate(24 * time.Hour)) {
		t.Errorf("TpDate = %v, want %v", row.TpDate, want.Truncate(24*time.Hour))
	}
	if len(row.TpIps) != 1 || row.TpIps[0] != "10.0.0.1" {
		t.Errorf("TpIps = %v", row.TpIps)
	}
	if len(row.TpUsernames) != 1 || row.TpUsernames[0] != "octocat" {
		t.Errorf("TpUsernames = %v", row.TpUsernames)
	}
}
