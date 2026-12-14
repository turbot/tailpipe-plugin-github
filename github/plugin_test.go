package github

import (
	"testing"

	"github.com/turbot/tailpipe-plugin-sdk/plugin"
)

// The SDK checks the plugin starts and that each table's name and schema are valid, so a plugin that builds with cgo off on
// the SDK still serves both of its tables.
func TestConformance(t *testing.T) {
	plugin.Validate(t, NewPlugin)
}
