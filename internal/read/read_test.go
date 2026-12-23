package read

import (
	"reflect"
	"testing"

	"github.com/kloudmate/trustorbit-device-agent/internal/report"
)

func length(n int) *int { return &n }

// A length that could not be read names its field and cause for the log, and nothing else.
func TestUnreadLength(t *testing.T) {
	if got := (lengthRead{length: length(8)}).unread(); got != nil {
		t.Errorf("a read length gave %+v", got)
	}
	want := []Unread{{Field: report.FieldPasswordMinLength, Cause: "pwpolicy_exit"}}
	if got := (lengthRead{cause: "pwpolicy_exit"}).unread(); !reflect.DeepEqual(got, want) {
		t.Errorf("unread %+v, want %+v", got, want)
	}
}
