package findings

import (
	"encoding/json"
	"testing"
)

func TestTargetNodeNotReadyEvidenceJSON(t *testing.T) {
	var ev Evidence = TargetNodeNotReadyEvidence{Node: "w1", ReadyStatus: "Unknown", PodsWaiting: 2}
	got, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	// reason is left out when the condition has none; the counts are always there.
	want := `{"node":"w1","ready_status":"Unknown","pods_waiting":2,"pods_terminating":0}`
	if string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
