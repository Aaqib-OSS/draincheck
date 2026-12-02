package findings

// TargetNodeNotReadyEvidence is the evidence for a target node whose Ready
// condition is not True while the drain has pods on it to wait for.
type TargetNodeNotReadyEvidence struct {
	// Node is the target node.
	Node string `json:"node"`
	// ReadyStatus is the status of the Ready condition: "False" or "Unknown".
	ReadyStatus string `json:"ready_status"`
	// Reason is the reason of the Ready condition; empty when it has none.
	Reason string `json:"reason,omitempty"`
	// PodsWaiting is the number of pods on the node that the drain waits for
	// and that only the node's kubelet can finish off.
	PodsWaiting int `json:"pods_waiting"`
	// PodsTerminating is how many of PodsWaiting are already being deleted.
	PodsTerminating int `json:"pods_terminating"`
}

func (TargetNodeNotReadyEvidence) isEvidence() {}
