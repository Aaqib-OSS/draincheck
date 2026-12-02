package analyzer

import (
	"fmt"
	"slices"

	"github.com/Veinar/draincheck/internal/findings"
	"github.com/Veinar/draincheck/internal/inventory"
	corev1 "k8s.io/api/core/v1"
)

// TargetNodeNotReadyID is the rule ID reported by TargetNodeNotReady.
const TargetNodeNotReadyID = "TARGET_NODE_NOT_READY"

// TargetNodeNotReady reports a target node whose Ready condition is False or
// Unknown while it has pods the drain waits for and only its kubelet can finish
// off (see waitsOnKubelet). Without a working kubelet such a pod stays
// Terminating and kubectl drain waits until its --timeout.
//
// It is RISK, never BLOCKED: nothing refuses the drain, and the node may
// recover. Ready=False and Ready=Unknown are separate cases, because the cause
// and the repair differ: with False the kubelet is still reporting. The drain
// stalled in both, and with False both with the container runtime stopped and
// with the CNI configuration removed (observed with kubectl v1.36.1). A node with no
// Ready condition is not flagged, as in unschedulable, and neither is a node
// with nothing to wait for: its drain cannot stall. Cordoning does not matter.
// One finding per node; its pods are counted, not listed.
type TargetNodeNotReady struct{}

// ID implements Rule.
func (TargetNodeNotReady) ID() string { return TargetNodeNotReadyID }

// Evaluate implements Rule.
func (TargetNodeNotReady) Evaluate(in Input) []findings.Finding {
	if in.Snapshot == nil {
		return nil
	}
	owners := inventory.NewOwnerResolver(in.Snapshot)

	var out []findings.Finding
	for _, node := range in.Snapshot.Nodes() {
		if !slices.Contains(in.Targets, node.Name) {
			continue
		}
		ready, ok := readyCondition(node)
		if !ok || ready.Status == corev1.ConditionTrue {
			continue
		}

		ev := findings.TargetNodeNotReadyEvidence{Node: node.Name, ReadyStatus: string(ready.Status), Reason: ready.Reason}
		for _, pod := range in.Snapshot.Pods() {
			if pod.Spec.NodeName != node.Name {
				continue
			}
			d := classifyPod(pod, owners, in.Drain)
			if !d.waitsOnKubelet() {
				continue
			}
			ev.PodsWaiting++
			if d.terminating {
				ev.PodsTerminating++
			}
		}
		if ev.PodsWaiting == 0 {
			continue
		}

		c := targetNodeNotReadyUnknown
		if ready.Status == corev1.ConditionFalse {
			c = targetNodeNotReadyFalse
		}
		reason := ""
		if ready.Reason != "" {
			reason = " (" + ready.Reason + ")"
		}
		out = append(out, findings.Finding{
			RuleID:   TargetNodeNotReadyID,
			Severity: findings.Risk,
			Resource: findings.ResourceRef{Kind: "Node", Name: node.Name},
			Evidence: ev,
			Case:     c,
			Description: fmt.Sprintf("Target node %s has Ready=%s%s and the drain waits for %s on it (%d already terminating).",
				node.Name, ready.Status, reason, plural(ev.PodsWaiting, "pod"), ev.PodsTerminating),
		})
	}
	return out
}
