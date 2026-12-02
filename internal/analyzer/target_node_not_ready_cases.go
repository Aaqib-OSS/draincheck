package analyzer

import "github.com/Veinar/draincheck/internal/findings"

// The cases of TargetNodeNotReady. A finding names one; the text is below.
const (
	targetNodeNotReadyUnknown = "ready_unknown"
	targetNodeNotReadyFalse   = "ready_false"
)

// targetNodeNotReadyCases holds the text of each case, keyed as findings.CaseKey does.
var targetNodeNotReadyCases = findings.Catalog{
	findings.CaseKey(TargetNodeNotReadyID, targetNodeNotReadyUnknown): {
		Why:         "The kubelet of this node has stopped reporting, so nothing confirms that a deleted pod has stopped: such pods stay Terminating and kubectl drain waits until its --timeout, which by default is none.",
		Remediation: "Confirm with `kubectl get node <node>` and `kubectl describe node <node>` (Conditions, last heartbeat), and list what waits with `kubectl get pods -A --field-selector spec.nodeName=<node> -o wide`. Then, safest first: bring the machine or its kubelet back and drain it once it is Ready. If it is gone for good, first make sure it is powered off, because containers that still run next to their replacements can corrupt data, then follow your procedure for a dead node. The --skip-wait-for-delete-timeout flag of kubectl drain stops the wait for pods that were already terminating; it does not stop their containers.",
	},
	findings.CaseKey(TargetNodeNotReadyID, targetNodeNotReadyFalse): {
		Why:         "The kubelet reports the node as not Ready. A stopped container runtime or a missing network configuration leaves deleted pods Terminating, even with the kubelet running, so kubectl drain waits until its --timeout, which by default is none. Other causes may let the pods stop.",
		Remediation: "Read the reason and message of the Ready condition with `kubectl describe node <node>`, and list what waits with `kubectl get pods -A --field-selector spec.nodeName=<node> -o wide`. Then, safest first: repair the cause and drain once `kubectl get node <node>` shows Ready; if you drain it as it is, give kubectl drain a --timeout and watch for pods that stay Terminating.",
	},
}
