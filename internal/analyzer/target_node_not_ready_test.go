package analyzer

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Veinar/draincheck/internal/findings"
	"github.com/Veinar/draincheck/internal/inventory"
	corev1 "k8s.io/api/core/v1"
)

// readyNode is a node whose Ready condition has the given status and reason;
// an empty status gives a node with no Ready condition.
func readyNode(name string, status corev1.ConditionStatus, reason string) corev1.Node {
	n := corev1.Node{}
	n.Name = name
	if status != "" {
		n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status, Reason: reason}}
	}
	return n
}

func podOn(node, name string, spec drainPodSpec) corev1.Pod {
	p := spec.pod()
	p.Name = name
	p.Spec.NodeName = node
	return p
}

var (
	runningRS     = drainPodSpec{controllerKind: "ReplicaSet", phase: corev1.PodRunning}
	terminatingRS = drainPodSpec{controllerKind: "ReplicaSet", phase: corev1.PodRunning, terminating: true}
	runningDS     = drainPodSpec{controllerKind: "DaemonSet", phase: corev1.PodRunning}
)

func notReadySnapshot(nodes []corev1.Node, pods ...corev1.Pod) *inventory.Snapshot {
	return inventory.NewSnapshot(nodes, pods, nil, nil, time.Time{})
}

func TestTargetNodeNotReady(t *testing.T) {
	cordonedDown := readyNode("w1", corev1.ConditionUnknown, "NodeStatusUnknown")
	cordonedDown.Spec.Unschedulable = true

	tests := []struct {
		name string
		node corev1.Node
		pods []corev1.Pod
		want bool
	}{
		{"Ready=Unknown with a pod to wait for", readyNode("w1", corev1.ConditionUnknown, "NodeStatusUnknown"), []corev1.Pod{podOn("w1", "a", runningRS)}, true},
		{"Ready=False with a pod to wait for", readyNode("w1", corev1.ConditionFalse, "KubeletNotReady"), []corev1.Pod{podOn("w1", "a", runningRS)}, true},
		{"cordoned does not hide it", cordonedDown, []corev1.Pod{podOn("w1", "a", runningRS)}, true},
		{"only already terminating pods, as after the node was down for minutes", readyNode("w1", corev1.ConditionUnknown, ""), []corev1.Pod{podOn("w1", "a", terminatingRS)}, true},
		{"Ready=True", readyNode("w1", corev1.ConditionTrue, ""), []corev1.Pod{podOn("w1", "a", runningRS)}, false},
		{"no Ready condition", readyNode("w1", "", ""), []corev1.Pod{podOn("w1", "a", runningRS)}, false},
		{"no pods at all", readyNode("w1", corev1.ConditionUnknown, ""), nil, false},
		{"only a DaemonSet pod", readyNode("w1", corev1.ConditionUnknown, ""), []corev1.Pod{podOn("w1", "a", runningDS)}, false},
		{"the pods are on another node", readyNode("w1", corev1.ConditionUnknown, ""), []corev1.Pod{podOn("w2", "a", runningRS)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := notReadySnapshot([]corev1.Node{tt.node}, tt.pods...)
			got := TargetNodeNotReady{}.Evaluate(Input{Snapshot: s, Targets: []string{"w1"}})
			if (len(got) == 1) != tt.want || len(got) > 1 {
				t.Fatalf("want a finding: %v, got %+v", tt.want, got)
			}
		})
	}
}

// One finding per not Ready target, with its own counts; a not Ready node that
// stays up is NODE_NOT_SCHEDULABLE's business.
func TestTargetNodeNotReadyFindings(t *testing.T) {
	nodes := []corev1.Node{
		readyNode("w2", corev1.ConditionFalse, "KubeletNotReady"),
		readyNode("w1", corev1.ConditionUnknown, "NodeStatusUnknown"),
		readyNode("spare", corev1.ConditionUnknown, "NodeStatusUnknown"),
	}
	pods := []corev1.Pod{
		podOn("w1", "a", runningRS), podOn("w1", "b", terminatingRS), podOn("w1", "ds", runningDS),
		podOn("w2", "c", runningRS), podOn("spare", "d", runningRS),
	}
	in := Input{Snapshot: notReadySnapshot(nodes, pods...), Targets: []string{"w2", "w1"}}
	got := TargetNodeNotReady{}.Evaluate(in)
	findings.Sort(got)
	if len(got) != 2 {
		t.Fatalf("want 2 findings, got %+v", got)
	}

	want := []struct {
		name, kase, description string
		evidence                findings.TargetNodeNotReadyEvidence
	}{
		{"w1", targetNodeNotReadyUnknown,
			"Target node w1 has Ready=Unknown (NodeStatusUnknown) and the drain waits for 2 pods on it (1 already terminating).",
			findings.TargetNodeNotReadyEvidence{Node: "w1", ReadyStatus: "Unknown", Reason: "NodeStatusUnknown", PodsWaiting: 2, PodsTerminating: 1}},
		{"w2", targetNodeNotReadyFalse,
			"Target node w2 has Ready=False (KubeletNotReady) and the drain waits for 1 pod on it (0 already terminating).",
			findings.TargetNodeNotReadyEvidence{Node: "w2", ReadyStatus: "False", Reason: "KubeletNotReady", PodsWaiting: 1}},
	}
	for i, w := range want {
		f := got[i]
		if f.RuleID != "TARGET_NODE_NOT_READY" || f.Severity != findings.Risk || f.Resource != (findings.ResourceRef{Kind: "Node", Name: w.name}) {
			t.Errorf("finding %d: %s %s %s", i, f.RuleID, f.Severity, f.Resource)
		}
		if f.Case != w.kase || f.Description != w.description {
			t.Errorf("%s: case %q description %q", w.name, f.Case, f.Description)
		}
		if !reflect.DeepEqual(f.Evidence, w.evidence) {
			t.Errorf("%s: evidence %+v, want %+v", w.name, f.Evidence, w.evidence)
		}
	}

	reversed := slices.Clone(pods)
	slices.Reverse(reversed)
	nodesReversed := slices.Clone(nodes)
	slices.Reverse(nodesReversed)
	again := TargetNodeNotReady{}.Evaluate(Input{Snapshot: notReadySnapshot(nodesReversed, reversed...), Targets: []string{"w1", "w2"}})
	findings.Sort(again)
	if !reflect.DeepEqual(again, got) {
		t.Errorf("input order changes the result:\n%+v\n%+v", again, got)
	}
}

// A condition with no reason prints no empty brackets.
func TestTargetNodeNotReadyWithoutReason(t *testing.T) {
	s := notReadySnapshot([]corev1.Node{readyNode("w1", corev1.ConditionUnknown, "")}, podOn("w1", "a", runningRS))
	got := TargetNodeNotReady{}.Evaluate(Input{Snapshot: s, Targets: []string{"w1"}})
	if len(got) != 1 || strings.Contains(got[0].Description, "()") || !strings.Contains(got[0].Description, "Ready=Unknown and") {
		t.Fatalf("description: %+v", got)
	}
}

// A target listed twice is one node.
func TestTargetNodeNotReadyRepeatedTarget(t *testing.T) {
	s := notReadySnapshot([]corev1.Node{readyNode("w1", corev1.ConditionFalse, "")}, podOn("w1", "a", runningRS))
	if got := (TargetNodeNotReady{}).Evaluate(Input{Snapshot: s, Targets: []string{"w1", "w1"}}); len(got) != 1 {
		t.Fatalf("want 1 finding, got %+v", got)
	}
}

func TestTargetNodeNotReadyNilSnapshot(t *testing.T) {
	if got := (TargetNodeNotReady{}).Evaluate(Input{Targets: []string{"w1"}}); got != nil {
		t.Errorf("got %+v, want nil", got)
	}
}
