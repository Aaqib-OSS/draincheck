package analyzer

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"
)

// waitsOnKubelet is true for a pod the drain waits for that only its node's
// kubelet can finish off.
func TestWaitsOnKubelet(t *testing.T) {
	rs := drainPodSpec{controllerKind: "ReplicaSet", phase: corev1.PodRunning}
	zeroGrace := func(spec drainPodSpec) corev1.Pod {
		p := spec.pod()
		p.Spec.TerminationGracePeriodSeconds = ptr.To(int64(0))
		return p
	}
	tests := []struct {
		name  string
		pod   corev1.Pod
		drain DrainOptions
		want  bool
	}{
		{"running pod of a Deployment", rs.pod(), DrainOptions{}, true},
		{"Pending pod bound to the node", drainPodSpec{controllerKind: "ReplicaSet", phase: corev1.PodPending}.pod(), DrainOptions{}, true},
		{"already terminating pod", drainPodSpec{controllerKind: "ReplicaSet", phase: corev1.PodRunning, terminating: true}.pod(), DrainOptions{}, true},
		{"pod with no controller", drainPodSpec{phase: corev1.PodRunning}.pod(), DrainOptions{}, true},
		{"deleted instead of evicted", rs.pod(), DrainOptions{DisableEviction: true}, true},
		{"finished pod needs no kubelet", drainPodSpec{controllerKind: "Job", phase: corev1.PodSucceeded}.pod(), DrainOptions{}, false},
		{"failed pod needs no kubelet", drainPodSpec{controllerKind: "ReplicaSet", phase: corev1.PodFailed}.pod(), DrainOptions{}, false},
		{"grace period 0 is removed at once", zeroGrace(rs), DrainOptions{}, false},
		{"grace period 0 but still there while terminating",
			zeroGrace(drainPodSpec{controllerKind: "ReplicaSet", phase: corev1.PodRunning, terminating: true}), DrainOptions{}, true},
		{"DaemonSet pod is skipped", drainPodSpec{controllerKind: "DaemonSet", phase: corev1.PodRunning}.pod(), DrainOptions{IgnoreDaemonSets: true}, false},
		{"static pod is skipped", drainPodSpec{mirror: true, phase: corev1.PodRunning}.pod(), DrainOptions{}, false},
		{"not selected by --pod-selector", rs.pod(), DrainOptions{PodSelector: mustSelector(t, "app=other")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyPod(tt.pod, drainOwners(), tt.drain).waitsOnKubelet(); got != tt.want {
				t.Errorf("waitsOnKubelet() = %v, want %v", got, tt.want)
			}
		})
	}
}
