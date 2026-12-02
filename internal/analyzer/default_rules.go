package analyzer

// DefaultRules returns every rule draincheck runs, in a stable order.
func DefaultRules() []Rule {
	return []Rule{
		PDBDisruptionBlocked{},
		PDBUnsatisfiable{},
		PDBOverlappingSelectors{},
		PDBBatchExceedsBudget{},
		PDBStaleStatus{},
		PDBSyncFailed{},
		NodeNotSchedulable{},
		NoRemainingNodes{},
		TargetNodeNotReady{},
		WorkloadUntoleratedTaints{},
		WorkloadUnmatchedLabels{},
		WorkloadPlacementCombined{},
		SingleReplicaWorkload{},
		AllReplicasOnTargets{},
		PodOwnership{},
		PodLocalStorage{},
		MissingResourceRequests{},
		PodStuckTerminating{},
	}
}
