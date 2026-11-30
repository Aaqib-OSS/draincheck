package report

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/Veinar/draincheck/internal/findings"
)

// workloadRow is one workload and the distinct rules that fired on it.
type workloadRow struct {
	name  string
	rules []string
}

// workloadRows returns the workloads that have findings from two or more rules,
// ranked by rule count (most first) then by name, each with its rule IDs
// sorted. Nodes, namespaces and PodDisruptionBudgets are not workloads. It is
// a pure function of fs.
func workloadRows(fs []findings.Finding) []workloadRow {
	byName := map[string]map[string]struct{}{}
	for _, f := range fs {
		switch f.Resource.Kind {
		case "Node", "Namespace", "PodDisruptionBudget":
			continue
		}
		name := f.Resource.String()
		if byName[name] == nil {
			byName[name] = map[string]struct{}{}
		}
		byName[name][f.RuleID] = struct{}{}
	}
	var rows []workloadRow
	for name, set := range byName {
		if len(set) < 2 {
			continue
		}
		rules := make([]string, 0, len(set))
		for id := range set {
			rules = append(rules, id)
		}
		slices.Sort(rules)
		rows = append(rows, workloadRow{name: name, rules: rules})
	}
	slices.SortFunc(rows, func(a, b workloadRow) int {
		if len(a.rules) != len(b.rules) {
			return len(b.rules) - len(a.rules)
		}
		return strings.Compare(a.name, b.name)
	})
	return rows
}

// writeWorkloadTable writes the table of workloads under several rules after
// the summary: every row when all is set, otherwise the first compactLimit rows
// and "... and M more". It writes nothing when no workload qualifies and
// reports whether it collapsed rows.
func writeWorkloadTable(buf *bytes.Buffer, fs []findings.Finding, all bool) bool {
	rows := workloadRows(fs)
	if len(rows) == 0 {
		return false
	}
	fmt.Fprintf(buf, "\n=== WORKLOADS UNDER SEVERAL RULES (%d) ===\n", len(rows))
	shown := rows
	if !all && len(rows) > compactLimit {
		shown = rows[:compactLimit]
	}
	width := 0
	for _, r := range shown {
		width = max(width, len(r.name))
	}
	for _, r := range shown {
		fmt.Fprintf(buf, "%-*s  %s\n", width, r.name, strings.Join(r.rules, ", "))
	}
	if len(shown) < len(rows) {
		fmt.Fprintf(buf, "  ... and %d more\n", len(rows)-len(shown))
		return true
	}
	return false
}
