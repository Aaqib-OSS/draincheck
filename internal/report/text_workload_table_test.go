package report

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Veinar/draincheck/internal/findings"
)

func ruleOn(rule string, sev findings.Severity, kind, ns, name string) findings.Finding {
	return findings.Finding{
		RuleID:      rule,
		Severity:    sev,
		Resource:    findings.ResourceRef{Kind: kind, Namespace: ns, Name: name},
		Description: "d",
	}
}

// tableFindings has a workload under three rules, one under two, one under a
// single rule, a bare pod under two rules, and non-workloads under two rules.
func tableFindings() []findings.Finding {
	return []findings.Finding{
		ruleOn("SINGLE_REPLICA_WORKLOAD", findings.Risk, "Deployment", "shop", "cart"),
		ruleOn("MISSING_RESOURCE_REQUESTS", findings.Risk, "Deployment", "shop", "cart"),
		ruleOn("POD_LOCAL_STORAGE", findings.Risk, "Deployment", "shop", "cart"),
		ruleOn("MISSING_RESOURCE_REQUESTS", findings.Risk, "StatefulSet", "shop", "redis"),
		ruleOn("POD_LOCAL_STORAGE", findings.Risk, "StatefulSet", "shop", "redis"),
		ruleOn("SINGLE_REPLICA_WORKLOAD", findings.Risk, "Deployment", "shop", "solo"),
		ruleOn("POD_OWNERSHIP", findings.Blocked, "Pod", "shop", "bare"),
		ruleOn("PDB_OVERLAPPING_SELECTORS", findings.Risk, "Pod", "shop", "bare"),
		ruleOn("NODE_NOT_SCHEDULABLE", findings.Blocked, "Node", "", "n1"),
		ruleOn("NO_REMAINING_NODES", findings.Blocked, "Node", "", "n1"),
		ruleOn("PDB_STALE_STATUS", findings.Unknown, "PodDisruptionBudget", "shop", "pdb"),
		ruleOn("PDB_SYNC_FAILED", findings.Unknown, "PodDisruptionBudget", "shop", "pdb"),
		ruleOn("PDB_OPERATOR_MANAGED", findings.Unknown, "Namespace", "", "shop"),
		ruleOn("PDB_UNSATISFIABLE", findings.Unknown, "Namespace", "", "shop"),
	}
}

func TestWorkloadTableListsOnlyWorkloadsUnderSeveralRules(t *testing.T) {
	got := string(renderText(t, tableFindings()))

	table := tableSection(t, got)
	if n := strings.Count(table, "\n") - 1; n != 3 {
		t.Errorf("want 3 rows, got %d:\n%s", n, table)
	}
	for _, want := range []string{
		"Deployment/shop/cart",
		"MISSING_RESOURCE_REQUESTS, POD_LOCAL_STORAGE, SINGLE_REPLICA_WORKLOAD",
		"Pod/shop/bare",
		"PDB_OVERLAPPING_SELECTORS, POD_OWNERSHIP",
		"StatefulSet/shop/redis",
	} {
		if !strings.Contains(table, want) {
			t.Errorf("table missing %q:\n%s", want, table)
		}
	}
	for _, not := range []string{"Deployment/shop/solo", "Node/", "PodDisruptionBudget/", "Namespace/"} {
		if strings.Contains(table, not) {
			t.Errorf("table lists %q, which is not a workload under several rules:\n%s", not, table)
		}
	}
}

func TestWorkloadTableRanksByRuleCountThenName(t *testing.T) {
	got := tableSection(t, string(renderText(t, tableFindings())))
	cart := strings.Index(got, "Deployment/shop/cart")
	bare := strings.Index(got, "Pod/shop/bare")
	redis := strings.Index(got, "StatefulSet/shop/redis")
	if cart >= bare || bare >= redis {
		t.Errorf("want 3-rule workload first, then 2-rule ones by name (cart=%d bare=%d redis=%d):\n%s", cart, bare, redis, got)
	}
}

func TestWorkloadTableAlignsRuleColumn(t *testing.T) {
	rows := strings.Split(strings.TrimRight(tableSection(t, string(renderText(t, tableFindings()))), "\n"), "\n")[1:]
	col := -1
	for _, r := range rows {
		i := strings.Index(r, "  ") // first double space ends the name
		for i < len(r) && r[i] == ' ' {
			i++
		}
		if col >= 0 && i != col {
			t.Errorf("rule column not aligned:\n%s", strings.Join(rows, "\n"))
		}
		col = i
	}
}

func TestWorkloadTableComesAfterSummaryBeforeFindings(t *testing.T) {
	got := string(renderText(t, tableFindings()))
	sum := strings.Index(got, "=== FINDINGS SUMMARY ===")
	tbl := strings.Index(got, "=== WORKLOADS UNDER SEVERAL RULES")
	blocked := strings.Index(got, "=== BLOCKED")
	if sum < 0 || tbl < 0 || blocked < 0 || sum >= tbl || tbl >= blocked {
		t.Errorf("order wrong (summary=%d table=%d blocked=%d):\n%s", sum, tbl, blocked, got)
	}
}

func TestWorkloadTableLeftOutWhenNoWorkloadQualifies(t *testing.T) {
	fs := []findings.Finding{
		ruleOn("SINGLE_REPLICA_WORKLOAD", findings.Risk, "Deployment", "shop", "a"),
		ruleOn("POD_LOCAL_STORAGE", findings.Risk, "Deployment", "shop", "b"),
		ruleOn("POD_LOCAL_STORAGE", findings.Risk, "Deployment", "shop", "b"),
	}
	for _, out := range [][]byte{renderText(t, fs), renderVerbose(t, fs), renderText(t, nil)} {
		if strings.Contains(string(out), "WORKLOADS UNDER SEVERAL RULES") {
			t.Errorf("table printed with no qualifying workload:\n%s", out)
		}
	}
}

func severalRuleFindings(n int) []findings.Finding {
	var fs []findings.Finding
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("w-%02d", i)
		fs = append(fs,
			ruleOn("A_RULE", findings.Risk, "Deployment", "ns", name),
			ruleOn("B_RULE", findings.Risk, "Deployment", "ns", name))
	}
	return fs
}

func TestWorkloadTableCompactCutsAtFiveVerbosePrintsAll(t *testing.T) {
	fs := severalRuleFindings(compactLimit + 3)

	compact := tableSection(t, string(renderText(t, fs)))
	if !strings.Contains(compact, "(8) ===") || !strings.Contains(compact, "  ... and 3 more\n") {
		t.Errorf("compact table must count all and cut after %d:\n%s", compactLimit, compact)
	}
	if strings.Contains(compact, "w-05") {
		t.Errorf("compact table printed a collapsed row:\n%s", compact)
	}
	if !strings.Contains(string(renderText(t, fs)), "--verbose") {
		t.Error("a collapsed table must point at --verbose")
	}

	verbose := tableSection(t, string(renderVerbose(t, fs)))
	if strings.Contains(verbose, "... and ") || !strings.Contains(verbose, "w-07") {
		t.Errorf("verbose table must print every row:\n%s", verbose)
	}
}

func TestWorkloadTableAtTheLimitIsNotCollapsed(t *testing.T) {
	got := string(renderText(t, severalRuleFindings(compactLimit)))
	if strings.Contains(got, "... and ") {
		t.Errorf("table at the limit must not collapse:\n%s", got)
	}
}

func TestWorkloadTableIsIndependentOfInputOrder(t *testing.T) {
	fs := tableFindings()
	want := renderText(t, fs)
	for i := 0; i < len(fs); i++ {
		shuffled := slices.Clone(fs)
		slices.Reverse(shuffled)
		shuffled = append(shuffled[i:], shuffled[:i]...)
		if got := renderText(t, shuffled); !bytes.Equal(got, want) {
			t.Fatalf("output depends on input order:\n%s\nvs\n%s", got, want)
		}
	}
}

func TestWorkloadTableGolden(t *testing.T) {
	got := renderText(t, tableFindings())
	path := filepath.Join("..", "..", "testdata", "report", "text-workload-table.golden.txt")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s (rerun with -update if the change is deliberate)\n got:\n%s\nwant:\n%s", path, got, want)
	}
}

// tableSection returns the table header and its rows, up to the blank line.
func tableSection(t *testing.T, out string) string {
	t.Helper()
	i := strings.Index(out, "=== WORKLOADS UNDER SEVERAL RULES")
	if i < 0 {
		t.Fatalf("no workload table in:\n%s", out)
	}
	rest := out[i:]
	if j := strings.Index(rest, "\n\n"); j >= 0 {
		rest = rest[:j+1]
	}
	return rest
}

func TestWorkloadTableEdgeCases(t *testing.T) {
	r := findings.Risk
	tests := []struct {
		name string
		fs   []findings.Finding
		want []string // exact rows of the table, in order; nil means no table
	}{
		{
			name: "same rule twice on one workload counts once and is listed once",
			fs: []findings.Finding{
				ruleOn("A_RULE", r, "Deployment", "ns", "x"),
				ruleOn("A_RULE", r, "Deployment", "ns", "x"),
				ruleOn("B_RULE", r, "Deployment", "ns", "x"),
			},
			want: []string{"Deployment/ns/x  A_RULE, B_RULE"},
		},
		{
			name: "same name in two namespaces are two workloads, neither under two rules",
			fs: []findings.Finding{
				ruleOn("A_RULE", r, "Deployment", "a", "x"),
				ruleOn("B_RULE", r, "Deployment", "b", "x"),
			},
		},
		{
			name: "same name under two kinds are two workloads, neither under two rules",
			fs: []findings.Finding{
				ruleOn("A_RULE", r, "Deployment", "ns", "x"),
				ruleOn("B_RULE", r, "StatefulSet", "ns", "x"),
			},
		},
		{
			name: "severities are merged: one row for BLOCKED, RISK and UNKNOWN findings",
			fs: []findings.Finding{
				ruleOn("A_RULE", findings.Blocked, "DaemonSet", "kube-system", "cilium"),
				ruleOn("B_RULE", findings.Risk, "DaemonSet", "kube-system", "cilium"),
				ruleOn("C_RULE", findings.Unknown, "DaemonSet", "kube-system", "cilium"),
			},
			want: []string{"DaemonSet/kube-system/cilium  A_RULE, B_RULE, C_RULE"},
		},
		{
			name: "equal rule counts are ordered by name, more rules first",
			fs: []findings.Finding{
				ruleOn("A_RULE", r, "Deployment", "ns", "b"), ruleOn("B_RULE", r, "Deployment", "ns", "b"),
				ruleOn("A_RULE", r, "Deployment", "ns", "a"), ruleOn("B_RULE", r, "Deployment", "ns", "a"),
				ruleOn("A_RULE", r, "Deployment", "ns", "z"), ruleOn("B_RULE", r, "Deployment", "ns", "z"), ruleOn("C_RULE", r, "Deployment", "ns", "z"),
			},
			want: []string{
				"Deployment/ns/z  A_RULE, B_RULE, C_RULE",
				"Deployment/ns/a  A_RULE, B_RULE",
				"Deployment/ns/b  A_RULE, B_RULE",
			},
		},
		{
			name: "a node and a workload with the same name do not combine",
			fs: []findings.Finding{
				ruleOn("A_RULE", r, "Node", "", "x"),
				ruleOn("B_RULE", r, "Deployment", "", "x"),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := string(renderText(t, tt.fs))
			if tt.want == nil {
				if strings.Contains(out, "WORKLOADS UNDER SEVERAL RULES") {
					t.Fatalf("unexpected table:\n%s", out)
				}
				return
			}
			rows := strings.Split(strings.TrimRight(tableSection(t, out), "\n"), "\n")
			wantHeader := fmt.Sprintf("=== WORKLOADS UNDER SEVERAL RULES (%d) ===", len(tt.want))
			if rows[0] != wantHeader || !slices.Equal(rows[1:], tt.want) {
				t.Errorf("table = %q, want header %q and rows %q", rows, wantHeader, tt.want)
			}
		})
	}
}

func TestWorkloadTableExactlyOneOverTheLimit(t *testing.T) {
	got := tableSection(t, string(renderText(t, severalRuleFindings(compactLimit+1))))
	if !strings.Contains(got, "  ... and 1 more\n") || strings.Contains(got, "w-05") {
		t.Errorf("want 5 rows and '... and 1 more':\n%s", got)
	}
}

func TestWorkloadTableCompactWidthIgnoresCollapsedRows(t *testing.T) {
	fs := severalRuleFindings(compactLimit)
	fs = append(fs,
		ruleOn("A_RULE", findings.Risk, "Deployment", "ns", "w-99-a-very-long-name-that-is-cut-off"),
		ruleOn("B_RULE", findings.Risk, "Deployment", "ns", "w-99-a-very-long-name-that-is-cut-off"))
	compact := tableSection(t, string(renderText(t, fs)))
	if !strings.Contains(compact, "Deployment/ns/w-00  A_RULE, B_RULE\n") {
		t.Errorf("a cut-off row must not widen the column:\n%s", compact)
	}
	verbose := tableSection(t, string(renderVerbose(t, fs)))
	long := "Deployment/ns/w-99-a-very-long-name-that-is-cut-off"
	if want := fmt.Sprintf("%-*s  A_RULE, B_RULE\n", len(long), "Deployment/ns/w-00"); !strings.Contains(verbose, want) {
		t.Errorf("verbose pads to its longest row, want %q in:\n%s", want, verbose)
	}
}

func TestWorkloadTableComesBeforeDrainFlagsAndKeepsThemIntact(t *testing.T) {
	var buf bytes.Buffer
	flags := DrainFlags{Missing: []string{"--ignore-daemonsets"}}
	if err := WriteText(&buf, tableFindings(), snapshotTime, false, flags, testCatalog); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	tbl := strings.Index(got, "=== WORKLOADS UNDER SEVERAL RULES")
	fl := strings.Index(got, "=== KUBECTL DRAIN FLAGS ===")
	if tbl < 0 || fl < 0 || tbl >= fl {
		t.Errorf("want table (%d) before drain flags (%d):\n%s", tbl, fl, got)
	}
	if !strings.Contains(got, "kubectl drain will refuse without: --ignore-daemonsets\n") {
		t.Errorf("drain flags section changed:\n%s", got)
	}
}

func TestWorkloadTableDoesNotReorderTheCallersFindings(t *testing.T) {
	fs := tableFindings()
	slices.Reverse(fs)
	before := slices.Clone(fs)
	renderText(t, fs)
	if !slices.EqualFunc(fs, before, func(a, b findings.Finding) bool { return a.Resource == b.Resource && a.RuleID == b.RuleID }) {
		t.Error("WriteText reordered the caller's slice")
	}
}

func TestWorkloadTableIsNotAFindingAndJSONIsUnchanged(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, tableFindings(), snapshotTime, DrainFlags{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "SEVERAL RULES") {
		t.Errorf("JSON carries the table:\n%s", buf.String())
	}
}
