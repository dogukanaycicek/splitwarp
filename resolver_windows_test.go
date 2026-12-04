package main

import (
	"reflect"
	"testing"
)

func ourRule(name, domain string) nrptRule {
	return nrptRule{name: name, namespace: nrptNamespace(domain), servers: nrptServer(), ours: true}
}

func TestPlanNRPT(t *testing.T) {
	// Nothing yet: one rule per listed domain.
	plan := planNRPT(nil, []string{"discord.gg", "discord.com"})
	if want := (nrptPlan{add: []string{"discord.com", "discord.gg"}}); !reflect.DeepEqual(plan, want) {
		t.Fatalf("empty: plan = %+v, want %+v", plan, want)
	}

	rules := []nrptRule{ourRule("{1}", "discord.com"), ourRule("{2}", "discord.gg")}
	if plan := planNRPT(rules, []string{"discord.com", "discord.gg"}); !plan.empty() {
		t.Fatalf("not in sync: %+v", plan)
	}

	// Someone else's rule is never touched; ours are removed when no longer listed or
	// when they are not exactly what we write (here: an old DNS server address).
	stale := ourRule("{3}", "discord.media")
	stale.servers = "127.0.0.1:47853"
	rules = append(rules,
		nrptRule{name: "{4}", namespace: []string{".corp.example"}, servers: "10.0.0.1"},
		stale,
	)
	plan = planNRPT(rules, []string{"discord.com", "corp.example", "discord.media"})
	want := nrptPlan{add: []string{"discord.media"}, drop: []string{"{2}", "{3}"}, foreign: []string{"corp.example"}}
	if !reflect.DeepEqual(plan, want) {
		t.Fatalf("plan = %+v, want %+v", plan, want)
	}

	// Removing everything leaves only the foreign rule.
	plan = planNRPT(rules, nil)
	if want := (nrptPlan{drop: []string{"{1}", "{2}", "{3}"}}); !reflect.DeepEqual(plan, want) {
		t.Fatalf("remove all: plan = %+v, want %+v", plan, want)
	}
}

func TestApplyResolversRejectsBadNames(t *testing.T) {
	program := `C:\Users\x\AppData\Local\splitwarp\splitwarp.exe`
	for _, bad := range []string{"../etc/passwd", "localhost", "a/b.com", "-x.com", "", "a.com' ; Remove-Item x '"} {
		if err := applyResolvers(program, []string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, bad := range []string{"splitwarp.exe", `C:\Windows\System32\cmd.exe`, `C:\x\'; Remove-Item y; '\splitwarp.exe.bat`} {
		if err := applyResolvers(bad, []string{"discord.com"}); err == nil {
			t.Errorf("program %q accepted", bad)
		}
	}
}

func TestPSQuote(t *testing.T) {
	if got := psQuote(`C:\Users\O'Brien\splitwarp.exe`); got != `'C:\Users\O''Brien\splitwarp.exe'` {
		t.Fatalf("psQuote = %s", got)
	}
}
