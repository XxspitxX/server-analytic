package data

import "testing"

func TestCatalog(t *testing.T) {
	list, err := Catalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) < 60 {
		t.Fatalf("el catálogo debe tener al menos 60 familias, tiene %d", len(list))
	}
	need := []string{"xmrig", "kinsing", "teamtnt", "mirai", "gafgyt", "tsunami", "xorddos", "ebury", "bpfdoor",
		"cobalt-strike", "sliver", "meterpreter", "china-chopper", "wso", "godzilla", "behinder", "lockbit",
		"ransomexx", "babuk", "diamorphine", "reptile", "skidmap", "muhstik", "kaiji", "redtail", "p2pinfect",
		"asyncrat", "njrat", "redline", "raccoon", "lumma", "vidar", "mimikatz", "lazagne"}
	have := map[string]bool{}
	for _, f := range list {
		have[f.ID] = true
		if f.Description == "" || len(f.Aliases) == 0 {
			t.Errorf("%s: sin descripción o alias", f.ID)
		}
	}
	for _, id := range need {
		if !have[id] {
			t.Errorf("falta la familia %s", id)
		}
	}
}
