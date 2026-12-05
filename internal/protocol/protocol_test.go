package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResultUploadAlwaysHasList(t *testing.T) {
	b, _ := json.Marshal(ResultUpload{Type: ResultInventory})
	if !strings.Contains(string(b), `"records":[]`) || strings.Contains(string(b), "statuses") {
		t.Fatal(string(b))
	}
	b, _ = json.Marshal(ResultUpload{Type: ResultStatus, Error: "x"})
	if !strings.Contains(string(b), `"statuses":[]`) || strings.Contains(string(b), "records") || !strings.Contains(string(b), `"error":"x"`) {
		t.Fatal(string(b))
	}
	var back ResultUpload
	if err := json.Unmarshal([]byte(`{"type":"inventory","records":[{"external_id":"a","type":"server","name":"a","relations":[{"type":"connected_to","target":"b"}]}]}`), &back); err != nil || back.Records[0].Relations[0].TargetExternalID != "b" {
		t.Fatal(back, err)
	}
}

func TestResultUploadExtras(t *testing.T) {
	b, _ := json.Marshal(ResultUpload{Type: ResultInventory})
	if strings.Contains(string(b), "dns") || strings.Contains(string(b), "vulns") {
		t.Fatalf("sources without extras must not send them (server keeps stored data): %s", b)
	}
	dns := []DNSRecord{}
	vulns := []Vuln{{ExternalID: "vm-1", CVE: "CVE-2021-44228", Severity: "critical"}}
	b, _ = json.Marshal(ResultUpload{Type: ResultInventory, DNS: &dns, Vulns: &vulns, VulnsError: ""})
	s := string(b)
	if !strings.Contains(s, `"dns":[]`) || !strings.Contains(s, `"cve":"CVE-2021-44228"`) || strings.Contains(s, "vulns_error") {
		t.Fatal(s)
	}
	b, _ = json.Marshal(ResultUpload{Type: ResultInventory, VulnsError: "indexer down"})
	if !strings.Contains(string(b), `"vulns_error":"indexer down"`) || strings.Contains(string(b), `"vulns":`) {
		t.Fatal(string(b))
	}
}
