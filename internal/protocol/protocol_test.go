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
