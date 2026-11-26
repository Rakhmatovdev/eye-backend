package csvsafe

import (
	"bytes"
	"encoding/csv"
	"reflect"
	"testing"
)

func TestExportCellsAreLiteralAndRoundTrip(t *testing.T) {
	record := []string{"=1+1", "+SUM(1)", "-1", "@SUM(A1)", " \t=1", "\r=1", "\n=1", "\ttext", "Toshkent", "a,b", "quoted\"name", "", "ўзбек"}
	original := append([]string(nil), record...)
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if err := w.Write(record); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		t.Fatal(err)
	}
	got, err := csv.NewReader(&buf).Read()
	if err != nil {
		t.Fatal(err)
	}
	for i, value := range original {
		want := value
		if i < 8 {
			want = "'" + value
		}
		if got[i] != want {
			t.Errorf("cell %d: got %q want %q", i, got[i], want)
		}
	}
	if !reflect.DeepEqual(record, original) {
		t.Fatal("modified input")
	}
}
