package main

import (
	"reflect"
	"testing"
)

func TestMsgpackRoundTrip(t *testing.T) {
	in := map[string]any{
		"1": "text",
		"2": []any{int64(1), uint64(300), true, false, nil, "x"},
		"3": map[string]any{"a": 1.5, "b": "y"},
		"4": []byte{0, 1, 2, 255},
		"5": msgExt{Type: 7, Data: []byte{9, 8, 7, 6}},
	}
	b, err := encodeMsgpack(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := decodeMsgpack(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip mismatch:\nin=%#v\nout=%#v", in, out)
	}
}
