package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
	"k8s.io/client-go/kubernetes/scheme"
)

func TestDecodesProtobufAndCustomResourceJSON(t *testing.T) {
	var encoded bytes.Buffer
	value := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Name: "fixture"},
		Data:       map[string][]byte{"example": []byte("sample bytes")},
	}
	if err := protobuf.NewSerializer(scheme.Scheme, scheme.Scheme).Encode(value, &encoded); err != nil {
		t.Fatal(err)
	}
	response, err := json.Marshal(map[string]any{"kvs": []map[string][]byte{
		{"key": []byte("/registry/secrets/test/fixture"), "value": encoded.Bytes()},
		{"key": []byte("/registry/example.test/objects/fixture"), "value": []byte(`{"apiVersion":"example.test/v1","kind":"Fixture","spec":{"sample":"json field"}}`)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var observed bytes.Buffer
	if err := decode(bytes.NewReader(response), &observed); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(observed.String(), `"example":"c2FtcGxlIGJ5dGVz"`) ||
		!strings.Contains(observed.String(), `"sample":"json field"`) {
		t.Fatal("expected decoded protobuf bytes and custom JSON")
	}
}

func TestRejectsUnknownOrEncryptedStorage(t *testing.T) {
	for _, data := range []string{"not a Kubernetes object", "k8s:enc:fixture", "k8s\x00broken"} {
		response, err := json.Marshal(map[string]any{"kvs": []map[string][]byte{
			{"key": []byte("private-key-name"), "value": []byte(data)},
		}})
		if err != nil {
			t.Fatal(err)
		}
		err = decode(bytes.NewReader(response), io.Discard)
		if err == nil || strings.Contains(err.Error(), data) || strings.Contains(err.Error(), "private-key-name") {
			t.Fatal("expected a redacted failure")
		}
	}
}

func TestRejectsEmptyOrPartialRange(t *testing.T) {
	for _, response := range []string{`{"kvs":[]}`, `{"more":true,"kvs":[{}]}`} {
		err := decode(strings.NewReader(response), io.Discard)
		if err == nil || err.Error() != "incomplete etcd range capture" {
			t.Fatal("expected empty and incomplete ranges to be refused")
		}
	}
}
