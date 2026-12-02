// etcd-decode streams decoded Kubernetes storage objects from etcdctl JSON.
// Send its output only to the qualification scanner, never to a log or file.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/client-go/kubernetes/scheme"
	apiregistration "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
)

type rangeResponse struct {
	KVs []struct {
		Key   []byte `json:"key"`
		Value []byte `json:"value"`
	} `json:"kvs"`
	More bool `json:"more"`
}

func main() {
	if err := decode(os.Stdin, os.Stdout); err != nil {
		// Neither object keys, bodies, nor decoder exceptions belong in logs.
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func decode(input io.Reader, output io.Writer) error {
	var response rangeResponse
	if err := json.NewDecoder(io.LimitReader(input, 128<<20)).Decode(&response); err != nil {
		return errors.New("invalid or oversized etcd range JSON")
	}
	if response.More || len(response.KVs) == 0 {
		return errors.New("incomplete etcd range capture")
	}

	known := runtime.NewScheme()
	if scheme.AddToScheme(known) != nil || apiextensions.AddToScheme(known) != nil ||
		apiregistration.AddToScheme(known) != nil {
		return errors.New("could not initialize Kubernetes storage scheme")
	}
	decoder := serializer.NewCodecFactory(known).UniversalDeserializer()
	encoder := json.NewEncoder(output)

	for _, kv := range response.KVs {
		var value any
		switch {
		case bytes.HasPrefix(kv.Value, []byte("k8s\x00")):
			object, _, err := decoder.Decode(kv.Value, nil, nil)
			if err != nil {
				return errors.New("unrecognized Kubernetes protobuf storage object")
			}
			value = object
		case bytes.HasPrefix(kv.Value, []byte("k8s:enc:")):
			return errors.New("encrypted storage requires an authorized decoder for this fixture")
		default:
			var object map[string]json.RawMessage
			if json.Unmarshal(kv.Value, &object) != nil || object == nil {
				return errors.New("unrecognized Kubernetes storage encoding")
			}
			value = object
		}

		if err := encoder.Encode(map[string]any{"key": string(kv.Key), "object": value}); err != nil {
			return errors.New("could not encode one decoded storage object")
		}
	}
	return nil
}
