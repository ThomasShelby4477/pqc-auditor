package cdxschema

import (
	"bytes"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

func TestOfflineSchemaReferences(t *testing.T) {
	specs := readPinnedSchemas(t)
	raw := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.7",
		"components": [
			{"name": "BSD app", "type": "application", "licenses": [{"license": {"id": "BSD-3-Clause"}}]},
			{"name": "ECDSA", "type": "cryptographic-asset", "cryptoProperties": {
				"assetType": "algorithm",
				"algorithmProperties": {"algorithmFamily": "ECDSA", "ellipticCurve": "nist/P-256", "nistQuantumSecurityLevel": 0}
			}}
		]
	}`)
	schema, err := Load(specs)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateBOM(raw); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ token, replacement string }{
		{"nist/P-256", "P-256"},
		{"BSD-3-Clause", "BSD-fake"},
		{"ECDSA\", \"ellipticCurve", "FAKE\", \"ellipticCurve"},
	} {
		invalid := bytes.Replace(raw, []byte(test.token), []byte(test.replacement), 1)
		if err := schema.ValidateBOM(invalid); err == nil {
			t.Errorf("accepted invalid sibling enum %s", test.replacement)
		}
	}
	for _, file := range []string{registryFile, "jsf-0.82.schema.json", "spdx.schema.json"} {
		original := specs[file]
		delete(specs, file)
		if _, err := Load(specs); err == nil || !strings.Contains(err.Error(), file) {
			t.Errorf("missing file %s: got %v", file, err)
		}
		specs[file] = original
	}
}

func TestRejectsUnknownSchemaReferenceAndKeyword(t *testing.T) {
	specs := readPinnedSchemas(t)
	original := specs[bomFile].Data
	specs[bomFile].Data = bytes.Replace(original, []byte(`"$ref": "spdx.schema.json"`), []byte(`"$ref": "https://schema.invalid/escalate.json"`), 1)
	if _, err := Load(specs); err == nil || !strings.Contains(err.Error(), "unresolved offline schema reference") {
		t.Fatalf("unexpected remote-reference result: %v", err)
	}
	specs[bomFile].Data = bytes.Replace(original, []byte(`"minItems": 1`), []byte(`"ignoredKeyword": 1`), 1)
	if _, err := Load(specs); err == nil || !strings.Contains(err.Error(), "ignoredKeyword") {
		t.Fatalf("unexpected unknown-keyword result: %v", err)
	}
}

func TestDraft7EvaluationOfPinnedKeywords(t *testing.T) {
	var schema rule
	source := []byte(`{
		"type": "array",
		"uniqueItems": true,
		"items": {"oneOf": [
			{"type":"integer", "minimum":0, "maximum":9007199254740993},
			{"type":"string", "minLength":1, "maxLength":1}
		]}
	}`)
	if err := decode(source, &schema, true); err != nil {
		t.Fatal(err)
	}
	if err := schema.compile("#", map[string]*rule{}); err != nil {
		t.Fatal(err)
	}
	if err := validateJSON(&schema, []byte(`[9007199254740992,9007199254740993,0,"🌱"]`)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`[0,0e5]`, `[9007199254740994]`, `[0.5]`, `[-1]`, `[""]`, `["🌱🌱"]`, `[false]`, `[] {}`,
	} {
		if err := validateJSON(&schema, []byte(raw)); err == nil {
			t.Errorf("accepted invalid JSON input %s", raw)
		}
	}
}

func readPinnedSchemas(t *testing.T) fstest.MapFS {
	t.Helper()
	disk := os.DirFS("../../specs")
	specs := fstest.MapFS{}
	for _, file := range []string{bomFile, registryFile, "jsf-0.82.schema.json", "spdx.schema.json"} {
		data, err := fs.ReadFile(disk, file)
		if err != nil {
			t.Fatal(err)
		}
		specs[file] = &fstest.MapFile{Data: data}
	}
	return specs
}
