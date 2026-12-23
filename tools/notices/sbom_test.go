package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"testing"
)

func TestSBOMDoc(t *testing.T) {
	out, err := sbomDoc("v1.2.3", "go1.26.0", []module{{"golang.org/x/net", "v0.62.0", "/x"}, {"go.yaml.in/yaml/v3", "v3.0.6", "/y"}})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Format      string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Serial      string `json:"serialNumber"`
		Version     int    `json:"version"`
		Metadata    struct {
			Component struct{ Type, Name, Version, PURL string }
		}
		Components []struct {
			Type, Name, Version, PURL string
			Ref                       string `json:"bom-ref"`
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if doc.Format != "CycloneDX" || doc.SpecVersion != "1.5" || doc.Version != 1 {
		t.Errorf("header = %+v", doc)
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(doc.Serial) {
		t.Errorf("serial number = %q", doc.Serial)
	}
	if other, _ := sbomDoc("v1.2.4", "go1.26.0", nil); bytes.Contains(other, []byte(doc.Serial)) {
		t.Error("two releases share a serial number")
	}
	if c := doc.Metadata.Component; c.Type != "application" || c.Name != "cii" || c.Version != "1.2.3" || c.PURL != "pkg:golang/github.com/arngory/cii@v1.2.3" {
		t.Errorf("main component = %+v", c)
	}
	var purls, refs []string
	for _, c := range doc.Components {
		purls = append(purls, c.PURL)
		if c.Ref == "" || slices.Contains(refs, c.Ref) {
			t.Errorf("component %s has an empty or repeated bom-ref %q", c.Name, c.Ref)
		}
		refs = append(refs, c.Ref)
	}
	for _, want := range []string{"pkg:golang/stdlib@1.26.0", "pkg:golang/golang.org/x/net@v0.62.0", "pkg:golang/go.yaml.in/yaml/v3@v3.0.6"} {
		if !slices.Contains(purls, want) {
			t.Errorf("%s missing from %v", want, purls)
		}
	}
	if len(doc.Components) != 5 || len(doc.Dependencies) != 1 || !slices.Equal(doc.Dependencies[0].DependsOn, refs) {
		t.Errorf("components = %d, dependencies = %+v", len(doc.Components), doc.Dependencies)
	}
}
