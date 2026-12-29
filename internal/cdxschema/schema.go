// Package cdxschema validates against the repository's pinned Draft 7 schemas.
package cdxschema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/big"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const base = "http://cyclonedx.org/schema/"
const bomFile = "bom-1.7.schema.json"
const registryFile = "cryptography-defs.schema.json"

type Validator struct {
	bom, registry *rule
}

type rule struct {
	ID          string            `json:"$id"`
	Draft       string            `json:"$schema"`
	Ref         string            `json:"$ref"`
	Type        json.RawMessage   `json:"type"`
	Definitions map[string]*rule  `json:"definitions"`
	Properties  map[string]*rule  `json:"properties"`
	Required    []string          `json:"required"`
	Additional  *bool             `json:"additionalProperties"`
	Items       *rule             `json:"items"`
	MinItems    int               `json:"minItems"`
	Unique      bool              `json:"uniqueItems"`
	MinLength   int               `json:"minLength"`
	MaxLength   *int              `json:"maxLength"`
	Pattern     string            `json:"pattern"`
	Format      string            `json:"format"`
	Minimum     *json.Number      `json:"minimum"`
	Maximum     *json.Number      `json:"maximum"`
	Const       json.RawMessage   `json:"const"`
	Enum        []json.RawMessage `json:"enum"`
	AllOf       []*rule           `json:"allOf"`
	AnyOf       []*rule           `json:"anyOf"`
	OneOf       []*rule           `json:"oneOf"`
	Not         *rule             `json:"not"`
	If          *rule             `json:"if"`
	Then        *rule             `json:"then"`
	Else        *rule             `json:"else"`

	Comment     json.RawMessage `json:"$comment"`
	Default     json.RawMessage `json:"default"`
	Deprecated  json.RawMessage `json:"deprecated"`
	Description json.RawMessage `json:"description"`
	Examples    json.RawMessage `json:"examples"`
	MetaEnum    json.RawMessage `json:"meta:enum"`
	Title       json.RawMessage `json:"title"`

	target       *rule
	types        []string
	pattern      *regexp.Regexp
	constKey     string
	enumKeys     map[string]struct{}
	min, max     *big.Rat
	propertyKeys []string
	rejectAll    bool
}

func (r *rule) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true":
		*r = rule{}
		return nil
	case "false":
		*r = rule{rejectAll: true}
		return nil
	}
	type objectRule rule
	return decode(data, (*objectRule)(r), true)
}

// Load compiles only the four pinned documents. An fs.FS supplies local schema
// bytes and references can resolve only to rules compiled from those bytes.
func Load(specs fs.FS) (*Validator, error) {
	files := []string{bomFile, registryFile, "jsf-0.82.schema.json", "spdx.schema.json"}
	roots := make(map[string]*rule, len(files))
	index := make(map[string]*rule)
	for _, file := range files {
		raw, err := fs.ReadFile(specs, file)
		if err != nil {
			return nil, fmt.Errorf("read schema %s: %w", file, err)
		}
		var root rule
		if err := decode(raw, &root, true); err != nil {
			return nil, fmt.Errorf("decode schema %s: %w", file, err)
		}
		if root.ID != base+file || root.Draft != "http://json-schema.org/draft-07/schema#" {
			return nil, fmt.Errorf("unexpected schema ID or dialect in %s", file)
		}
		if err := root.compile(root.ID+"#", index); err != nil {
			return nil, err
		}
		roots[file] = &root
	}
	for _, path := range slices.Sorted(maps.Keys(index)) {
		r := index[path]
		if r.Ref == "" {
			continue
		}
		document, _, _ := strings.Cut(path, "#")
		origin, err := url.Parse(document)
		if err != nil {
			return nil, err
		}
		target, err := origin.Parse(r.Ref)
		if err != nil {
			return nil, fmt.Errorf("invalid schema reference at %s: %w", path, err)
		}
		fragment := target.Fragment
		target.Fragment = ""
		r.target = index[target.String()+"#"+fragment]
		if r.target == nil {
			return nil, fmt.Errorf("unresolved offline schema reference at %s: %s", path, r.Ref)
		}
	}
	return &Validator{bom: roots[bomFile], registry: roots[registryFile]}, nil
}

func (v *Validator) ValidateBOM(data []byte) error {
	value, err := decodeInstance(data)
	if err != nil {
		return err
	}
	if err := v.bom.validate(value, "", 0); err != nil {
		return err
	}
	// The pinned schema types specVersion as a string. This entry point is
	// specifically for CycloneDX 1.7 documents.
	document, ok := value.(map[string]any)
	version, _ := document["specVersion"].(string)
	if !ok || version != "1.7" {
		return violation("/specVersion", "expected CycloneDX 1.7")
	}
	return nil
}

func (v *Validator) ValidateRegistry(data []byte) error {
	return validateJSON(v.registry, data)
}

func validateJSON(root *rule, raw []byte) error {
	value, err := decodeInstance(raw)
	if err != nil {
		return err
	}
	return root.validate(value, "", 0)
}

func decodeInstance(raw []byte) (any, error) {
	var value any
	if !utf8.Valid(raw) || decode(raw, &value, false) != nil {
		// Decoder errors can quote the suspect input byte.
		return nil, fmt.Errorf("invalid JSON document")
	}
	return normalizeNumbers(value)
}

func decode(raw []byte, value any, strict bool) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if strict {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("expected a single JSON document")
	}
	return nil
}

func (r *rule) compile(path string, index map[string]*rule) error {
	index[path] = r
	if !strings.HasSuffix(path, "#") && (r.ID != "" || r.Draft != "") {
		return fmt.Errorf("nested schema ID or dialect at %s", path)
	}
	if r.Type != nil {
		var single string
		if json.Unmarshal(r.Type, &single) == nil {
			r.types = []string{single}
		} else if err := json.Unmarshal(r.Type, &r.types); err != nil {
			return fmt.Errorf("invalid type at %s: %w", path, err)
		}
		for _, name := range r.types {
			switch name {
			case "null", "boolean", "object", "array", "number", "integer", "string":
			default:
				return fmt.Errorf("unsupported type at %s: %s", path, name)
			}
		}
	}
	if r.Pattern != "" {
		pattern, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fmt.Errorf("unsupported pattern at %s: %w", path, err)
		}
		r.pattern = pattern
	}
	switch r.Format {
	case "", "date-time", "date", "uri", "iri-reference", "idn-email":
	default:
		return fmt.Errorf("unsupported format at %s: %s", path, r.Format)
	}
	if r.Minimum != nil {
		var ok bool
		r.min, ok = new(big.Rat).SetString(r.Minimum.String())
		if !ok {
			return fmt.Errorf("unsupported minimum at %s", path)
		}
	}
	if r.Maximum != nil {
		var ok bool
		r.max, ok = new(big.Rat).SetString(r.Maximum.String())
		if !ok {
			return fmt.Errorf("unsupported maximum at %s", path)
		}
	}
	if r.Const != nil {
		value, err := decodeInstance(r.Const)
		if err != nil {
			return fmt.Errorf("invalid const at %s: %w", path, err)
		}
		r.constKey = valueKey(value)
	}
	if r.Enum != nil {
		r.enumKeys = make(map[string]struct{}, len(r.Enum))
		for _, entry := range r.Enum {
			value, err := decodeInstance(entry)
			if err != nil {
				return fmt.Errorf("invalid enum entry at %s: %w", path, err)
			}
			r.enumKeys[valueKey(value)] = struct{}{}
		}
	}
	r.propertyKeys = slices.Sorted(maps.Keys(r.Properties))
	for _, group := range []struct {
		name  string
		rules map[string]*rule
	}{
		{"definitions", r.Definitions}, {"properties", r.Properties},
	} {
		for _, key := range slices.Sorted(maps.Keys(group.rules)) {
			child := group.rules[key]
			if child == nil {
				return fmt.Errorf("null schema at %s/%s/%s", path, group.name, pointerToken(key))
			}
			if err := child.compile(path+"/"+group.name+"/"+pointerToken(key), index); err != nil {
				return err
			}
		}
	}
	for _, group := range []struct {
		name  string
		rules []*rule
	}{
		{"allOf", r.AllOf}, {"anyOf", r.AnyOf}, {"oneOf", r.OneOf},
	} {
		for i, child := range group.rules {
			if child == nil {
				return fmt.Errorf("null schema at %s/%s/%d", path, group.name, i)
			}
			if err := child.compile(path+"/"+group.name+"/"+strconv.Itoa(i), index); err != nil {
				return err
			}
		}
	}
	for _, child := range []struct {
		name string
		rule *rule
	}{
		{"items", r.Items}, {"not", r.Not}, {"if", r.If}, {"then", r.Then}, {"else", r.Else},
	} {
		if child.rule != nil {
			if err := child.rule.compile(path+"/"+child.name, index); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *rule) validate(value any, path string, depth int) error {
	if depth > 512 {
		// A resource failure is not a failed branch of a schema predicate.
		return &depthError{}
	}
	if r.rejectAll {
		return violation(path, "false schema")
	}
	if r.target != nil {
		// Draft 7 evaluates only $ref when a schema contains it.
		return r.target.validate(value, path, depth+1)
	}
	if len(r.types) != 0 && !matchesType(value, r.types) {
		return violation(path, "type")
	}
	if r.constKey != "" && r.constKey != valueKey(value) {
		return violation(path, "const")
	}
	if r.enumKeys != nil {
		if _, ok := r.enumKeys[valueKey(value)]; !ok {
			return violation(path, "enum")
		}
	}
	switch v := value.(type) {
	case map[string]any:
		if err := r.validateObject(v, path, depth); err != nil {
			return err
		}
	case []any:
		if err := r.validateArray(v, path, depth); err != nil {
			return err
		}
	case string:
		length := utf8.RuneCountInString(v)
		if length < r.MinLength || r.MaxLength != nil && length > *r.MaxLength {
			return violation(path, "string length")
		}
		if r.pattern != nil && !r.pattern.MatchString(v) {
			return violation(path, "pattern")
		}
		if !matchesFormat(v, r.Format) {
			return violation(path, "format "+r.Format)
		}
	case *big.Rat:
		if r.min != nil && v.Cmp(r.min) < 0 {
			return violation(path, "minimum")
		}
		if r.max != nil && v.Cmp(r.max) > 0 {
			return violation(path, "maximum")
		}
	}
	return r.validateBranches(value, path, depth)
}

func (r *rule) validateObject(value map[string]any, path string, depth int) error {
	for _, name := range r.Required {
		if _, ok := value[name]; !ok {
			return violation(path+"/"+pointerToken(name), "required")
		}
	}
	if r.Additional != nil && !*r.Additional {
		for _, name := range slices.Sorted(maps.Keys(value)) {
			if _, ok := r.Properties[name]; !ok {
				return violation(path, "additionalProperties")
			}
		}
	}
	for _, name := range r.propertyKeys {
		if field, ok := value[name]; ok {
			if err := r.Properties[name].validate(field, path+"/"+pointerToken(name), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *rule) validateArray(value []any, path string, depth int) error {
	if len(value) < r.MinItems {
		return violation(path, "minItems")
	}
	var seen map[string]struct{}
	if r.Unique {
		seen = make(map[string]struct{}, len(value))
	}
	for i, item := range value {
		itemPath := path + "/" + strconv.Itoa(i)
		if seen != nil {
			key := valueKey(item)
			if _, exists := seen[key]; exists {
				return violation(itemPath, "uniqueItems")
			}
			seen[key] = struct{}{}
		}
		if r.Items != nil {
			if err := r.Items.validate(item, itemPath, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *rule) validateBranches(value any, path string, depth int) error {
	for _, branch := range r.AllOf {
		if err := branch.validate(value, path, depth+1); err != nil {
			return err
		}
	}
	for _, group := range []struct {
		name  string
		rules []*rule
		exact bool
	}{{"anyOf", r.AnyOf, false}, {"oneOf", r.OneOf, true}} {
		if group.rules == nil {
			continue
		}
		matches := 0
		for _, branch := range group.rules {
			err := branch.validate(value, path, depth+1)
			if _, fatal := err.(*depthError); fatal {
				return err
			}
			if err == nil {
				matches++
			}
		}
		if matches == 0 || group.exact && matches != 1 {
			return violation(path, group.name)
		}
	}
	if r.Not != nil {
		err := r.Not.validate(value, path, depth+1)
		if _, fatal := err.(*depthError); fatal {
			return err
		}
		if err == nil {
			return violation(path, "not")
		}
	}
	if r.If != nil {
		err := r.If.validate(value, path, depth+1)
		if _, fatal := err.(*depthError); fatal {
			return err
		}
		branch := r.Then
		if err != nil {
			branch = r.Else
		}
		if branch != nil {
			return branch.validate(value, path, depth+1)
		}
	}
	return nil
}

type depthError struct{}

func (*depthError) Error() string { return "JSON Schema evaluation exceeded nesting limit" }

func violation(path, keyword string) error {
	if path == "" {
		path = "/"
	}
	return fmt.Errorf("JSON Schema violation at %s (%s)", path, keyword)
}

func matchesType(value any, types []string) bool {
	var name string
	switch v := value.(type) {
	case nil:
		name = "null"
	case bool:
		name = "boolean"
	case string:
		name = "string"
	case map[string]any:
		name = "object"
	case []any:
		name = "array"
	case *big.Rat:
		return slices.Contains(types, "number") || slices.Contains(types, "integer") && v.IsInt()
	}
	return slices.Contains(types, name)
}

func matchesFormat(value, format string) bool {
	switch format {
	case "":
		return true
	case "date":
		_, err := time.Parse("2006-01-02", value)
		return err == nil
	case "date-time":
		_, err := time.Parse(time.RFC3339Nano, strings.ToUpper(value))
		return err == nil
	case "idn-email":
		address, err := mail.ParseAddress(value)
		return err == nil && address.Address == value
	case "uri", "iri-reference":
		for _, char := range value {
			if unicode.IsSpace(char) || unicode.IsControl(char) || strings.ContainsRune("<>\"\\{}|^\x60", char) ||
				format == "uri" && char > unicode.MaxASCII {
				return false
			}
		}
		parsed, err := url.Parse(value)
		return err == nil && (format == "iri-reference" || parsed.IsAbs())
	default:
		return false
	}
}

func pointerToken(token string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(token)
}

func normalizeNumbers(value any) (any, error) {
	switch v := value.(type) {
	case json.Number:
		number, ok := new(big.Rat).SetString(v.String())
		if !ok {
			return nil, fmt.Errorf("unsupported JSON number")
		}
		return number, nil
	case []any:
		for i, item := range v {
			parsed, err := normalizeNumbers(item)
			if err != nil {
				return nil, err
			}
			v[i] = parsed
		}
	case map[string]any:
		for key, item := range v {
			parsed, err := normalizeNumbers(item)
			if err != nil {
				return nil, err
			}
			v[key] = parsed
		}
	}
	return value, nil
}

// valueKey preserves object equality regardless of key order and number equality
// regardless of spelling, including JSON numbers outside float64 precision.
func valueKey(value any) string {
	var key strings.Builder
	appendValueKey(&key, value)
	return key.String()
}

func appendValueKey(key *strings.Builder, value any) {
	switch v := value.(type) {
	case *big.Rat:
		key.WriteByte('n')
		key.WriteString(v.RatString())
		key.WriteByte(';')
	case []any:
		key.WriteByte('[')
		for _, item := range v {
			appendValueKey(key, item)
		}
		key.WriteByte(']')
	case map[string]any:
		key.WriteByte('{')
		for _, name := range slices.Sorted(maps.Keys(v)) {
			key.WriteString(strconv.Quote(name))
			appendValueKey(key, v[name])
		}
		key.WriteByte('}')
	default:
		raw, _ := json.Marshal(value)
		key.Write(raw)
	}
}
