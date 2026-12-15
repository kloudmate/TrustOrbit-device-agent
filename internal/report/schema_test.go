package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"sort"
)

// validate checks a JSON value against the keywords that schema/report-v1.json uses. An unknown
// keyword fails, so a schema change cannot pass with a keyword that this check skips.
func validate(schema map[string]any, value any) error {
	for keyword, rule := range schema {
		if err := validateKeyword(schema, keyword, rule, value); err != nil {
			return err
		}
	}
	return nil
}

func validateKeyword(schema map[string]any, keyword string, rule any, value any) error {
	switch keyword {
	case "$schema", "format", "then", "else":
		return nil
	case "type":
		return validateType(rule, value)
	case "const":
		if !reflect.DeepEqual(rule, value) {
			return fmt.Errorf("%v is not the constant %v", value, rule)
		}
	case "enum":
		for _, allowed := range rule.([]any) {
			if reflect.DeepEqual(allowed, value) {
				return nil
			}
		}
		return fmt.Errorf("%v is not in the enum %v", value, rule)
	case "properties":
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		for name, sub := range rule.(map[string]any) {
			if field, present := object[name]; present {
				if err := validate(sub.(map[string]any), field); err != nil {
					return fmt.Errorf("%s: %w", name, err)
				}
			}
		}
	case "required":
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		for _, name := range rule.([]any) {
			if _, present := object[name.(string)]; !present {
				return fmt.Errorf("required field %s is missing", name)
			}
		}
	case "additionalProperties":
		object, ok := value.(map[string]any)
		if !ok || rule != false {
			return nil
		}
		known, _ := schema["properties"].(map[string]any)
		for name := range object {
			if _, listed := known[name]; !listed {
				return fmt.Errorf("field %s is not on the published list", name)
			}
		}
	case "anyOf":
		for _, sub := range rule.([]any) {
			if validate(sub.(map[string]any), value) == nil {
				return nil
			}
		}
		return fmt.Errorf("%v matches no branch of anyOf", value)
	case "allOf":
		for _, sub := range rule.([]any) {
			if err := validate(sub.(map[string]any), value); err != nil {
				return err
			}
		}
	case "if":
		branch := "else"
		if validate(rule.(map[string]any), value) == nil {
			branch = "then"
		}
		if sub, ok := schema[branch].(map[string]any); ok {
			return validate(sub, value)
		}
	case "not":
		if validate(rule.(map[string]any), value) == nil {
			return fmt.Errorf("%v matches a schema it must not match", value)
		}
	case "contains":
		for _, item := range asArray(value) {
			if validate(rule.(map[string]any), item) == nil {
				return nil
			}
		}
		if _, ok := value.([]any); ok {
			return fmt.Errorf("%v contains no matching item", value)
		}
	case "items":
		for _, item := range asArray(value) {
			if err := validate(rule.(map[string]any), item); err != nil {
				return err
			}
		}
	case "uniqueItems":
		items := asArray(value)
		for i := range items {
			for j := i + 1; j < len(items); j++ {
				if reflect.DeepEqual(items[i], items[j]) {
					return fmt.Errorf("%v holds a duplicate", value)
				}
			}
		}
	case "maxItems":
		if items, ok := value.([]any); ok && float64(len(items)) > rule.(float64) {
			return fmt.Errorf("%v holds more than %v items", value, rule)
		}
	case "minLength", "maxLength":
		text, ok := value.(string)
		if !ok {
			return nil
		}
		n := float64(len([]rune(text)))
		if (keyword == "minLength" && n < rule.(float64)) || (keyword == "maxLength" && n > rule.(float64)) {
			return fmt.Errorf("%q breaks %s %v", text, keyword, rule)
		}
	case "pattern":
		text, ok := value.(string)
		if ok && !regexp.MustCompile(rule.(string)).MatchString(text) {
			return fmt.Errorf("%q does not match its pattern", text)
		}
	case "minimum", "maximum":
		n, ok := value.(float64)
		if ok && ((keyword == "minimum" && n < rule.(float64)) || (keyword == "maximum" && n > rule.(float64))) {
			return fmt.Errorf("%v breaks %s %v", n, keyword, rule)
		}
	default:
		return fmt.Errorf("the check does not know the keyword %s", keyword)
	}
	return nil
}

func validateType(rule any, value any) error {
	names, ok := rule.([]any)
	if !ok {
		names = []any{rule}
	}
	for _, name := range names {
		if hasType(name.(string), value) {
			return nil
		}
	}
	return fmt.Errorf("%v is not of type %v", value, rule)
}

func hasType(name string, value any) bool {
	switch v := value.(type) {
	case nil:
		return name == "null"
	case bool:
		return name == "boolean"
	case string:
		return name == "string"
	case float64:
		return name == "number" || (name == "integer" && v == math.Trunc(v))
	case []any:
		return name == "array"
	case map[string]any:
		return name == "object"
	}
	return false
}

func asArray(value any) []any {
	items, _ := value.([]any)
	return items
}

func loadSchema() (map[string]any, []byte, error) {
	text, err := os.ReadFile("../../schema/report-v1.json")
	if err != nil {
		return nil, nil, err
	}
	var schema map[string]any
	if err := json.Unmarshal(text, &schema); err != nil {
		return nil, nil, err
	}
	return schema, text, nil
}

func asJSONValue(v any) (any, error) {
	text, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(text))
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
