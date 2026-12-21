package read

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// plistValue is one value of a property list. A date or data keeps only its kind, as no read
// needs more.
type plistValue struct {
	kind  string
	text  string
	dict  plistDict
	array []plistValue
}

// plistDict is a dict of a property list.
type plistDict map[string]plistValue

// maxPlistDepth bounds the nesting of dicts and arrays that a parse keeps. A deeper one keeps
// only its kind, so an untrusted list cannot make the parse recurse without end.
const maxPlistDepth = 8

// xmlPlist tells whether the bytes are an XML property list, which needs no conversion.
func xmlPlist(data []byte) bool {
	head := bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), " \t\r\n")
	return bytes.HasPrefix(head, []byte("<?xml")) || bytes.HasPrefix(head, []byte("<!DOCTYPE plist")) || bytes.HasPrefix(head, []byte("<plist"))
}

// parsePlist reads the top-level dict of an XML property list.
func parsePlist(data []byte) (plistDict, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	for _, want := range []string{"plist", "dict"} {
		var start xml.StartElement
		for start.Name.Local == "" {
			tok, err := dec.Token()
			if errors.Is(err, io.EOF) {
				return nil, errors.New("property list has no dict")
			}
			if err != nil {
				return nil, err
			}
			if s, ok := tok.(xml.StartElement); ok {
				start = s
			}
		}
		if start.Name.Local != want {
			return nil, fmt.Errorf("property list starts with %s", start.Name.Local)
		}
	}
	return parseDict(dec, 1)
}

// parseDict reads the keys and values of a dict up to its end. depth counts the dict itself.
func parseDict(dec *xml.Decoder, depth int) (plistDict, error) {
	dict := plistDict{}
	var key string
	haveKey := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if haveKey {
				return nil, errors.New("property list key without a value")
			}
			return dict, nil
		case xml.StartElement:
			switch {
			case t.Name.Local == "key":
				if haveKey {
					return nil, errors.New("property list key without a value")
				}
				if err := dec.DecodeElement(&key, &t); err != nil {
					return nil, err
				}
				haveKey = true
			case !haveKey:
				return nil, errors.New("property list value without a key")
			default:
				value, err := plistValueOf(dec, t, depth)
				if err != nil {
					return nil, err
				}
				dict[key] = value
				haveKey = false
			}
		}
	}
}

// plistValueOf reads one value. depth counts the dicts and arrays that hold it.
func plistValueOf(dec *xml.Decoder, start xml.StartElement, depth int) (plistValue, error) {
	kind := start.Name.Local
	switch {
	case kind == "integer", kind == "real", kind == "string":
		var text string
		if err := dec.DecodeElement(&text, &start); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: kind, text: text}, nil
	case kind == "dict" && depth < maxPlistDepth:
		dict, err := parseDict(dec, depth+1)
		return plistValue{kind: kind, dict: dict}, err
	case kind == "array" && depth < maxPlistDepth:
		value := plistValue{kind: kind}
		for {
			tok, err := dec.Token()
			if err != nil {
				return plistValue{}, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return value, nil
			case xml.StartElement:
				item, err := plistValueOf(dec, t, depth+1)
				if err != nil {
					return plistValue{}, err
				}
				value.array = append(value.array, item)
			}
		}
	}
	return plistValue{kind: kind}, dec.Skip()
}

var errPlistType = errors.New("property list value of another type")

// number gives an integer or a real value. It gives false when the dict does not hold the key.
func (d plistDict) number(key string) (float64, bool, error) {
	v, ok := d[key]
	if !ok {
		return 0, false, nil
	}
	if v.kind != "integer" && v.kind != "real" {
		return 0, true, fmt.Errorf("%s: %w", key, errPlistType)
	}
	n, err := strconv.ParseFloat(v.text, 64)
	if err != nil {
		return 0, true, fmt.Errorf("%s: %w", key, err)
	}
	return n, true, nil
}

// boolean gives a boolean value. The integers 0 and 1 count, as macOS writes either.
func (d plistDict) boolean(key string) (bool, bool, error) {
	v, ok := d[key]
	if !ok {
		return false, false, nil
	}
	switch v.kind {
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	case "integer":
		switch v.text {
		case "0":
			return false, true, nil
		case "1":
			return true, true, nil
		}
	}
	return false, true, fmt.Errorf("%s: %w", key, errPlistType)
}

func (d plistDict) text(key string) (string, bool) {
	v, ok := d[key]
	if !ok || v.kind != "string" {
		return "", false
	}
	return v.text, true
}

// dict gives a dict value. It gives false when the dict does not hold the key as a dict, or holds
// one past the depth bound.
func (d plistDict) dict(key string) (plistDict, bool) {
	v, ok := d[key]
	return v.dict, ok && v.kind == "dict" && v.dict != nil
}

// array gives an array value. It gives false when the dict does not hold the key as an array. An
// array past the depth bound reads as empty.
func (d plistDict) array(key string) ([]plistValue, bool) {
	v, ok := d[key]
	return v.array, ok && v.kind == "array"
}
