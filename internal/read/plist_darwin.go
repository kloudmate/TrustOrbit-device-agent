package read

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// plistValue is one top-level value of a property list. A dict, an array, a date or data keeps
// only its kind, as no read needs more.
type plistValue struct {
	kind string
	text string
}

// plistDict is the top-level dict of a property list.
type plistDict map[string]plistValue

// xmlPlist tells whether the bytes are an XML property list, which needs no conversion.
func xmlPlist(data []byte) bool {
	head := bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), " \t\r\n")
	return bytes.HasPrefix(head, []byte("<?xml")) || bytes.HasPrefix(head, []byte("<!DOCTYPE plist")) || bytes.HasPrefix(head, []byte("<plist"))
}

// parsePlist reads the top-level dict of an XML property list.
func parsePlist(data []byte) (plistDict, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	depth := 0
	dict := plistDict{}
	var key string
	haveKey := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("property list has no dict")
		}
		if err != nil {
			return nil, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			if end, ok := tok.(xml.EndElement); ok && end.Name.Local == "dict" && depth == 2 {
				return dict, nil
			}
			continue
		}
		switch {
		case depth == 0 && start.Name.Local == "plist", depth == 1 && start.Name.Local == "dict":
			depth++
		case depth < 2:
			return nil, fmt.Errorf("property list starts with %s", start.Name.Local)
		case start.Name.Local == "key":
			if haveKey {
				return nil, errors.New("property list key without a value")
			}
			if err := dec.DecodeElement(&key, &start); err != nil {
				return nil, err
			}
			haveKey = true
		default:
			if !haveKey {
				return nil, errors.New("property list value without a key")
			}
			value, err := plistValueOf(dec, start)
			if err != nil {
				return nil, err
			}
			dict[key] = value
			haveKey = false
		}
	}
}

func plistValueOf(dec *xml.Decoder, start xml.StartElement) (plistValue, error) {
	kind := start.Name.Local
	switch kind {
	case "true", "false":
		return plistValue{kind: kind}, dec.Skip()
	case "integer", "real", "string":
		var text string
		if err := dec.DecodeElement(&text, &start); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: kind, text: text}, nil
	default:
		return plistValue{kind: kind}, dec.Skip()
	}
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
