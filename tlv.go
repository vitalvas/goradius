package goradius

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// tlvChildHeaderLength is the length of a TLV sub-attribute header (child type + child length).
const tlvChildHeaderLength = 2

// maxTLVChildValueLength is the maximum length of a single TLV sub-attribute value.
// The child length byte covers the header plus the value, so the value is bounded by 255-2.
const maxTLVChildValueLength = 253

// EncodeTLV encodes a map of child values into a TLV byte stream per the RADIUS TLV
// format (RFC 6929 Section 2.3). Each child is encoded as child_type(1) +
// child_length(1) + child_value(variable), where child_length covers the 2-byte header
// plus the value. Children are emitted in ascending child-ID order so output is stable.
//
// The parent attribute supplies the child definitions. Keys in values must match child
// attribute names, or be a decimal TLV-Type with []byte values for a sub-TLV the
// dictionary does not define (the form DecodeTLV returns); anything else, or an
// oversized value, is an error. An empty child value, at any depth, is omitted. A
// TLV with mandatory sub-TLVs (RFC 8045, RFC 8658) missing one is an error.
func EncodeTLV(parent *AttributeDefinition, values map[string]any) ([]byte, error) {
	if parent == nil {
		return nil, fmt.Errorf("nil parent attribute")
	}

	type encodedChild struct {
		id    uint32
		value []byte
	}

	encoded := make([]encodedChild, 0, len(values))
	for name, raw := range values {
		id, childValues, err := encodeTLVEntry(parent, name, raw)
		if err != nil {
			return nil, err
		}
		for _, childValue := range childValues {
			// RFC 6929 Section 2.3: TLV-Length is 3-255, so an empty value
			// (including a container left with no children) is omitted
			if len(childValue) == 0 {
				continue
			}
			encoded = append(encoded, encodedChild{id: id, value: childValue})
		}
	}

	// Stable sort by child ID keeps Array elements in slice order.
	slices.SortStableFunc(encoded, func(a, b encodedChild) int { return cmp.Compare(a.id, b.id) })

	total := 0
	for _, e := range encoded {
		total += tlvChildHeaderLength + len(e.value)
	}

	out := make([]byte, 0, total)
	for _, e := range encoded {
		out = append(out, byte(e.id), byte(tlvChildHeaderLength+len(e.value)))
		out = append(out, e.value...)
	}

	if rule := tlvRules[parent.Name]; rule != nil && len(out) > 0 {
		sent, err := DecodeTLV(parent, out)
		if err != nil {
			return nil, err
		}
		if err := rule(sent); err != nil {
			return nil, fmt.Errorf("TLV %q: %w", parent.Name, err)
		}
	}

	return out, nil
}

// encodeTLVEntry encodes one key of an EncodeTLV map into its TLV-Type and the
// values of its instances: one per Array element, otherwise one.
func encodeTLVEntry(parent *AttributeDefinition, name string, raw any) (uint32, [][]byte, error) {
	child, ok := parent.LookupChildByName(name)
	if !ok {
		return encodeUnknownTLVChild(parent, name, raw)
	}

	// RFC 6929 Section 2.3 bounds TLV-Type to one octet (and reserves 254-255)
	if child.ID > 253 {
		return 0, nil, fmt.Errorf("TLV child %q ID %d exceeds the one-octet TLV-Type range", name, child.ID)
	}

	elems := []any{raw}
	if list, isList := raw.([]any); isList && child.Array {
		elems = list
	}
	out := make([][]byte, 0, len(elems))
	for _, elem := range elems {
		childValue, err := encodeTLVChildValue(child, elem)
		if err != nil {
			return 0, nil, err
		}
		out = append(out, childValue)
	}
	return child.ID, out, nil
}

// encodeUnknownTLVChild encodes a sub-TLV the dictionary does not define, keyed
// by its decimal TLV-Type with a []byte value, or a []any of them for several
// instances, as DecodeTLV returns it.
func encodeUnknownTLVChild(parent *AttributeDefinition, name string, raw any) (uint32, [][]byte, error) {
	id, err := strconv.ParseUint(name, 10, 32)
	if err != nil {
		return 0, nil, fmt.Errorf("unknown TLV child %q for attribute %q", name, parent.Name)
	}
	if id > 253 {
		return 0, nil, fmt.Errorf("TLV child %q ID %d exceeds the one-octet TLV-Type range", name, id)
	}

	elems := []any{raw}
	if list, isList := raw.([]any); isList {
		elems = list
	}
	out := make([][]byte, 0, len(elems))
	for _, elem := range elems {
		value, ok := elem.([]byte)
		if !ok {
			return 0, nil, fmt.Errorf("unknown TLV child %q for attribute %q requires []byte", name, parent.Name)
		}
		if len(value) > maxTLVChildValueLength {
			return 0, nil, fmt.Errorf("TLV child %q value length %d exceeds maximum %d bytes", name, len(value), maxTLVChildValueLength)
		}
		out = append(out, value)
	}
	return uint32(id), out, nil
}

// requireTLVChildren returns a rule that every name is present.
func requireTLVChildren(names ...string) func(map[string]any) error {
	return func(children map[string]any) error {
		for _, name := range names {
			if _, ok := children[name]; !ok {
				return fmt.Errorf("missing required child %q", name)
			}
		}
		return nil
	}
}

// requireOneTLVChild returns a rule that at least one of names is present.
func requireOneTLVChild(names ...string) func(map[string]any) error {
	return func(children map[string]any) error {
		for _, name := range names {
			if _, ok := children[name]; ok {
				return nil
			}
		}
		quoted := make([]string, len(names))
		for i, name := range names {
			quoted[i] = strconv.Quote(name)
		}
		return fmt.Errorf("requires one of %s", strings.Join(quoted, ", "))
	}
}

// allTLVRules returns a rule that applies rules in order and fails on the first error.
func allTLVRules(rules ...func(map[string]any) error) func(map[string]any) error {
	return func(children map[string]any) error {
		for _, rule := range rules {
			if err := rule(children); err != nil {
				return err
			}
		}
		return nil
	}
}

// DecodeTLV decodes a TLV byte stream into a map keyed by child attribute name.
// Each known child is decoded to its native Go type via DecodeValue. Sub-attributes
// whose child ID is not defined on the parent are preserved as raw []byte keyed by
// their decimal child ID (for example "255"), or a []any of []byte when the ID
// repeats, so no data is silently dropped and EncodeTLV can write them back.
// A truncated sub-attribute (length byte pointing past the end) is an error.
func DecodeTLV(parent *AttributeDefinition, data []byte) (map[string]any, error) {
	if parent == nil {
		return nil, fmt.Errorf("nil parent attribute")
	}

	result := make(map[string]any)
	offset := 0
	for offset < len(data) {
		if offset+tlvChildHeaderLength > len(data) {
			return nil, fmt.Errorf("truncated TLV sub-attribute header at offset %d", offset)
		}

		childID := uint32(data[offset])
		childLen := int(data[offset+1])

		// RFC 6929 Section 2.3: TLV-Length must be 3-255, so a header-only
		// (empty value) sub-attribute is invalid
		if childLen < tlvChildHeaderLength+1 {
			return nil, fmt.Errorf("invalid TLV sub-attribute length %d at offset %d", childLen, offset)
		}

		if offset+childLen > len(data) {
			return nil, fmt.Errorf("TLV sub-attribute at offset %d extends beyond data (length %d, remaining %d)", offset, childLen, len(data)-offset)
		}

		childValue := data[offset+tlvChildHeaderLength : offset+childLen]

		if child, ok := parent.LookupChildByID(childID); ok {
			var decoded any
			var err error
			if child.DataType == DataTypeTLV {
				decoded, err = DecodeTLV(child, childValue)
			} else {
				decoded, err = DecodeValue(childValue, child.DataType)
			}
			if err != nil {
				return nil, fmt.Errorf("failed to decode TLV child %q: %w", child.Name, err)
			}
			if child.Array {
				list, _ := result[child.Name].([]any)
				list = append(list, decoded)
				decoded = list
			}
			result[child.Name] = decoded
		} else {
			raw := make([]byte, len(childValue))
			copy(raw, childValue)
			key := strconv.FormatUint(uint64(childID), 10)
			switch prev := result[key].(type) {
			case nil:
				result[key] = raw
			case []byte:
				result[key] = []any{prev, raw}
			case []any:
				result[key] = append(prev, raw)
			}
		}

		offset += childLen
	}

	return result, nil
}

// encodeTLVChildValue encodes one child value and enforces the RFC 6929 length bounds.
func encodeTLVChildValue(child *AttributeDefinition, raw any) ([]byte, error) {
	var childValue []byte
	var err error
	if child.DataType == DataTypeTLV {
		nested, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("TLV child %q requires map[string]any, got %T", child.Name, raw)
		}
		childValue, err = EncodeTLV(child, nested)
	} else {
		childValue, err = EncodeValue(processEnumeratedValueFor(raw, child), child.DataType)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to encode TLV child %q: %w", child.Name, err)
	}

	if len(childValue) > maxTLVChildValueLength {
		return nil, fmt.Errorf("TLV child %q value length %d exceeds maximum %d bytes", child.Name, len(childValue), maxTLVChildValueLength)
	}

	return childValue, nil
}

// processEnumeratedValueFor converts a string enumerated value to its integer code
// using the child's Values map. It mirrors Packet.processEnumeratedValue but is a free
// function so it can be reused by the TLV/struct encoders.
func processEnumeratedValueFor(value any, attrDef *AttributeDefinition) any {
	if len(attrDef.Values) == 0 {
		return value
	}
	if strValue, ok := value.(string); ok {
		if enumValue, exists := attrDef.Values[strValue]; exists {
			return enumValue
		}
	}
	return value
}
