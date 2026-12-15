package goradius

import (
	"encoding/binary"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewEVSAttribute(t *testing.T) {
	t.Run("builds EVS wire format", func(t *testing.T) {
		attr, err := NewEVSAttribute(241, 9, 1, []byte("x"))
		require.NoError(t, err)
		assert.Equal(t, uint8(241), attr.Type)
		// ext-type(26) + vendor-id(4=9) + vendor-type(1) + value("x")
		assert.Equal(t, []byte{EVSExtendedType, 0, 0, 0, 9, 1, 'x'}, attr.Value)
	})

	t.Run("rejects long extended base type", func(t *testing.T) {
		_, err := NewEVSAttribute(245, 9, 1, []byte("x"))
		require.Error(t, err)
	})
}

func TestParseEVSRejectsNilAttribute(t *testing.T) {
	vendorID, vendorType, value, err := ParseEVS(nil)
	require.Error(t, err)
	assert.Zero(t, vendorID)
	assert.Zero(t, vendorType)
	assert.Nil(t, value)
}

func TestEVSEmptyValue(t *testing.T) {
	// RFC 6929 Section 2.4: the EVS-Value field is one or more octets.
	_, err := NewEVSAttribute(241, 9, 1, nil)
	require.Error(t, err)

	vendorID, vendorType, value, parseErr := ParseEVS(&Attribute{
		Type:  241,
		Value: []byte{EVSExtendedType, 0, 0, 0, 9, 1},
	})
	require.Error(t, parseErr)
	assert.Zero(t, vendorID)
	assert.Zero(t, vendorType)
	assert.Nil(t, value)
}

func TestParseEVS(t *testing.T) {
	t.Run("round trip", func(t *testing.T) {
		attr, err := NewEVSAttribute(242, 311, 7, []byte("data"))
		require.NoError(t, err)

		vendorID, vendorType, value, err := ParseEVS(attr)
		require.NoError(t, err)
		assert.Equal(t, uint32(311), vendorID)
		assert.Equal(t, uint8(7), vendorType)
		assert.Equal(t, []byte("data"), value)
	})

	t.Run("rejects non-EVS extended attribute", func(t *testing.T) {
		attr, err := NewExtendedAttribute(241, 5, []byte("not-evs"))
		require.NoError(t, err)
		_, _, _, err = ParseEVS(attr)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not EVS")
	})

	t.Run("rejects short payload", func(t *testing.T) {
		attr, err := NewExtendedAttribute(241, EVSExtendedType, []byte{0, 0})
		require.NoError(t, err)
		_, _, _, err = ParseEVS(attr)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "too short")
	})
}

func evsDict(t *testing.T) *Dictionary {
	t.Helper()
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		// Scalar (octets) EVS: base 241, ext type 26, vendor 9 / vendor-type 1.
		{
			ID:         extID(241, EVSExtendedType),
			Name:       "evs-raw",
			DataType:   DataTypeEVS,
			Extended:   true,
			VendorID:   9,
			VendorType: 1,
		},
	}))
	// An EVS carrying a TLV on base 242, vendor 9 / vendor-type 2.
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{
			ID:         extID(242, EVSExtendedType),
			Name:       "evs-tlv",
			DataType:   DataTypeEVS,
			Extended:   true,
			VendorID:   9,
			VendorType: 2,
			Children: []*AttributeDefinition{
				{ID: 1, Name: "evs-tlv-name", DataType: DataTypeString},
				{ID: 2, Name: "evs-tlv-count", DataType: DataTypeInteger},
			},
		},
	}))
	return dict
}

func TestPacketEVSRoundTrip(t *testing.T) {
	dict := evsDict(t)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("evs-raw", []byte{0xDE, 0xAD, 0xBE, 0xEF}))
	require.Len(t, pkt.Attributes, 1)
	assert.Equal(t, uint8(241), pkt.Attributes[0].Type)

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("evs-raw")
	require.Len(t, vals, 1)
	assert.True(t, vals[0].IsVSA)
	assert.Equal(t, uint32(9), vals[0].VendorID)
	assert.Equal(t, uint32(1), vals[0].VendorType)
	assert.Equal(t, []byte{0xDE, 0xAD, 0xBE, 0xEF}, vals[0].Value)
}

// TestPacketEVSSeveralVendorsOnOneBaseType covers RFC 6929 Section 4: EVS
// attributes of different vendors share 241.26 and are told apart by the
// Vendor-Id and Vendor-Type on the wire.
func TestPacketEVSSeveralVendorsOnOneBaseType(t *testing.T) {
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		evsDef("evs-vendor-a", 9, 1),
		evsDef("evs-vendor-b", 311, 1),
		evsDef("evs-vendor-a-two", 9, 2),
	}))

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("evs-vendor-a", []byte{0xAA}))
	require.NoError(t, pkt.AddAttributeByName("evs-vendor-b", []byte{0xBB}))
	require.NoError(t, pkt.AddAttributeByName("evs-vendor-a-two", []byte{0xCC}))
	require.Len(t, pkt.Attributes, 3)
	assert.Equal(t, &Attribute{Type: 241, Length: 9, Value: []byte{EVSExtendedType, 0, 0, 0, 9, 1, 0xAA}}, pkt.Attributes[0])
	assert.Equal(t, &Attribute{Type: 241, Length: 9, Value: []byte{EVSExtendedType, 0, 0, 0x01, 0x37, 1, 0xBB}}, pkt.Attributes[1])
	assert.Equal(t, &Attribute{Type: 241, Length: 9, Value: []byte{EVSExtendedType, 0, 0, 0, 9, 2, 0xCC}}, pkt.Attributes[2])

	// Vendor 9 / vendor-type 3 has no definition and must not resolve to any EVS name.
	unregistered, err := NewEVSAttribute(241, 9, 3, []byte{0xDD})
	require.NoError(t, err)
	pkt.AddAttribute(unregistered)
	require.Len(t, pkt.Attributes, 4)
	assert.Equal(t, []byte{EVSExtendedType, 0, 0, 0, 9, 3, 0xDD}, pkt.Attributes[3].Value)

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	assert.Equal(t, []string{"evs-vendor-a", "evs-vendor-b", "evs-vendor-a-two"}, decoded.ListAttributes())
	assert.Nil(t, decoded.extendedDefFor(decoded.Attributes[3]))

	for _, tc := range []struct {
		name       string
		vendorID   uint32
		vendorType uint32
		value      []byte
	}{
		{"evs-vendor-a", 9, 1, []byte{0xAA}},
		{"evs-vendor-b", 311, 1, []byte{0xBB}},
		{"evs-vendor-a-two", 9, 2, []byte{0xCC}},
	} {
		vals := decoded.GetAttribute(tc.name)
		require.Len(t, vals, 1, tc.name)
		assert.Equal(t, tc.name, vals[0].Name)
		assert.Equal(t, tc.vendorID, vals[0].VendorID)
		assert.Equal(t, tc.vendorType, vals[0].VendorType)
		assert.Equal(t, tc.value, vals[0].Value)
	}

	assert.Equal(t, 1, decoded.RemoveAttributeByName("evs-vendor-b"))
	require.Len(t, decoded.Attributes, 3)
	assert.Equal(t, []byte{EVSExtendedType, 0, 0, 0, 9, 1, 0xAA}, decoded.Attributes[0].Value)
	assert.Equal(t, []byte{EVSExtendedType, 0, 0, 0, 9, 2, 0xCC}, decoded.Attributes[1].Value)
	assert.Equal(t, []byte{EVSExtendedType, 0, 0, 0, 9, 3, 0xDD}, decoded.Attributes[2].Value)
}

func TestPacketEVSWithTLVChild(t *testing.T) {
	dict := evsDict(t)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 2, dict)
	require.NoError(t, pkt.AddAttributeByName("evs-tlv", map[string]any{
		"evs-tlv-name":  "svc",
		"evs-tlv-count": uint32(3),
	}))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("evs-tlv")
	require.Len(t, vals, 1)
	assert.Equal(t, uint32(9), vals[0].VendorID)
	assert.Equal(t, uint32(2), vals[0].VendorType)

	children, err := vals[0].Children()
	require.NoError(t, err)
	assert.Equal(t, "svc", children["evs-tlv-name"])
	assert.Equal(t, uint32(3), children["evs-tlv-count"])
}

func TestPacketEVSTypeErrors(t *testing.T) {
	dict := evsDict(t)

	t.Run("raw EVS requires bytes", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.AddAttributeByName("evs-raw", "not-bytes")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires a []byte")
	})

	t.Run("tlv EVS requires map or raw bytes", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.AddAttributeByName("evs-tlv", "not-a-map")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires a map")
	})

	t.Run("tlv EVS takes its raw bytes as is", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("evs-tlv", []byte{1, 5, 's', 'v', 'c'}))
		require.Len(t, pkt.Attributes, 1)
		_, _, value, err := ParseEVS(pkt.Attributes[0])
		require.NoError(t, err)
		assert.Equal(t, []byte{1, 5, 's', 'v', 'c'}, value)
	})
}

func BenchmarkNewEVSAttribute(b *testing.B) {
	value := []byte("evs-value")
	b.ReportAllocs()
	for b.Loop() {
		_, _ = NewEVSAttribute(241, 9, 1, value)
	}
}

func BenchmarkParseEVS(b *testing.B) {
	attr, err := NewEVSAttribute(241, 9, 1, []byte("evs-value"))
	require.NoError(b, err)
	b.ReportAllocs()
	for b.Loop() {
		_, _, _, _ = ParseEVS(attr)
	}
}

// FuzzParseEVS ensures parsing an EVS attribute from arbitrary bytes never panics, and
// that NewEVSAttribute -> ParseEVS round-trips for arbitrary vendor data.
func FuzzParseEVS(f *testing.F) {
	f.Add(uint32(9), uint8(1), []byte("data"))
	f.Add(uint32(0), uint8(0), []byte{})
	f.Add(uint32(4294967295), uint8(255), []byte{0xDE, 0xAD, 0xBE, 0xEF})

	f.Fuzz(func(t *testing.T, vendorID uint32, vendorType uint8, value []byte) {
		attr, err := NewEVSAttribute(241, vendorID, vendorType, value)
		if err != nil {
			return // value too large for a single attribute — rejected cleanly
		}

		gotVendorID, gotVendorType, gotValue, err := ParseEVS(attr)
		require.NoError(t, err)
		assert.Equal(t, vendorID, gotVendorID)
		assert.Equal(t, vendorType, gotVendorType)
		if len(value) == 0 {
			assert.Empty(t, gotValue)
			return
		}
		assert.Equal(t, value, gotValue)
	})
}

// FuzzParseEVSRaw ensures ParseEVS tolerates arbitrary raw attribute payloads without panicking.
func FuzzParseEVSRaw(f *testing.F) {
	f.Add([]byte{EVSExtendedType, 0, 0, 0, 9, 1, 'x'})
	f.Add([]byte{EVSExtendedType, 0, 0})
	f.Add([]byte{5, 0, 0, 0, 9, 1})
	f.Add([]byte{})

	f.Fuzz(func(_ *testing.T, payload []byte) {
		attr := &Attribute{Type: 241, Value: payload}
		_, _, _, _ = ParseEVS(attr) // must not panic
	})
}

func longEVSValue(n int) []byte {
	value := make([]byte, n)
	for i := range value {
		value[i] = byte(i)
	}
	return value
}

func longEVSDict(t testing.TB, baseType uint8, vendorID uint32, vendorType uint8) *Dictionary {
	t.Helper()
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{{
		ID:         extID(baseType, EVSExtendedType),
		Name:       "long-evs",
		DataType:   DataTypeEVS,
		Extended:   true,
		VendorID:   vendorID,
		VendorType: vendorType,
	}}))
	return dict
}

func TestNewLongEVSAttributes(t *testing.T) {
	t.Run("rejects base types other than 245 and 246", func(t *testing.T) {
		for _, baseType := range []uint8{1, 26, 241, 244, 247} {
			attrs, err := NewLongEVSAttributes(baseType, 9, 1, []byte("x"))
			require.Error(t, err, "base type %d", baseType)
			assert.Nil(t, attrs)
		}
	})

	t.Run("rejects empty value", func(t *testing.T) {
		// RFC 6929 Section 2.4: the EVS-Value field is one or more octets.
		attrs, err := NewLongEVSAttributes(245, 9, 1, nil)
		require.Error(t, err)
		assert.Nil(t, attrs)
	})

	t.Run("fragments with the RFC 6929 Section 9.2 layout", func(t *testing.T) {
		value := longEVSValue(600)
		attrs, err := NewLongEVSAttributes(245, 9, 1, value)
		require.NoError(t, err)
		require.Len(t, attrs, 3)

		first := append([]byte{EVSExtendedType, LongExtendedMoreBit, 0, 0, 0, 9, 1}, value[:246]...)
		second := append([]byte{EVSExtendedType, LongExtendedMoreBit}, value[246:497]...)
		last := append([]byte{EVSExtendedType, 0}, value[497:]...)
		assert.Equal(t, &Attribute{Type: 245, Length: 255, Value: first}, attrs[0])
		assert.Equal(t, &Attribute{Type: 245, Length: 255, Value: second}, attrs[1])
		assert.Equal(t, &Attribute{Type: 245, Length: 107, Value: last}, attrs[2])
	})

	t.Run("single fragment", func(t *testing.T) {
		attrs, err := NewLongEVSAttributes(246, 311, 7, []byte("data"))
		require.NoError(t, err)
		assert.Equal(t, []*Attribute{{
			Type:   246,
			Length: 13,
			Value:  []byte{EVSExtendedType, 0, 0, 0, 0x01, 0x37, 7, 'd', 'a', 't', 'a'},
		}}, attrs)
	})
}

func TestPacketLongEVSRoundTrip(t *testing.T) {
	dict := longEVSDict(t, 245, 9, 1)
	value := longEVSValue(600)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("long-evs", value))
	require.Len(t, pkt.Attributes, 3)
	assert.Equal(t, []byte{EVSExtendedType, LongExtendedMoreBit, 0, 0, 0, 9, 1}, pkt.Attributes[0].Value[:7])
	assert.Equal(t, []uint8{255, 255, 107}, []uint8{pkt.Attributes[0].Length, pkt.Attributes[1].Length, pkt.Attributes[2].Length})
	assert.Equal(t, value[:246], pkt.Attributes[0].Value[7:])
	assert.Equal(t, append([]byte{EVSExtendedType, LongExtendedMoreBit}, value[246:497]...), pkt.Attributes[1].Value)
	assert.Equal(t, append([]byte{EVSExtendedType, 0}, value[497:]...), pkt.Attributes[2].Value)

	// Vendor 9 / vendor-type 3 has no definition and must not resolve to long-evs.
	unregistered, err := NewLongEVSAttributes(245, 9, 3, []byte{0xDD})
	require.NoError(t, err)
	pkt.AddAttribute(unregistered[0])

	raw, err := pkt.Encode()
	require.NoError(t, err)
	require.Len(t, raw, PacketHeaderLength+255+255+107+10)
	assert.Equal(t, []byte{0xf5, 0xff, 0x1a, 0x80, 0, 0, 0, 9, 1}, raw[PacketHeaderLength:PacketHeaderLength+9])
	assert.Equal(t, []byte{0xf5, 0xff, 0x1a, 0x80}, raw[PacketHeaderLength+255:PacketHeaderLength+259])
	assert.Equal(t, []byte{0xf5, 107, 0x1a, 0x00}, raw[PacketHeaderLength+510:PacketHeaderLength+514])

	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("long-evs")
	require.Len(t, vals, 1)
	assert.Equal(t, "long-evs", vals[0].Name)
	assert.True(t, vals[0].IsVSA)
	assert.Equal(t, uint32(9), vals[0].VendorID)
	assert.Equal(t, uint32(1), vals[0].VendorType)
	assert.Equal(t, value, vals[0].Value)

	assert.Equal(t, []string{"long-evs"}, decoded.ListAttributes())
	assert.Nil(t, decoded.extendedDefFor(decoded.Attributes[3]))
	registered := dict.evsByKey[evsKey{extID(245, EVSExtendedType), 9, 1}]
	for i := range 3 {
		assert.Same(t, registered, decoded.extendedDefFor(decoded.Attributes[i]), "fragment %d", i)
	}
	assert.Equal(t, []*AttributeDefinition{registered, registered, registered, nil}, decoded.extendedDefs())

	assert.Equal(t, 3, decoded.RemoveAttributeByName("long-evs"))
	require.Len(t, decoded.Attributes, 1)
	assert.Equal(t, []byte{EVSExtendedType, 0, 0, 0, 0, 9, 3, 0xDD}, decoded.Attributes[0].Value)
}

func TestPacketLongEVSSingleFragment(t *testing.T) {
	dict := longEVSDict(t, 246, 311, 7)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("long-evs", []byte("data")))
	assert.Equal(t, []*Attribute{{
		Type:   246,
		Length: 13,
		Value:  []byte{EVSExtendedType, 0, 0, 0, 0x01, 0x37, 7, 'd', 'a', 't', 'a'},
	}}, pkt.Attributes)

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("long-evs")
	require.Len(t, vals, 1)
	assert.Equal(t, uint32(311), vals[0].VendorID)
	assert.Equal(t, uint32(7), vals[0].VendorType)
	assert.Equal(t, []byte("data"), vals[0].Value)
}

// TestPacketLongEVSInterleaved covers RFC 6929 Section 2.2: an attribute of a
// different Type between fragments neither breaks the chain nor takes its definition.
func TestPacketLongEVSInterleaved(t *testing.T) {
	dict := longEVSDict(t, 245, 9, 1)
	frags, err := NewLongEVSAttributes(245, 9, 1, longEVSValue(300))
	require.NoError(t, err)
	require.Len(t, frags, 2)
	other := &Attribute{Type: 1, Length: 3, Value: []byte{'u'}}

	pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
	pkt.AddAttribute(frags[0])
	pkt.AddAttribute(other)
	pkt.AddAttribute(frags[1])

	def := dict.evsByKey[evsKey{extID(245, EVSExtendedType), 9, 1}]
	assert.Equal(t, []*AttributeDefinition{def, nil, def}, pkt.extendedDefs())
	assert.Equal(t, []*AttributeDefinition{def, nil, def}, []*AttributeDefinition{
		pkt.extendedDefFor(pkt.Attributes[0]), pkt.extendedDefFor(pkt.Attributes[1]), pkt.extendedDefFor(pkt.Attributes[2]),
	})
	vals := pkt.GetAttribute("long-evs")
	require.Len(t, vals, 1)
	assert.Equal(t, longEVSValue(300), vals[0].Value)

	assert.Equal(t, 2, pkt.RemoveAttributeByName("long-evs"))
	assert.Equal(t, []*Attribute{other}, pkt.Attributes)
}

// TestPacketLongEVSMalformed covers RFC 6929 Section 2.8: an invalid long EVS
// chain is discarded and never resolves to its definition.
func TestPacketLongEVSMalformed(t *testing.T) {
	fullFragment := func(more byte, header ...byte) *Attribute {
		value := append([]byte{EVSExtendedType, more}, header...)
		value = append(value, longEVSValue(MaxLongExtendedValueLength-len(header))...)
		return &Attribute{Type: 245, Length: 255, Value: value}
	}

	for _, tc := range []struct {
		name  string
		attrs []*Attribute
	}{
		{
			name:  "chain shorter than vendor header plus one octet",
			attrs: []*Attribute{{Type: 245, Length: 9, Value: []byte{EVSExtendedType, 0, 0, 0, 0, 9, 1}}},
		},
		{
			name: "dangling chain with More set on every fragment",
			attrs: []*Attribute{
				fullFragment(LongExtendedMoreBit, 0, 0, 0, 9, 1),
				fullFragment(LongExtendedMoreBit),
			},
		},
		{
			name:  "More set on a fragment below full size",
			attrs: []*Attribute{{Type: 245, Length: 10, Value: []byte{EVSExtendedType, LongExtendedMoreBit, 0, 0, 0, 9, 1, 'x'}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dict := longEVSDict(t, 245, 9, 1)
			pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
			for _, attr := range tc.attrs {
				pkt.AddAttribute(attr)
			}
			raw, err := pkt.Encode()
			require.NoError(t, err)
			decoded, err := Decode(raw)
			require.NoError(t, err)
			decoded.Dict = dict

			assert.NotPanics(t, func() {
				assert.Empty(t, decoded.GetAttribute("long-evs"))
				assert.NotContains(t, decoded.ListAttributes(), "long-evs")
				for _, attr := range decoded.Attributes {
					assert.Nil(t, decoded.extendedDefFor(attr))
				}
				assert.Equal(t, make([]*AttributeDefinition, len(tc.attrs)), decoded.extendedDefs())
				assert.Zero(t, decoded.RemoveAttributeByName("long-evs"))
			})
			assert.Len(t, decoded.Attributes, len(tc.attrs))
		})
	}
}

// catchAllDict is the default dictionary, which carries the RFC 6929
// extended-vendor-specific-1..6 catch-alls, plus vendor 9 / vendor-type 1
// definitions on 241.26 and 245.26.
func catchAllDict(t testing.TB) *Dictionary {
	t.Helper()
	dict, err := NewDefault()
	require.NoError(t, err)
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		evsDef("evs-vendor-a", 9, 1),
		{
			ID:         extID(245, EVSExtendedType),
			Name:       "long-evs",
			DataType:   DataTypeEVS,
			Extended:   true,
			VendorID:   9,
			VendorType: 1,
		},
	}))
	return dict
}

// TestEVSCatchAll covers the VendorID 0 catch-all: an EVS that no vendor
// definition matches resolves to extended-vendor-specific-N of its base type.
func TestEVSCatchAll(t *testing.T) {
	dict := catchAllDict(t)

	known, err := NewEVSAttribute(241, 9, 1, []byte{0xAA})
	require.NoError(t, err)
	unknown, err := NewEVSAttribute(241, 311, 7, []byte{0xBB})
	require.NoError(t, err)
	longUnknown, err := NewLongEVSAttributes(245, 311, 8, longEVSValue(300))
	require.NoError(t, err)
	require.Len(t, longUnknown, 2)
	longKnown, err := NewLongEVSAttributes(245, 9, 1, []byte{0xCC})
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	for _, attr := range []*Attribute{known, unknown, longUnknown[0], longUnknown[1], longKnown[0]} {
		pkt.AddAttribute(attr)
	}
	raw, err := pkt.Encode()
	require.NoError(t, err)
	decode := func(t *testing.T) *Packet {
		t.Helper()
		decoded, err := Decode(raw)
		require.NoError(t, err)
		decoded.Dict = dict
		return decoded
	}

	vendorA := dict.evsByKey[evsKey{extID(241, EVSExtendedType), 9, 1}]
	longEVS := dict.evsByKey[evsKey{extID(245, EVSExtendedType), 9, 1}]
	catchAll1 := dict.evsByKey[evsKey{extID(241, EVSExtendedType), 0, 0}]
	catchAll5 := dict.evsByKey[evsKey{extID(245, EVSExtendedType), 0, 0}]
	require.NotNil(t, catchAll1)
	require.NotNil(t, catchAll5)

	t.Run("listed under the vendor name or the catch-all, never both", func(t *testing.T) {
		decoded := decode(t)
		assert.Equal(t, []string{"evs-vendor-a", "extended-vendor-specific-1", "extended-vendor-specific-5", "long-evs"},
			decoded.ListAttributes())
	})

	t.Run("short, long and one-pass resolution agree", func(t *testing.T) {
		decoded := decode(t)
		want := []*AttributeDefinition{vendorA, catchAll1, catchAll5, catchAll5, longEVS}
		assert.Equal(t, want, decoded.extendedDefs())
		for i, attr := range decoded.Attributes {
			assert.Same(t, want[i], decoded.extendedDefFor(attr), "attribute %d", i)
		}
	})

	t.Run("GetAttribute by catch-all name returns only unmatched EVS", func(t *testing.T) {
		decoded := decode(t)
		for _, tc := range []struct {
			name       string
			vendorID   uint32
			vendorType uint32
			value      []byte
		}{
			{"extended-vendor-specific-1", 311, 7, []byte{0, 0, 0x01, 0x37, 7, 0xBB}},
			{"extended-vendor-specific-5", 311, 8, slices.Concat([]byte{0, 0, 0x01, 0x37, 8}, longEVSValue(300))},
			{"evs-vendor-a", 9, 1, []byte{0xAA}},
			{"long-evs", 9, 1, []byte{0xCC}},
		} {
			vals := decoded.GetAttribute(tc.name)
			require.Len(t, vals, 1, tc.name)
			assert.Equal(t, tc.name, vals[0].Name)
			assert.True(t, vals[0].IsVSA, tc.name)
			assert.Equal(t, tc.vendorID, vals[0].VendorID, tc.name)
			assert.Equal(t, tc.vendorType, vals[0].VendorType, tc.name)
			assert.Equal(t, tc.value, vals[0].Value, tc.name)
		}
		assert.Empty(t, decoded.GetAttribute("extended-vendor-specific-2"))
	})

	t.Run("RemoveAttributeByName by catch-all name removes only unmatched EVS", func(t *testing.T) {
		decoded := decode(t)
		assert.Equal(t, 1, decoded.RemoveAttributeByName("extended-vendor-specific-1"))
		assert.Equal(t, 2, decoded.RemoveAttributeByName("extended-vendor-specific-5"))
		assert.Equal(t, []*Attribute{known, longKnown[0]}, decoded.Attributes)
		assert.Equal(t, []string{"evs-vendor-a", "long-evs"}, decoded.ListAttributes())
	})
}

// TestEVSCatchAllSend covers sending through a catch-all: its value is the raw
// EVS payload, Vendor-Id and Vendor-Type first, as GetAttribute returns it.
func TestEVSCatchAllSend(t *testing.T) {
	dict := catchAllDict(t)
	payload := []byte{0, 0, 0x01, 0x37, 7, 0xBB}
	for i := range 6 {
		base := uint8(241 + i)
		name := fmt.Sprintf("extended-vendor-specific-%d", i+1)
		want := &Attribute{Type: base, Length: 9, Value: []byte{EVSExtendedType, 0, 0, 0x01, 0x37, 7, 0xBB}}
		if IsLongExtendedBaseType(base) {
			want = &Attribute{Type: base, Length: 10, Value: []byte{EVSExtendedType, 0, 0, 0, 0x01, 0x37, 7, 0xBB}}
		}
		t.Run(name, func(t *testing.T) {
			pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
			require.NoError(t, pkt.AddAttributeByName(name, payload))
			assert.Equal(t, []*Attribute{want}, pkt.Attributes)

			vals := pkt.GetAttribute(name)
			require.Len(t, vals, 1)
			assert.Equal(t, payload, vals[0].Value)
			assert.Equal(t, uint32(311), vals[0].VendorID)
			assert.Equal(t, uint32(7), vals[0].VendorType)
		})
		t.Run(fmt.Sprintf("%s without vendor header", name), func(t *testing.T) {
			wantErr := fmt.Sprintf("EVS attribute %q is a catch-all: its value must start with the 4-octet Vendor-Id and 1-octet Vendor-Type", name)
			pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
			assert.EqualError(t, pkt.AddAttributeByName(name, []byte{0, 0, 1, 0x37}), wantErr)
			assert.EqualError(t, pkt.SetAttributesFromStrings(map[string][]string{name: {"01"}}), wantErr)
			assert.Empty(t, pkt.Attributes)
		})
	}

	t.Run("unknown vendors copy exactly through the flat views", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		short, err := NewEVSAttribute(241, 311, 7, []byte{0xBB})
		require.NoError(t, err)
		pkt.AddAttribute(short)
		long, err := NewLongEVSAttributes(245, 311, 8, longEVSValue(300))
		require.NoError(t, err)
		for _, attr := range long {
			pkt.AddAttribute(attr)
		}

		assertFlatCopyExact(t, pkt, []string{"extended-vendor-specific-1", "extended-vendor-specific-5"})
	})

	t.Run("vendor 0 with a non-zero vendor type is sendable", func(t *testing.T) {
		dict := catchAllDict(t)
		require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{evsDef("evs-vendor-zero", 0, 5)}))
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("evs-vendor-zero", []byte{0xAA}))
		assert.Equal(t, []*Attribute{{Type: 241, Length: 9, Value: []byte{EVSExtendedType, 0, 0, 0, 0, 5, 0xAA}}}, pkt.Attributes)
		assert.Equal(t, []string{"evs-vendor-zero"}, pkt.ListAttributes())
	})
}

// TestEVSCatchAllYieldsStandardIDToVendor covers a vendor EVS registered after
// NewDefault: LookupStandardByID returns it instead of the catch-all, and the
// catch-all still resolves unknown vendors.
func TestEVSCatchAllYieldsStandardIDToVendor(t *testing.T) {
	dict := catchAllDict(t)
	id := extID(241, EVSExtendedType)
	vendorA := dict.evsByKey[evsKey{id, 9, 1}]
	catchAll := dict.evsByKey[evsKey{id: id}]
	require.NotNil(t, vendorA)
	require.NotNil(t, catchAll)

	def, ok := dict.LookupStandardByID(id)
	require.True(t, ok)
	assert.Same(t, vendorA, def)

	second := evsDef("evs-vendor-b", 311, 1)
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{second}))
	def, ok = dict.LookupStandardByID(id)
	require.True(t, ok)
	assert.Same(t, vendorA, def, "first vendor definition keeps the ID")

	unknown, err := NewEVSAttribute(241, 4242, 3, []byte{0xBB})
	require.NoError(t, err)
	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	pkt.AddAttribute(unknown)
	assert.Same(t, catchAll, pkt.extendedDefFor(unknown))
	assert.Equal(t, []string{"extended-vendor-specific-1"}, pkt.ListAttributes())
	vals := pkt.GetAttribute("extended-vendor-specific-1")
	require.Len(t, vals, 1)
	assert.Equal(t, uint32(4242), vals[0].VendorID)
	assert.Equal(t, uint32(3), vals[0].VendorType)
	assert.Equal(t, []byte{0, 0, 0x10, 0x92, 3, 0xBB}, vals[0].Value)
}

func BenchmarkNewLongEVSAttributes(b *testing.B) {
	value := longEVSValue(600)
	b.ReportAllocs()
	for b.Loop() {
		_, _ = NewLongEVSAttributes(245, 9, 1, value)
	}
}

func BenchmarkGetLongEVSAttribute(b *testing.B) {
	dict := longEVSDict(b, 245, 9, 1)
	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(b, pkt.AddAttributeByName("long-evs", longEVSValue(600)))
	b.ReportAllocs()
	for b.Loop() {
		_ = pkt.GetAttribute("long-evs")
	}
}

// BenchmarkListAttributesManyLongEVS fills a packet with small 245.26 chains,
// half of them registered, to show the cost of resolving every fragment.
func BenchmarkListAttributesManyLongEVS(b *testing.B) {
	dict := longEVSDict(b, 245, 9, 1)
	pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
	for i := range 400 {
		attrs, err := NewLongEVSAttributes(245, 9, uint8(1+i%2), []byte{byte(i)})
		require.NoError(b, err)
		pkt.AddAttribute(attrs[0])
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = pkt.ListAttributes()
	}
}

// BenchmarkListAttributesManyCatchAllEVS fills a default-dictionary packet with
// 245.26 chains from unknown vendors, half resolving through the catch-all; the
// cost must grow linearly with the chain count.
func BenchmarkListAttributesManyCatchAllEVS(b *testing.B) {
	dict := catchAllDict(b)
	for _, n := range []int{400, 800} {
		b.Run(fmt.Sprintf("chains-%d", n), func(b *testing.B) {
			pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
			for i := range n {
				attrs, err := NewLongEVSAttributes(245, uint32(9+i%2), 1, []byte{byte(i)})
				require.NoError(b, err)
				pkt.AddAttribute(attrs[0])
			}
			b.ReportAllocs()
			for b.Loop() {
				_ = pkt.ListAttributes()
			}
		})
	}
}

// FuzzLongEVSRoundTrip checks that a long EVS value survives encode, Decode
// and GetAttribute with its Vendor-Id and Vendor-Type intact.
func FuzzLongEVSRoundTrip(f *testing.F) {
	f.Add(uint32(9), uint8(1), []byte("data"))
	f.Add(uint32(0), uint8(0), []byte{})
	f.Add(uint32(4294967295), uint8(255), longEVSValue(600))

	f.Fuzz(func(t *testing.T, vendorID uint32, vendorType uint8, value []byte) {
		if vendorID == 0 && vendorType == 0 {
			return // the catch-all carries the vendor header in its value; see TestEVSCatchAllSend
		}
		dict := longEVSDict(t, 245, vendorID, vendorType)
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("long-evs", value))
		if len(value) == 0 {
			assert.Empty(t, pkt.Attributes, "an empty EVS value is omitted")
			return
		}
		raw, err := pkt.Encode()
		if err != nil {
			return // value too large for one packet
		}
		decoded, err := Decode(raw)
		require.NoError(t, err)
		decoded.Dict = dict

		vals := decoded.GetAttribute("long-evs")
		require.Len(t, vals, 1)
		assert.Equal(t, vendorID, vals[0].VendorID)
		assert.Equal(t, uint32(vendorType), vals[0].VendorType)
		assert.Equal(t, value, vals[0].Value)
	})
}

func BenchmarkAddCatchAllEVS(b *testing.B) {
	dict, err := NewDefault()
	require.NoError(b, err)
	payload := slices.Concat([]byte{0, 0, 0x01, 0x37, 7}, longEVSValue(600))
	b.ReportAllocs()
	for b.Loop() {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		_ = pkt.AddAttributeByName("extended-vendor-specific-5", payload)
		_ = pkt.GetAttribute("extended-vendor-specific-5")
	}
}

// FuzzEVSCatchAllRoundTrip checks that a raw EVS payload sent through a
// catch-all comes back unchanged from GetAttribute after encode and Decode,
// with its Vendor-Id and Vendor-Type, on short and long base types.
func FuzzEVSCatchAllRoundTrip(f *testing.F) {
	f.Add(uint8(0), uint32(311), uint8(7), []byte{0xBB})
	f.Add(uint8(4), uint32(9), uint8(1), longEVSValue(600))
	f.Add(uint8(1), uint32(0), uint8(0), []byte{})
	dict, err := NewDefault()
	require.NoError(f, err)

	f.Fuzz(func(t *testing.T, baseSel uint8, vendorID uint32, vendorType uint8, data []byte) {
		base := 241 + baseSel%6
		if !IsLongExtendedBaseType(base) && len(data) > MaxShortExtendedValueLength-EVSVendorHeaderLength-1 {
			return
		}
		name := fmt.Sprintf("extended-vendor-specific-%d", base-240)
		payload := slices.Concat(binary.BigEndian.AppendUint32(nil, vendorID), []byte{vendorType}, data)

		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.AddAttributeByName(name, payload)
		if len(data) == 0 {
			require.Error(t, err, "a header without an EVS value is refused")
			return
		}
		require.NoError(t, err)
		raw, err := pkt.Encode()
		if err != nil {
			return // value too large for one packet
		}
		decoded, err := Decode(raw)
		require.NoError(t, err)
		decoded.Dict = dict

		vals := decoded.GetAttribute(name)
		require.Len(t, vals, 1)
		assert.Equal(t, payload, vals[0].Value)
		assert.Equal(t, vendorID, vals[0].VendorID)
		assert.Equal(t, uint32(vendorType), vals[0].VendorType)
	})
}

// TestEVSAttributesInFlatViews confirms EVS attributes appear in ListAttributes
// and GetAttributes: a scalar EVS as its own key, a TLV EVS as its children.
func TestEVSAttributesInFlatViews(t *testing.T) {
	dict := evsDict(t)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("evs-raw", []byte{0xDE, 0xAD}))
	require.NoError(t, pkt.AddAttributeByName("evs-tlv", map[string]any{
		"evs-tlv-name":  "svc",
		"evs-tlv-count": uint32(3),
	}))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	assert.ElementsMatch(t, []string{"evs-raw", "evs-tlv"}, decoded.ListAttributes())

	attrs := decoded.GetAttributes()
	require.Len(t, attrs["evs-raw"], 1)
	assert.Equal(t, []byte{0xDE, 0xAD}, attrs["evs-raw"][0].Value)
	assert.True(t, attrs["evs-raw"][0].IsVSA)
	require.Len(t, attrs["evs-tlv-name"], 1)
	assert.Equal(t, "svc", attrs["evs-tlv-name"][0].Decoded())
	require.Len(t, attrs["evs-tlv-count"], 1)
	assert.Equal(t, uint32(3), attrs["evs-tlv-count"][0].Decoded())
}
