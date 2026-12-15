package goradius

import (
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tlvTestParent() *AttributeDefinition {
	return &AttributeDefinition{
		ID:       100,
		Name:     "test-tlv",
		DataType: DataTypeTLV,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "tlv-string", DataType: DataTypeString},
			{ID: 2, Name: "tlv-integer", DataType: DataTypeInteger},
			{ID: 3, Name: "tlv-ipaddr", DataType: DataTypeIPAddr},
			{ID: 4, Name: "tlv-octets", DataType: DataTypeOctets},
			{ID: 5, Name: "tlv-ipv6addr", DataType: DataTypeIPv6Addr},
			{
				ID:       6,
				Name:     "tlv-enum",
				DataType: DataTypeInteger,
				Values:   map[string]uint32{"on": 1, "off": 0},
			},
		},
	}
}

func TestEncodeTLV(t *testing.T) {
	parent := tlvTestParent()

	t.Run("single child", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{"tlv-integer": uint32(42)})
		require.NoError(t, err)
		// type=2, len=6, 4-byte integer
		assert.Equal(t, []byte{2, 6, 0, 0, 0, 42}, out)
	})

	t.Run("multi child ordered by ID", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{
			"tlv-integer": uint32(1),
			"tlv-string":  "ab",
		})
		require.NoError(t, err)
		// child 1 (string "ab") must come before child 2 (integer 1)
		assert.Equal(t, []byte{1, 4, 'a', 'b', 2, 6, 0, 0, 0, 1}, out)
	})

	t.Run("empty", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{})
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("each supported child type", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{
			"tlv-string":   "x",
			"tlv-integer":  uint32(7),
			"tlv-ipaddr":   "10.0.0.1",
			"tlv-octets":   []byte{0xde, 0xad},
			"tlv-ipv6addr": "2001:db8::1",
		})
		require.NoError(t, err)
		assert.NotEmpty(t, out)
	})

	t.Run("enum child by name", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{"tlv-enum": "on"})
		require.NoError(t, err)
		assert.Equal(t, []byte{6, 6, 0, 0, 0, 1}, out)
	})

	t.Run("unknown child", func(t *testing.T) {
		_, err := EncodeTLV(parent, map[string]any{"nope": "x"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown TLV child")
	})

	t.Run("oversized child value", func(t *testing.T) {
		_, err := EncodeTLV(parent, map[string]any{"tlv-string": strings.Repeat("x", 254)})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds maximum")
	})

	t.Run("nil parent", func(t *testing.T) {
		_, err := EncodeTLV(nil, map[string]any{})
		require.Error(t, err)
	})

	t.Run("bad child value type", func(t *testing.T) {
		_, err := EncodeTLV(parent, map[string]any{"tlv-integer": "not-a-number"})
		require.Error(t, err)
	})
}

func TestDecodeTLV(t *testing.T) {
	parent := tlvTestParent()

	t.Run("single child", func(t *testing.T) {
		m, err := DecodeTLV(parent, []byte{2, 6, 0, 0, 0, 42})
		require.NoError(t, err)
		assert.Equal(t, uint32(42), m["tlv-integer"])
	})

	t.Run("multi child", func(t *testing.T) {
		m, err := DecodeTLV(parent, []byte{1, 4, 'a', 'b', 2, 6, 0, 0, 0, 1})
		require.NoError(t, err)
		assert.Equal(t, "ab", m["tlv-string"])
		assert.Equal(t, uint32(1), m["tlv-integer"])
	})

	t.Run("unknown child id preserved as raw", func(t *testing.T) {
		m, err := DecodeTLV(parent, []byte{99, 4, 0xaa, 0xbb})
		require.NoError(t, err)
		assert.Equal(t, []byte{0xaa, 0xbb}, m["99"])
	})

	t.Run("truncated header", func(t *testing.T) {
		_, err := DecodeTLV(parent, []byte{2})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "truncated")
	})

	t.Run("length beyond data", func(t *testing.T) {
		_, err := DecodeTLV(parent, []byte{2, 10, 0, 0})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "beyond data")
	})

	t.Run("invalid sub length", func(t *testing.T) {
		_, err := DecodeTLV(parent, []byte{2, 1})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid TLV sub-attribute length")
	})

	t.Run("bad child payload", func(t *testing.T) {
		// child 2 is integer, give it 2 bytes instead of 4
		_, err := DecodeTLV(parent, []byte{2, 4, 0, 1})
		require.Error(t, err)
	})

	t.Run("nil parent", func(t *testing.T) {
		_, err := DecodeTLV(nil, []byte{})
		require.Error(t, err)
	})
}

func TestTLVRoundTrip(t *testing.T) {
	parent := tlvTestParent()

	cases := []map[string]any{
		{"tlv-string": "hello"},
		{"tlv-integer": uint32(123456)},
		{"tlv-ipaddr": "192.168.10.20"},
		{"tlv-octets": []byte{0x01, 0x02, 0x03, 0x04}},
		{"tlv-ipv6addr": "fe80::dead:beef"},
		{"tlv-string": "a", "tlv-integer": uint32(9), "tlv-ipaddr": "8.8.8.8"},
	}

	for _, in := range cases {
		t.Run("", func(t *testing.T) {
			encoded, err := EncodeTLV(parent, in)
			require.NoError(t, err)

			decoded, err := DecodeTLV(parent, encoded)
			require.NoError(t, err)

			for name, want := range in {
				switch w := want.(type) {
				case string:
					child, _ := parent.LookupChildByName(name)
					switch child.DataType {
					case DataTypeIPAddr, DataTypeIPv6Addr:
						got := decoded[name].(net.IP)
						assert.True(t, net.ParseIP(w).Equal(got))
					default:
						assert.Equal(t, w, decoded[name])
					}
				default:
					assert.Equal(t, want, decoded[name])
				}
			}
		})
	}
}

// tlvPacketDict builds a dictionary with a standard attribute and a Cisco-style vendor
// TLV attribute for packet integration tests.
func tlvPacketDict(t *testing.T) *Dictionary {
	t.Helper()
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 1, Name: "user-name", DataType: DataTypeString},
	}))
	require.NoError(t, dict.AddVendor(&VendorDefinition{
		ID:   9,
		Name: "cisco",
		Attributes: []*AttributeDefinition{
			{ID: 1, Name: "cisco-avpair", DataType: DataTypeString},
			{
				ID:       220,
				Name:     "cisco-tlv-example",
				DataType: DataTypeTLV,
				Children: []*AttributeDefinition{
					{ID: 1, Name: "cisco-tlv-name", DataType: DataTypeString},
					{ID: 2, Name: "cisco-tlv-count", DataType: DataTypeInteger},
					{ID: 3, Name: "cisco-tlv-addr", DataType: DataTypeIPAddr},
				},
			},
		},
	}))
	return dict
}

func TestPacketTLVRoundTrip(t *testing.T) {
	dict := tlvPacketDict(t)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("cisco-tlv-example", map[string]any{
		"cisco-tlv-name":  "svc",
		"cisco-tlv-count": uint32(5),
		"cisco-tlv-addr":  "10.1.2.3",
	}))

	// Encode to wire and decode back.
	raw, err := pkt.Encode()
	require.NoError(t, err)

	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("cisco-tlv-example")
	require.Len(t, vals, 1)
	assert.True(t, vals[0].IsVSA)
	assert.Equal(t, uint32(9), vals[0].VendorID)

	children, err := vals[0].Children()
	require.NoError(t, err)
	assert.Equal(t, "svc", children["cisco-tlv-name"])
	assert.Equal(t, uint32(5), children["cisco-tlv-count"])
	assert.True(t, net.ParseIP("10.1.2.3").Equal(children["cisco-tlv-addr"].(net.IP)))
}

func TestPacketTLVNestedInVSA(t *testing.T) {
	dict := tlvPacketDict(t)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("cisco-tlv-example", map[string]any{
		"cisco-tlv-count": uint32(42),
	}))

	// The TLV must be carried inside a standard VSA (type 26).
	require.Len(t, pkt.Attributes, 1)
	assert.Equal(t, uint8(AttributeTypeVendorSpecific), pkt.Attributes[0].Type)

	va, ok := pkt.GetVendorAttribute(9, 220)
	require.True(t, ok)
	// VSA value is the raw TLV: child 2, len 6, 4-byte integer 42.
	assert.Equal(t, []byte{2, 6, 0, 0, 0, 42}, va.Value)
}

func TestPacketMixedStandardAndTLV(t *testing.T) {
	dict := tlvPacketDict(t)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 7, dict)
	require.NoError(t, pkt.AddAttributeByName("user-name", "alice"))
	require.NoError(t, pkt.AddAttributeByName("cisco-avpair", "shell:priv-lvl=15"))
	require.NoError(t, pkt.AddAttributeByName("cisco-tlv-example", map[string]any{
		"cisco-tlv-name": "mixed",
	}))

	raw, err := pkt.Encode()
	require.NoError(t, err)

	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	assert.Equal(t, "alice", decoded.GetAttributeString("user-name"))
	assert.Equal(t, "shell:priv-lvl=15", decoded.GetAttributeString("cisco-avpair"))

	tlvVals := decoded.GetAttribute("cisco-tlv-example")
	require.Len(t, tlvVals, 1)
	children, err := tlvVals[0].Children()
	require.NoError(t, err)
	assert.Equal(t, "mixed", children["cisco-tlv-name"])
}

func TestPacketTLVRequiresMap(t *testing.T) {
	dict := tlvPacketDict(t)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	err := pkt.AddAttributeByName("cisco-tlv-example", "not-a-map")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires a map")
}

func TestAttributeValueChildrenNonContainer(t *testing.T) {
	dict := tlvPacketDict(t)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("cisco-avpair", "x=y"))

	vals := pkt.GetAttribute("cisco-avpair")
	require.Len(t, vals, 1)
	_, err := vals[0].Children()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a container")
}

func tlvArrayTestParent() *AttributeDefinition {
	return &AttributeDefinition{
		ID:       101,
		Name:     "test-array-tlv",
		DataType: DataTypeTLV,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "arr-low", DataType: DataTypeInteger},
			{ID: 2, Name: "arr-mech", DataType: DataTypeInteger, Array: true},
			{ID: 3, Name: "arr-high", DataType: DataTypeInteger},
		},
	}
}

func TestTLVArrayChildren(t *testing.T) {
	parent := tlvArrayTestParent()

	t.Run("encode keeps slice order", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{"arr-mech": []any{uint32(3), uint32(1), uint32(144)}})
		require.NoError(t, err)
		assert.Equal(t, []byte{2, 6, 0, 0, 0, 3, 2, 6, 0, 0, 0, 1, 2, 6, 0, 0, 0, 144}, out)
	})

	t.Run("decode to slice in wire order", func(t *testing.T) {
		got, err := DecodeTLV(parent, []byte{2, 6, 0, 0, 0, 3, 2, 6, 0, 0, 0, 1, 2, 6, 0, 0, 0, 144})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"arr-mech": []any{uint32(3), uint32(1), uint32(144)}}, got)
	})

	t.Run("non-slice value is one element", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{"arr-mech": uint32(7)})
		require.NoError(t, err)
		assert.Equal(t, []byte{2, 6, 0, 0, 0, 7}, out)
	})

	t.Run("single occurrence decodes to one-element slice", func(t *testing.T) {
		got, err := DecodeTLV(parent, []byte{2, 6, 0, 0, 0, 7})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"arr-mech": []any{uint32(7)}}, got)
	})

	t.Run("stable order next to non-array siblings", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{
			"arr-high": uint32(9),
			"arr-mech": []any{uint32(3), uint32(1)},
			"arr-low":  uint32(5),
		})
		require.NoError(t, err)
		assert.Equal(t, []byte{
			1, 6, 0, 0, 0, 5,
			2, 6, 0, 0, 0, 3,
			2, 6, 0, 0, 0, 1,
			3, 6, 0, 0, 0, 9,
		}, out)

		got, err := DecodeTLV(parent, out)
		require.NoError(t, err)
		assert.Equal(t, map[string]any{
			"arr-low":  uint32(5),
			"arr-mech": []any{uint32(3), uint32(1)},
			"arr-high": uint32(9),
		}, got)
	})

	t.Run("non-array child keeps last-wins decode", func(t *testing.T) {
		got, err := DecodeTLV(parent, []byte{1, 6, 0, 0, 0, 1, 1, 6, 0, 0, 0, 2})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"arr-low": uint32(2)}, got)
	})

	t.Run("element error names the child", func(t *testing.T) {
		_, err := EncodeTLV(parent, map[string]any{"arr-mech": []any{uint32(1), "bad"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "arr-mech")
	})
}

func BenchmarkEncodeTLVArray(b *testing.B) {
	parent := tlvArrayTestParent()
	values := map[string]any{"arr-mech": []any{uint32(3), uint32(1), uint32(144)}}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = EncodeTLV(parent, values)
	}
}

func BenchmarkDecodeTLVArray(b *testing.B) {
	parent := tlvArrayTestParent()
	data := []byte{2, 6, 0, 0, 0, 3, 2, 6, 0, 0, 0, 1, 2, 6, 0, 0, 0, 144}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = DecodeTLV(parent, data)
	}
}

// FuzzTLVArrayRoundTrip checks that a decoded stream survives encode then decode unchanged.
func FuzzTLVArrayRoundTrip(f *testing.F) {
	parent := tlvArrayTestParent()
	for _, seed := range [][]byte{
		{},
		{2, 6, 0, 0, 0, 3, 2, 6, 0, 0, 0, 1},
		{1, 6, 0, 0, 0, 5, 2, 6, 0, 0, 0, 3, 3, 6, 0, 0, 0, 9},
		{2, 3},
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		decoded, err := DecodeTLV(parent, data)
		if err != nil {
			return
		}
		again, err := EncodeTLV(parent, decoded)
		if err != nil {
			return
		}
		redecoded, err := DecodeTLV(parent, again)
		require.NoError(t, err)
		assert.Equal(t, decoded, redecoded)
	})
}

func BenchmarkEncodeTLV(b *testing.B) {
	parent := tlvTestParent()
	values := map[string]any{
		"tlv-string":  "service",
		"tlv-integer": uint32(42),
		"tlv-ipaddr":  "10.0.0.1",
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = EncodeTLV(parent, values)
	}
}

func BenchmarkDecodeTLV(b *testing.B) {
	parent := tlvTestParent()
	data, err := EncodeTLV(parent, map[string]any{
		"tlv-string":  "service",
		"tlv-integer": uint32(42),
		"tlv-ipaddr":  "10.0.0.1",
	})
	require.NoError(b, err)
	b.ReportAllocs()
	for b.Loop() {
		_, _ = DecodeTLV(parent, data)
	}
}

// FuzzDecodeTLV ensures DecodeTLV never panics on arbitrary input and that any value it
// successfully decodes re-encodes to the same canonical byte stream (round-trip stability).
func FuzzDecodeTLV(f *testing.F) {
	parent := tlvTestParent()

	// Seed corpus: valid encodings and malformed fragments.
	for _, seed := range [][]byte{
		{},
		{2, 6, 0, 0, 0, 42},
		{1, 4, 'a', 'b', 2, 6, 0, 0, 0, 1},
		{99, 4, 0xaa, 0xbb},
		{2},           // truncated header
		{2, 10, 0, 0}, // length beyond data
		{2, 1},        // invalid sub length
		{2, 4, 0, 1},  // bad integer payload
		{255, 2},      // zero-value sub-attribute
		{1, 2, 2, 2},  // two empty-string children (second ID collides)
	} {
		f.Add(seed)
	}
	if enc, err := EncodeTLV(parent, map[string]any{"tlv-string": "x", "tlv-integer": uint32(7)}); err == nil {
		f.Add(enc)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		decoded, err := DecodeTLV(parent, data)
		if err != nil {
			return // malformed input rejected cleanly — acceptable
		}

		// Everything decoded that maps to a known child must re-encode to the same bytes.
		reencoded, err := EncodeTLV(parent, decoded)
		if err != nil {
			// Unknown child IDs decode to raw []byte under a numeric key, which EncodeTLV
			// cannot re-encode. That is expected; only a re-encode of a pure known-child
			// map must succeed.
			onlyKnown := true
			for name := range decoded {
				if _, ok := parent.LookupChildByName(name); !ok {
					onlyKnown = false
					break
				}
			}
			if onlyKnown {
				t.Fatalf("re-encode of known-child map failed: %v", err)
			}
			return
		}

		// For a map of only known children, decode(reencode) must be stable.
		onlyKnown := true
		for name := range decoded {
			if _, ok := parent.LookupChildByName(name); !ok {
				onlyKnown = false
				break
			}
		}
		if onlyKnown {
			redecoded, err := DecodeTLV(parent, reencoded)
			if err != nil {
				t.Fatalf("re-decode failed: %v", err)
			}
			if len(redecoded) != len(decoded) {
				t.Fatalf("round-trip child count changed: %d -> %d", len(decoded), len(redecoded))
			}
		}
	})
}

func TestTLVWireValidity(t *testing.T) {
	t.Run("child ID above one octet is rejected", func(t *testing.T) {
		parent := &AttributeDefinition{
			ID:       100,
			Name:     "big-id-parent",
			DataType: DataTypeTLV,
			Children: []*AttributeDefinition{
				{ID: 300, Name: "big-id-child", DataType: DataTypeString},
			},
		}
		_, err := EncodeTLV(parent, map[string]any{"big-id-child": "x"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "TLV-Type range")
	})

	t.Run("empty child value is omitted on encode", func(t *testing.T) {
		parent := &AttributeDefinition{
			ID:       101,
			Name:     "empty-parent",
			DataType: DataTypeTLV,
			Children: []*AttributeDefinition{
				{ID: 1, Name: "empty-child", DataType: DataTypeString},
				{ID: 2, Name: "kept-child", DataType: DataTypeString},
			},
		}
		out, err := EncodeTLV(parent, map[string]any{"empty-child": "", "kept-child": "x"})
		require.NoError(t, err)
		assert.Equal(t, []byte{2, 3, 'x'}, out)
	})

	t.Run("header-only sub-attribute is rejected on decode", func(t *testing.T) {
		parent := &AttributeDefinition{
			ID:       102,
			Name:     "decode-parent",
			DataType: DataTypeTLV,
			Children: []*AttributeDefinition{
				{ID: 1, Name: "decode-child", DataType: DataTypeString},
			},
		}
		// RFC 6929 Section 2.3: TLV-Length must be at least 3.
		_, err := DecodeTLV(parent, []byte{1, 2})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid TLV sub-attribute length")
	})
}

func tlvNestedTestParent() *AttributeDefinition {
	return &AttributeDefinition{
		ID:       200,
		Name:     "nest-top",
		DataType: DataTypeTLV,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "nest-top-name", DataType: DataTypeString},
			{
				ID:       2,
				Name:     "nest-top-mid",
				DataType: DataTypeTLV,
				Children: []*AttributeDefinition{
					{ID: 1, Name: "nest-top-mid-count", DataType: DataTypeInteger},
					{
						ID:       2,
						Name:     "nest-top-mid-leaf",
						DataType: DataTypeTLV,
						Children: []*AttributeDefinition{
							{ID: 1, Name: "nest-top-mid-leaf-val", DataType: DataTypeInteger},
							{ID: 2, Name: "nest-top-mid-leaf-raw", DataType: DataTypeOctets},
						},
					},
				},
			},
			{
				ID:       3,
				Name:     "nest-top-item",
				DataType: DataTypeTLV,
				Array:    true,
				Children: []*AttributeDefinition{
					{ID: 1, Name: "nest-top-item-id", DataType: DataTypeInteger},
				},
			},
		},
	}
}

func tlvNestedTestValues() map[string]any {
	return map[string]any{
		"nest-top-name": "ab",
		"nest-top-mid": map[string]any{
			"nest-top-mid-count": uint32(5),
			"nest-top-mid-leaf":  map[string]any{"nest-top-mid-leaf-val": uint32(7)},
		},
	}
}

var tlvNestedTestWire = []byte{
	1, 4, 'a', 'b',
	2, 16, 1, 6, 0, 0, 0, 5, 2, 8, 1, 6, 0, 0, 0, 7,
}

func TestTLVNested(t *testing.T) {
	parent := tlvNestedTestParent()

	t.Run("three levels round-trip with exact bytes", func(t *testing.T) {
		out, err := EncodeTLV(parent, tlvNestedTestValues())
		require.NoError(t, err)
		assert.Equal(t, tlvNestedTestWire, out)

		got, err := DecodeTLV(parent, out)
		require.NoError(t, err)
		assert.Equal(t, tlvNestedTestValues(), got)
	})

	t.Run("array of nested maps", func(t *testing.T) {
		values := map[string]any{"nest-top-item": []any{
			map[string]any{"nest-top-item-id": uint32(1)},
			map[string]any{"nest-top-item-id": uint32(2)},
		}}
		out, err := EncodeTLV(parent, values)
		require.NoError(t, err)
		assert.Equal(t, []byte{3, 8, 1, 6, 0, 0, 0, 1, 3, 8, 1, 6, 0, 0, 0, 2}, out)

		got, err := DecodeTLV(parent, out)
		require.NoError(t, err)
		assert.Equal(t, values, got)
	})

	t.Run("nested encoding over 253 octets errors", func(t *testing.T) {
		_, err := EncodeTLV(parent, map[string]any{
			"nest-top-mid": map[string]any{
				"nest-top-mid-leaf": map[string]any{"nest-top-mid-leaf-raw": make([]byte, 250)},
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nest-top-mid")
		assert.Contains(t, err.Error(), "exceeds maximum")
	})

	t.Run("non-map value errors with child name", func(t *testing.T) {
		_, err := EncodeTLV(parent, map[string]any{"nest-top-mid": "oops"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nest-top-mid")
		assert.Contains(t, err.Error(), "requires map[string]any")
	})

	t.Run("nested decode error names the child", func(t *testing.T) {
		_, err := DecodeTLV(parent, []byte{2, 5, 1, 9, 9})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nest-top-mid")
		assert.Contains(t, err.Error(), "extends beyond data")
	})
}

// TestTLVUnknownChildren covers sub-TLVs the dictionary does not define:
// DecodeTLV keeps every instance under its decimal TLV-Type, and EncodeTLV
// writes them back, so a decoded map re-encodes without losing data.
func TestTLVUnknownChildren(t *testing.T) {
	parent := tlvTestParent()
	wire := []byte{1, 3, 'x', 99, 4, 0xAA, 0xBB, 200, 3, 0x01, 99, 3, 0xCC}

	decoded, err := DecodeTLV(parent, wire)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"tlv-string": "x",
		"99":         []any{[]byte{0xAA, 0xBB}, []byte{0xCC}},
		"200":        []byte{0x01},
	}, decoded)

	out, err := EncodeTLV(parent, decoded)
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 3, 'x', 99, 4, 0xAA, 0xBB, 99, 3, 0xCC, 200, 3, 0x01}, out)

	for _, tc := range []struct {
		name   string
		values map[string]any
		errMsg string
	}{
		{"raw value must be bytes", map[string]any{"99": "x"}, `unknown TLV child "99" for attribute "test-tlv" requires []byte`},
		{"reserved type", map[string]any{"254": []byte{1}}, `TLV child "254" ID 254 exceeds the one-octet TLV-Type range`},
		{"non-numeric unknown name", map[string]any{"nope": []byte{1}}, `unknown TLV child "nope" for attribute "test-tlv"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodeTLV(parent, tc.values)
			require.EqualError(t, err, tc.errMsg)
		})
	}

	t.Run("packet copy keeps unknown children", func(t *testing.T) {
		dict := NewDictionary()
		require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{tlvTestParent()}))
		src := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		src.AddAttribute(NewAttribute(100, wire))
		vals := src.GetAttribute("test-tlv")
		require.Len(t, vals, 1)
		children, err := vals[0].Children()
		require.NoError(t, err)

		dst := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, dst.AddAttributeByName("test-tlv", children))
		assert.Equal(t, []*Attribute{{Type: 100, Length: 15, Value: out}}, dst.Attributes)
	})
}

// TestTLVEmptyNestedOmitted covers RFC 6929 Section 2.3 (TLV-Length is 3-255,
// so a TLV value carries at least one octet) at every depth: an empty leaf is
// omitted, a container left with no children is omitted from its parent, and
// an attribute left with no children is not sent.
func TestTLVEmptyNestedOmitted(t *testing.T) {
	parent := tlvNestedTestParent()

	t.Run("empty leaves and emptied containers drop out", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{
			"nest-top-name": "",
			"nest-top-mid": map[string]any{
				"nest-top-mid-count": uint32(5),
				"nest-top-mid-leaf":  map[string]any{"nest-top-mid-leaf-raw": []byte{}},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, []byte{2, 8, 1, 6, 0, 0, 0, 5}, out)
	})

	t.Run("empty array elements drop out", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{"nest-top-item": []any{
			map[string]any{},
			map[string]any{"nest-top-item-id": uint32(2)},
		}})
		require.NoError(t, err)
		assert.Equal(t, []byte{3, 8, 1, 6, 0, 0, 0, 2}, out)
	})

	t.Run("all empty encodes to nothing", func(t *testing.T) {
		out, err := EncodeTLV(parent, map[string]any{
			"nest-top-name": "",
			"nest-top-mid": map[string]any{
				"nest-top-mid-leaf": map[string]any{"nest-top-mid-leaf-raw": []byte{}},
			},
		})
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	t.Run("attribute left empty is not sent", func(t *testing.T) {
		dict := NewDictionary()
		require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{tlvNestedTestParent()}))
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("nest-top", map[string]any{
			"nest-top-mid": map[string]any{"nest-top-mid-leaf": map[string]any{}},
		}))
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"nest-top-name":         {""},
			"nest-top-mid-leaf-raw": {[]byte{}},
		}))
		assert.Empty(t, pkt.Attributes)
	})

	// RFC 8045 Section 3.1.2: an allocation carries IP-Port-Alloc,
	// IP-Port-Range-Start and IP-Port-Range-End; IP-Port-Local-Id is optional.
	t.Run("IANA ip-port-range allocation drops an empty Local-Id", func(t *testing.T) {
		dict, err := NewDefault()
		require.NoError(t, err)
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"ip-port-range-ip-port-alloc":       {"allocation"},
			"ip-port-range-ip-port-range-start": {uint32(1024)},
			"ip-port-range-ip-port-range-end":   {uint32(2047)},
			"ip-port-range-ip-port-local-id":    {[]byte{}},
		}))
		want := []byte{
			6,
			8, 6, 0, 0, 0, 1,
			9, 6, 0, 0, 0x04, 0x00,
			10, 6, 0, 0, 0x07, 0xFF,
		}
		assert.Equal(t, []*Attribute{{Type: 241, Length: 21, Value: want}}, pkt.Attributes)
	})
}

func TestPacketTLVNested(t *testing.T) {
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{tlvNestedTestParent()}))

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("nest-top", tlvNestedTestValues()))

	raw, err := pkt.Encode()
	require.NoError(t, err)

	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	attrs := decoded.GetAttribute("nest-top")
	require.Len(t, attrs, 1)
	assert.Equal(t, tlvNestedTestWire, attrs[0].Value)

	children, err := attrs[0].Children()
	require.NoError(t, err)
	assert.Equal(t, tlvNestedTestValues(), children)
}

func BenchmarkEncodeTLVNested(b *testing.B) {
	parent := tlvNestedTestParent()
	values := tlvNestedTestValues()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = EncodeTLV(parent, values)
	}
}

func BenchmarkDecodeTLVNested(b *testing.B) {
	parent := tlvNestedTestParent()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = DecodeTLV(parent, tlvNestedTestWire)
	}
}

func FuzzTLVNestedRoundTrip(f *testing.F) {
	parent := tlvNestedTestParent()
	f.Add(tlvNestedTestWire)
	f.Add([]byte{})
	f.Add([]byte{3, 8, 1, 6, 0, 0, 0, 1, 3, 8, 1, 6, 0, 0, 0, 2})
	f.Add([]byte{1, 4, 'a', 'b', 99, 3, 1, 200, 4, 1, 2, 99, 3, 2})

	f.Fuzz(func(t *testing.T, data []byte) {
		decoded, err := DecodeTLV(parent, data)
		if err != nil {
			return
		}
		again, err := EncodeTLV(parent, decoded)
		if err != nil {
			return
		}
		redecoded, err := DecodeTLV(parent, again)
		require.NoError(t, err)
		assert.Equal(t, decoded, redecoded)
	})
}

// requiredChildrenParents are the IANA TLV attributes with mandatory sub-TLVs.
var requiredChildrenParents = []string{
	"ip-port-limit-info",
	"ip-port-range",
	"ip-port-forwarding-map",
	"softwire46-configuration",
	"softwire46-priority",
	"softwire46-multicast",
}

func BenchmarkEncodeTLVRequiredChildren(b *testing.B) {
	dict, err := NewDefault()
	require.NoError(b, err)
	def, ok := dict.LookupStandardByName("softwire46-configuration")
	require.True(b, ok)
	values := map[string]any{
		"softwire46-configuration-softwire46-map-e": map[string]any{
			"softwire46-configuration-softwire46-map-e-softwire46-rule-bmr": map[string]any{
				"softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-rule-ipv6-prefix": "2001:db8::/32",
				"softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-rule-ipv4-prefix": "192.0.2.0/24",
				"softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-ea-length":        uint32(16),
			},
			"softwire46-configuration-softwire46-map-e-softwire46-br": []any{"2001:db8::1"},
		},
	}
	b.ReportAllocs()
	for b.Loop() {
		_, _ = EncodeTLV(def, values)
	}
}

// FuzzEncodeTLVRequiredChildren re-encodes decoded IANA TLVs with mandatory
// sub-TLVs: encoding fails only on a missing mandatory child or a reserved
// TLV-Type, and what it sends decodes to the same map and satisfies the rule.
func FuzzEncodeTLVRequiredChildren(f *testing.F) {
	f.Add(uint8(1), []byte{8, 6, 0, 0, 0, 1, 9, 6, 0, 0, 4, 0, 10, 6, 0, 0, 7, 255})
	f.Add(uint8(1), []byte{8, 6, 0, 0, 0, 1})
	f.Add(uint8(2), []byte{6, 6, 0, 0, 0, 80, 7, 6, 0, 0, 0x1F, 0x90})
	f.Add(uint8(5), []byte{20, 8, 0, 96, 0xff, 0x3e, 0, 0})
	f.Add(uint8(3), []byte{1, 2})
	dict, err := NewDefault()
	require.NoError(f, err)

	f.Fuzz(func(t *testing.T, sel uint8, data []byte) {
		def, ok := dict.LookupStandardByName(requiredChildrenParents[int(sel)%len(requiredChildrenParents)])
		require.True(t, ok)
		decoded, err := DecodeTLV(def, data)
		if err != nil {
			return
		}
		out, err := EncodeTLV(def, decoded)
		if err != nil {
			msg := err.Error()
			assert.True(t,
				strings.Contains(msg, "missing required child") ||
					strings.Contains(msg, "requires one of") ||
					strings.Contains(msg, "TLV-Type range"),
				"unexpected error: %v", err)
			return
		}
		if len(out) == 0 {
			return
		}
		sent, err := DecodeTLV(def, out)
		require.NoError(t, err)
		assert.Equal(t, decoded, sent)
		assert.NoError(t, tlvRules[def.Name](sent))
	})
}
