package goradius

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRFC5580LocationRoundTrip confirms the RFC 5580 Location-Information
// struct (index, code, entity, two 64-bit times, and a trailing method
// string) encodes into a packet and decodes back through the default
// dictionary.
func TestRFC5580LocationRoundTrip(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
	require.NoError(t, pkt.AddAttributeByName("location-information", map[string]any{
		"location-information-index":         uint16(1),
		"location-information-code":          uint8(1),
		"location-information-entity":        uint8(0),
		"location-information-sighting-time": uint64(1700000000),
		"location-information-ttl":           uint64(3600),
		"location-information-method":        "802.11",
	}))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("location-information")
	require.Len(t, vals, 1)
	children, err := vals[0].Children()
	require.NoError(t, err)
	assert.Equal(t, uint16(1), children["location-information-index"])
	assert.Equal(t, uint8(1), children["location-information-code"])
	assert.Equal(t, uint64(1700000000), children["location-information-sighting-time"])
	assert.Equal(t, "802.11", children["location-information-method"])
}

// TestRFC5580BasicLocationPolicyRetransmissionFlag confirms the Retransmission
// allowed flag (bit 0, mask 0x8000) encodes the same way from its value name
// and from the raw 16-bit value.
func TestRFC5580BasicLocationPolicyRetransmissionFlag(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	cases := []struct {
		name  string
		flags any
	}{
		{name: "value-name", flags: "retransmission-allowed"},
		{name: "raw-value", flags: uint16(32768)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
			require.NoError(t, pkt.AddAttributeByName("basic-location-policy-rules", map[string]any{
				"basic-location-policy-rules-flags":             tc.flags,
				"basic-location-policy-rules-retention-expires": uint64(1700000000),
				"basic-location-policy-rules-note-well":         "https://example.com/policy",
			}))

			raw, err := pkt.Encode()
			require.NoError(t, err)

			decoded, err := Decode(raw)
			require.NoError(t, err)
			decoded.Dict = dict

			vals := decoded.GetAttribute("basic-location-policy-rules")
			require.Len(t, vals, 1)
			require.GreaterOrEqual(t, len(vals[0].Value), 2)
			assert.Equal(t, []byte{0x80, 0x00}, vals[0].Value[:2])
			children, err := vals[0].Children()
			require.NoError(t, err)
			assert.Equal(t, uint16(32768), children["basic-location-policy-rules-flags"])

			flags := decoded.GetAttributes()["basic-location-policy-rules-flags"]
			require.Len(t, flags, 1)
			assert.Equal(t, "retransmission-allowed", flags[0].String())
		})
	}
}

// TestRFCAttributeTypeFixes pins the data-type corrections verified against
// the authoritative RFC dictionaries: MIP6-Feature-Vector is a 64-bit value,
// PKM-SAID is 16-bit, and the 6rd configuration TLV carries three sub-attrs.
func TestRFCAttributeTypeFixes(t *testing.T) {
	byName := make(map[string]*AttributeDefinition)
	for _, a := range StandardRFCAttributes {
		byName[a.Name] = a
	}

	require.Equal(t, DataTypeInteger64, byName["mip6-feature-vector"].DataType)
	require.Equal(t, DataTypeShort, byName["pkm-said"].DataType)

	sixrd := byName["ipv6-6rd-configuration"]
	require.NotNil(t, sixrd)
	require.Equal(t, DataTypeTLV, sixrd.DataType)
	require.Len(t, sixrd.Children, 3)
	assert.Equal(t, DataTypeInteger, sixrd.Children[0].DataType)
	assert.Equal(t, DataTypeIPv6Prefix, sixrd.Children[1].DataType)
	assert.Equal(t, DataTypeIPAddr, sixrd.Children[2].DataType)

	opc := byName["original-packet-code"]
	require.NotNil(t, opc)
	assert.True(t, opc.Extended)
	assert.Equal(t, uint32(43), opc.Values["coa-request"])
	assert.Equal(t, uint32(52), opc.Values["protocol-error"])
	require.NotNil(t, byName["response-length"])
}

func TestIPPortLimitInfo(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.SetAttributes(map[string][]any{
		"ip-port-limit-info-ip-port-type":          {uint32(6)},
		"ip-port-limit-info-ip-port-limit":         {uint32(1024)},
		"ip-port-limit-info-ip-port-ext-ipv4-addr": {"192.0.2.1"},
	}))

	require.Len(t, pkt.Attributes, 1)
	assert.Equal(t, uint8(241), pkt.Attributes[0].Type)
	assert.Equal(t, []byte{
		5,
		1, 6, 0, 0, 0, 6,
		2, 6, 0, 0, 4, 0,
		3, 6, 192, 0, 2, 1,
	}, pkt.Attributes[0].Value)

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	got := decoded.GetAttributes()
	require.Len(t, got, 3)
	require.Len(t, got["ip-port-limit-info-ip-port-type"], 1)
	require.Len(t, got["ip-port-limit-info-ip-port-limit"], 1)
	require.Len(t, got["ip-port-limit-info-ip-port-ext-ipv4-addr"], 1)
	assert.Equal(t, uint32(6), got["ip-port-limit-info-ip-port-type"][0].Decoded())
	assert.Equal(t, uint32(1024), got["ip-port-limit-info-ip-port-limit"][0].Decoded())
	assert.Equal(t, "192.0.2.1", got["ip-port-limit-info-ip-port-ext-ipv4-addr"][0].String())
}

func TestIPPortRange(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.SetAttributes(map[string][]any{
		"ip-port-range-ip-port-type":          {uint32(6), uint32(6)},
		"ip-port-range-ip-port-ext-ipv4-addr": {"192.0.2.1", "192.0.2.2"},
		"ip-port-range-ip-port-alloc":         {"allocation", "allocation"},
		"ip-port-range-ip-port-range-start":   {uint32(1024), uint32(4096)},
		"ip-port-range-ip-port-range-end":     {uint32(2047), uint32(8191)},
		"ip-port-range-ip-port-local-id":      {[]byte{0xAB, 0xCD}, []byte{0x01, 0x02}},
	}))

	require.Len(t, pkt.Attributes, 2)
	assert.Equal(t, uint8(241), pkt.Attributes[0].Type)
	assert.Equal(t, []byte{
		6,
		1, 6, 0, 0, 0, 6,
		3, 6, 192, 0, 2, 1,
		8, 6, 0, 0, 0, 1,
		9, 6, 0, 0, 4, 0,
		10, 6, 0, 0, 7, 255,
		11, 4, 0xAB, 0xCD,
	}, pkt.Attributes[0].Value)
	assert.Equal(t, uint8(241), pkt.Attributes[1].Type)
	assert.Equal(t, []byte{
		6,
		1, 6, 0, 0, 0, 6,
		3, 6, 192, 0, 2, 2,
		8, 6, 0, 0, 0, 1,
		9, 6, 0, 0, 16, 0,
		10, 6, 0, 0, 31, 255,
		11, 4, 0x01, 0x02,
	}, pkt.Attributes[1].Value)

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	got := decoded.GetAttributes()
	require.Len(t, got["ip-port-range-ip-port-type"], 2)
	require.Len(t, got["ip-port-range-ip-port-ext-ipv4-addr"], 2)
	require.Len(t, got["ip-port-range-ip-port-alloc"], 2)
	require.Len(t, got["ip-port-range-ip-port-range-start"], 2)
	require.Len(t, got["ip-port-range-ip-port-range-end"], 2)
	require.Len(t, got["ip-port-range-ip-port-local-id"], 2)
	assert.Equal(t, uint32(1024), got["ip-port-range-ip-port-range-start"][0].Decoded())
	assert.Equal(t, uint32(4096), got["ip-port-range-ip-port-range-start"][1].Decoded())
	assert.Equal(t, uint32(2047), got["ip-port-range-ip-port-range-end"][0].Decoded())
	assert.Equal(t, uint32(8191), got["ip-port-range-ip-port-range-end"][1].Decoded())
	assert.Equal(t, "192.0.2.1", got["ip-port-range-ip-port-ext-ipv4-addr"][0].String())
	assert.Equal(t, "192.0.2.2", got["ip-port-range-ip-port-ext-ipv4-addr"][1].String())
	assert.Equal(t, "allocation", got["ip-port-range-ip-port-alloc"][0].String())
	assert.Equal(t, "allocation", got["ip-port-range-ip-port-alloc"][1].String())
	assert.Equal(t, []byte{0xAB, 0xCD}, got["ip-port-range-ip-port-local-id"][0].Decoded())
	assert.Equal(t, []byte{0x01, 0x02}, got["ip-port-range-ip-port-local-id"][1].Decoded())
}

func TestIPPortForwardingMap(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.SetAttributes(map[string][]any{
		"ip-port-forwarding-map-ip-port-type":          {uint32(6)},
		"ip-port-forwarding-map-ip-port-ext-ipv4-addr": {"192.0.2.1"},
		"ip-port-forwarding-map-ip-port-int-ipv6-addr": {"2001:db8::1"},
		"ip-port-forwarding-map-ip-port-int-port":      {uint32(8080)},
		"ip-port-forwarding-map-ip-port-ext-port":      {uint32(2048)},
		"ip-port-forwarding-map-ip-port-local-id":      {[]byte{0xAB, 0xCD}},
	}))

	require.Len(t, pkt.Attributes, 1)
	assert.Equal(t, uint8(241), pkt.Attributes[0].Type)
	assert.Equal(t, []byte{
		7,
		1, 6, 0, 0, 0, 6,
		3, 6, 192, 0, 2, 1,
		5, 18, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		6, 6, 0, 0, 31, 144,
		7, 6, 0, 0, 8, 0,
		11, 4, 0xAB, 0xCD,
	}, pkt.Attributes[0].Value)

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	got := decoded.GetAttributes()
	require.Len(t, got["ip-port-forwarding-map-ip-port-type"], 1)
	require.Len(t, got["ip-port-forwarding-map-ip-port-ext-ipv4-addr"], 1)
	require.Len(t, got["ip-port-forwarding-map-ip-port-int-ipv6-addr"], 1)
	require.Len(t, got["ip-port-forwarding-map-ip-port-int-port"], 1)
	require.Len(t, got["ip-port-forwarding-map-ip-port-ext-port"], 1)
	require.Len(t, got["ip-port-forwarding-map-ip-port-local-id"], 1)
	assert.Equal(t, uint32(6), got["ip-port-forwarding-map-ip-port-type"][0].Decoded())
	assert.Equal(t, "192.0.2.1", got["ip-port-forwarding-map-ip-port-ext-ipv4-addr"][0].String())
	assert.Equal(t, "2001:db8::1", got["ip-port-forwarding-map-ip-port-int-ipv6-addr"][0].String())
	assert.Equal(t, uint32(8080), got["ip-port-forwarding-map-ip-port-int-port"][0].Decoded())
	assert.Equal(t, uint32(2048), got["ip-port-forwarding-map-ip-port-ext-port"][0].Decoded())
	assert.Equal(t, []byte{0xAB, 0xCD}, got["ip-port-forwarding-map-ip-port-local-id"][0].Decoded())
}

func TestSoftwire46ConfigurationMapE(t *testing.T) {
	n := func(s string) string {
		return fmt.Sprintf("softwire46-configuration-softwire46-map-e-softwire46-%s", s)
	}

	dict, err := NewDefault()
	require.NoError(t, err)

	want := []byte{
		9,
		1, 135,
		4, 25,
		10, 9, 0, 40, 0x20, 0x01, 0x0d, 0xb8, 0x00,
		11, 8, 0, 24, 192, 0, 2, 0,
		12, 6, 0, 0, 0, 16,
		5, 26,
		10, 10, 0, 48, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01,
		11, 8, 0, 24, 198, 51, 100, 0,
		12, 6, 0, 0, 0, 16,
		5, 26,
		10, 10, 0, 48, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02,
		11, 8, 0, 24, 203, 0, 113, 0,
		12, 6, 0, 0, 0, 8,
		6, 18, 0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		6, 18, 0x20, 0x01, 0x0d, 0xb8, 0xff, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		9, 20,
		15, 6, 0, 0, 0, 4,
		16, 6, 0, 0, 0, 6,
		17, 6, 0, 0, 0, 21,
	}

	nested := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, nested.AddAttributeByName("softwire46-configuration", map[string]any{
		"softwire46-configuration-softwire46-map-e": map[string]any{
			n("rule-bmr"): map[string]any{
				n("rule-bmr-rule-ipv6-prefix"): "2001:db8::/40",
				n("rule-bmr-rule-ipv4-prefix"): "192.0.2.0/24",
				n("rule-bmr-ea-length"):        uint32(16),
			},
			n("rule-fmr"): []any{
				map[string]any{
					n("rule-fmr-rule-ipv6-prefix"): "2001:db8:1::/48",
					n("rule-fmr-rule-ipv4-prefix"): "198.51.100.0/24",
					n("rule-fmr-ea-length"):        uint32(16),
				},
				map[string]any{
					n("rule-fmr-rule-ipv6-prefix"): "2001:db8:2::/48",
					n("rule-fmr-rule-ipv4-prefix"): "203.0.113.0/24",
					n("rule-fmr-ea-length"):        uint32(8),
				},
			},
			n("br"): []any{"2001:db8:ffff::1", "2001:db8:fffe::1"},
			n("portparams"): map[string]any{
				n("portparams-psid-offset"): uint32(4),
				n("portparams-psid-len"):    uint32(6),
				n("portparams-psid"):        uint32(21),
			},
		},
	}))

	flatIn := map[string][]any{
		n("rule-bmr-rule-ipv6-prefix"): {"2001:db8::/40"},
		n("rule-bmr-rule-ipv4-prefix"): {"192.0.2.0/24"},
		n("rule-bmr-ea-length"):        {uint32(16)},
		n("rule-fmr-rule-ipv6-prefix"): {"2001:db8:1::/48", "2001:db8:2::/48"},
		n("rule-fmr-rule-ipv4-prefix"): {"198.51.100.0/24", "203.0.113.0/24"},
		n("rule-fmr-ea-length"):        {uint32(16), uint32(8)},
		n("br"):                        {"2001:db8:ffff::1", "2001:db8:fffe::1"},
		n("portparams-psid-offset"):    {uint32(4)},
		n("portparams-psid-len"):       {uint32(6)},
		n("portparams-psid"):           {uint32(21)},
	}
	flat := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, flat.SetAttributes(flatIn))

	require.Len(t, nested.Attributes, 1)
	require.Len(t, flat.Attributes, 1)
	assert.Equal(t, uint8(241), nested.Attributes[0].Type)
	assert.Equal(t, want, nested.Attributes[0].Value)
	assert.Equal(t, want, flat.Attributes[0].Value)

	raw, err := flat.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	got := decoded.GetAttributes()
	strs := func(name string) []string {
		out := make([]string, 0, len(got[name]))
		for _, v := range got[name] {
			out = append(out, v.String())
		}
		return out
	}
	assert.Equal(t, []string{"2001:db8::/40"}, strs(n("rule-bmr-rule-ipv6-prefix")))
	assert.Equal(t, []string{"192.0.2.0/24"}, strs(n("rule-bmr-rule-ipv4-prefix")))
	assert.Equal(t, []string{"2001:db8:1::/48", "2001:db8:2::/48"}, strs(n("rule-fmr-rule-ipv6-prefix")))
	assert.Equal(t, []string{"198.51.100.0/24", "203.0.113.0/24"}, strs(n("rule-fmr-rule-ipv4-prefix")))
	assert.Equal(t, []string{"2001:db8:ffff::1", "2001:db8:fffe::1"}, strs(n("br")))
	require.Len(t, got[n("rule-bmr-ea-length")], 1)
	assert.Equal(t, uint32(16), got[n("rule-bmr-ea-length")][0].Decoded())
	require.Len(t, got[n("rule-fmr-ea-length")], 2)
	assert.Equal(t, uint32(16), got[n("rule-fmr-ea-length")][0].Decoded())
	assert.Equal(t, uint32(8), got[n("rule-fmr-ea-length")][1].Decoded())
	assert.Equal(t, uint32(4), got[n("portparams-psid-offset")][0].Decoded())
	assert.Equal(t, uint32(6), got[n("portparams-psid-len")][0].Decoded())
	assert.Equal(t, uint32(21), got[n("portparams-psid")][0].Decoded())
	assert.Len(t, got, len(flatIn))

	back := make(map[string][]any, len(got))
	for name, vals := range got {
		for _, v := range vals {
			back[name] = append(back[name], v.Decoded())
		}
	}
	again := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, again.SetAttributes(back))
	require.Len(t, again.Attributes, 1)
	assert.Equal(t, want, again.Attributes[0].Value)
}

func TestSoftwire46ConfigurationMapT(t *testing.T) {
	n := func(s string) string {
		return fmt.Sprintf("softwire46-configuration-softwire46-map-t-softwire46-%s", s)
	}

	dict, err := NewDefault()
	require.NoError(t, err)

	want := []byte{
		9,
		2, 85,
		4, 25,
		10, 9, 0, 40, 0x20, 0x01, 0x0d, 0xb8, 0x00,
		11, 8, 0, 24, 192, 0, 2, 0,
		12, 6, 0, 0, 0, 16,
		5, 26,
		10, 10, 0, 48, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01,
		11, 8, 0, 24, 198, 51, 100, 0,
		12, 6, 0, 0, 0, 16,
		7, 12, 0, 64, 0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 0,
		9, 20,
		15, 6, 0, 0, 0, 4,
		16, 6, 0, 0, 0, 6,
		17, 6, 0, 0, 0, 21,
	}

	nested := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, nested.AddAttributeByName("softwire46-configuration", map[string]any{
		"softwire46-configuration-softwire46-map-t": map[string]any{
			n("rule-bmr"): map[string]any{
				n("rule-bmr-rule-ipv6-prefix"): "2001:db8::/40",
				n("rule-bmr-rule-ipv4-prefix"): "192.0.2.0/24",
				n("rule-bmr-ea-length"):        uint32(16),
			},
			n("rule-fmr"): []any{
				map[string]any{
					n("rule-fmr-rule-ipv6-prefix"): "2001:db8:1::/48",
					n("rule-fmr-rule-ipv4-prefix"): "198.51.100.0/24",
					n("rule-fmr-ea-length"):        uint32(16),
				},
			},
			n("dmr"): "2001:db8:ffff::/64",
			n("portparams"): map[string]any{
				n("portparams-psid-offset"): uint32(4),
				n("portparams-psid-len"):    uint32(6),
				n("portparams-psid"):        uint32(21),
			},
		},
	}))

	flatIn := map[string][]any{
		n("rule-bmr-rule-ipv6-prefix"): {"2001:db8::/40"},
		n("rule-bmr-rule-ipv4-prefix"): {"192.0.2.0/24"},
		n("rule-bmr-ea-length"):        {uint32(16)},
		n("rule-fmr-rule-ipv6-prefix"): {"2001:db8:1::/48"},
		n("rule-fmr-rule-ipv4-prefix"): {"198.51.100.0/24"},
		n("rule-fmr-ea-length"):        {uint32(16)},
		n("dmr"):                       {"2001:db8:ffff::/64"},
		n("portparams-psid-offset"):    {uint32(4)},
		n("portparams-psid-len"):       {uint32(6)},
		n("portparams-psid"):           {uint32(21)},
	}
	flat := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, flat.SetAttributes(flatIn))

	require.Len(t, nested.Attributes, 1)
	require.Len(t, flat.Attributes, 1)
	assert.Equal(t, uint8(241), nested.Attributes[0].Type)
	assert.Equal(t, want, nested.Attributes[0].Value)
	assert.Equal(t, want, flat.Attributes[0].Value)

	raw, err := flat.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	got := decoded.GetAttributes()
	require.Len(t, got[n("dmr")], 1)
	assert.Equal(t, "2001:db8:ffff::/64", got[n("dmr")][0].String())
	require.Len(t, got[n("rule-bmr-rule-ipv6-prefix")], 1)
	assert.Equal(t, "2001:db8::/40", got[n("rule-bmr-rule-ipv6-prefix")][0].String())
	require.Len(t, got[n("rule-bmr-rule-ipv4-prefix")], 1)
	assert.Equal(t, "192.0.2.0/24", got[n("rule-bmr-rule-ipv4-prefix")][0].String())
	require.Len(t, got[n("rule-bmr-ea-length")], 1)
	assert.Equal(t, uint32(16), got[n("rule-bmr-ea-length")][0].Decoded())
	require.Len(t, got[n("rule-fmr-rule-ipv6-prefix")], 1)
	assert.Equal(t, "2001:db8:1::/48", got[n("rule-fmr-rule-ipv6-prefix")][0].String())
	require.Len(t, got[n("rule-fmr-rule-ipv4-prefix")], 1)
	assert.Equal(t, "198.51.100.0/24", got[n("rule-fmr-rule-ipv4-prefix")][0].String())
	require.Len(t, got[n("rule-fmr-ea-length")], 1)
	assert.Equal(t, uint32(16), got[n("rule-fmr-ea-length")][0].Decoded())
	assert.Equal(t, uint32(4), got[n("portparams-psid-offset")][0].Decoded())
	assert.Equal(t, uint32(6), got[n("portparams-psid-len")][0].Decoded())
	assert.Equal(t, uint32(21), got[n("portparams-psid")][0].Decoded())
	assert.Len(t, got, len(flatIn))

	back := make(map[string][]any, len(got))
	for name, vals := range got {
		for _, v := range vals {
			back[name] = append(back[name], v.Decoded())
		}
	}
	again := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, again.SetAttributes(back))
	require.Len(t, again.Attributes, 1)
	assert.Equal(t, want, again.Attributes[0].Value)
}

func TestSoftwire46ConfigurationLightweight4over6(t *testing.T) {
	n := func(s string) string {
		return fmt.Sprintf("softwire46-configuration-softwire46-lightweight-4over6-softwire46-%s", s)
	}

	dict, err := NewDefault()
	require.NoError(t, err)

	want := []byte{
		9,
		3, 77,
		6, 18, 0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		6, 18, 0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
		8, 19,
		13, 6, 192, 0, 2, 10,
		14, 11, 0, 56, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00,
		9, 20,
		15, 6, 0, 0, 0, 4,
		16, 6, 0, 0, 0, 6,
		17, 6, 0, 0, 0, 21,
	}

	nested := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, nested.AddAttributeByName("softwire46-configuration", map[string]any{
		"softwire46-configuration-softwire46-lightweight-4over6": map[string]any{
			n("br"): []any{"2001:db8:ffff::1", "2001:db8:ffff::2"},
			n("v4v6bind"): map[string]any{
				n("v4v6bind-ipv4-address"):     "192.0.2.10",
				n("v4v6bind-bind-ipv6-prefix"): "2001:db8:1::/56",
			},
			n("portparams"): map[string]any{
				n("portparams-psid-offset"): uint32(4),
				n("portparams-psid-len"):    uint32(6),
				n("portparams-psid"):        uint32(21),
			},
		},
	}))

	flatIn := map[string][]any{
		n("br"):                        {"2001:db8:ffff::1", "2001:db8:ffff::2"},
		n("v4v6bind-ipv4-address"):     {"192.0.2.10"},
		n("v4v6bind-bind-ipv6-prefix"): {"2001:db8:1::/56"},
		n("portparams-psid-offset"):    {uint32(4)},
		n("portparams-psid-len"):       {uint32(6)},
		n("portparams-psid"):           {uint32(21)},
	}
	flat := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, flat.SetAttributes(flatIn))

	require.Len(t, nested.Attributes, 1)
	require.Len(t, flat.Attributes, 1)
	assert.Equal(t, uint8(241), nested.Attributes[0].Type)
	assert.Equal(t, want, nested.Attributes[0].Value)
	assert.Equal(t, want, flat.Attributes[0].Value)

	raw, err := flat.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	got := decoded.GetAttributes()
	require.Len(t, got[n("br")], 2)
	assert.Equal(t, "2001:db8:ffff::1", got[n("br")][0].String())
	assert.Equal(t, "2001:db8:ffff::2", got[n("br")][1].String())
	require.Len(t, got[n("v4v6bind-ipv4-address")], 1)
	assert.Equal(t, "192.0.2.10", got[n("v4v6bind-ipv4-address")][0].String())
	require.Len(t, got[n("v4v6bind-bind-ipv6-prefix")], 1)
	assert.Equal(t, "2001:db8:1::/56", got[n("v4v6bind-bind-ipv6-prefix")][0].String())
	require.Len(t, got[n("portparams-psid-offset")], 1)
	assert.Equal(t, uint32(4), got[n("portparams-psid-offset")][0].Decoded())
	require.Len(t, got[n("portparams-psid-len")], 1)
	assert.Equal(t, uint32(6), got[n("portparams-psid-len")][0].Decoded())
	require.Len(t, got[n("portparams-psid")], 1)
	assert.Equal(t, uint32(21), got[n("portparams-psid")][0].Decoded())
	assert.Len(t, got, len(flatIn))

	back := make(map[string][]any, len(got))
	for name, vals := range got {
		for _, v := range vals {
			back[name] = append(back[name], v.Decoded())
		}
	}
	again := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, again.SetAttributes(back))
	require.Len(t, again.Attributes, 1)
	assert.Equal(t, want, again.Attributes[0].Value)
}

func TestSoftwire46Priority(t *testing.T) {
	const name = "softwire46-priority-softwire46-option-code"

	dict, err := NewDefault()
	require.NoError(t, err)

	want := []byte{
		10,
		18, 6, 0, 0, 0, 144,
		18, 6, 0, 0, 0, 1,
	}

	flat := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, flat.SetAttributes(map[string][]any{name: {"ds-lite", "map-e"}}))

	nested := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, nested.AddAttributeByName("softwire46-priority", map[string]any{
		name: []any{"ds-lite", "map-e"},
	}))

	require.Len(t, flat.Attributes, 1)
	require.Len(t, nested.Attributes, 1)
	assert.Equal(t, uint8(241), flat.Attributes[0].Type)
	assert.Equal(t, want, flat.Attributes[0].Value)
	assert.Equal(t, want, nested.Attributes[0].Value)

	raw, err := flat.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	got := decoded.GetAttributes()
	require.Len(t, got[name], 2)
	assert.Equal(t, "ds-lite", got[name][0].String())
	assert.Equal(t, "map-e", got[name][1].String())
	assert.Len(t, got, 1)
}

func TestSoftwire46Multicast(t *testing.T) {
	const asm = "softwire46-multicast-asm-prefix64"
	const u = "softwire46-multicast-u-prefix64"

	dict, err := NewDefault()
	require.NoError(t, err)

	want := []byte{
		11,
		19, 16, 0, 96, 0x20, 0x01, 0x0d, 0xb8, 0xff, 0x00, 0, 0, 0, 0, 0, 0,
		21, 12, 0, 64, 0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0,
	}

	flat := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, flat.SetAttributes(map[string][]any{
		asm: {"2001:db8:ff00::/96"},
		u:   {"2001:db8:100::/64"},
	}))

	require.Len(t, flat.Attributes, 1)
	assert.Equal(t, uint8(241), flat.Attributes[0].Type)
	assert.Equal(t, want, flat.Attributes[0].Value)

	raw, err := flat.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	got := decoded.GetAttributes()
	require.Len(t, got[asm], 1)
	require.Len(t, got[u], 1)
	assert.Equal(t, "2001:db8:ff00::/96", got[asm][0].String())
	assert.Equal(t, "2001:db8:100::/64", got[u][0].String())
	assert.Len(t, got, 2)
}

func TestStandardRFCAttributes(t *testing.T) {
	assert.NotNil(t, StandardRFCAttributes)
	assert.NotEmpty(t, StandardRFCAttributes)

	// Check some well-known attributes
	nameMap := make(map[string]*AttributeDefinition)
	idMap := make(map[uint32]*AttributeDefinition)

	for _, attr := range StandardRFCAttributes {
		nameMap[attr.Name] = attr
		idMap[attr.ID] = attr
	}

	// Verify User-Name (ID 1)
	userNameAttr, exists := idMap[1]
	assert.True(t, exists, "user-name attribute should exist")
	if exists {
		assert.Equal(t, "user-name", userNameAttr.Name)
		assert.Equal(t, DataTypeString, userNameAttr.DataType)
	}

	// Verify User-Password (ID 2)
	userPassAttr, exists := idMap[2]
	assert.True(t, exists, "user-password attribute should exist")
	if exists {
		assert.Equal(t, "user-password", userPassAttr.Name)
		assert.Equal(t, DataTypeString, userPassAttr.DataType)
		assert.Equal(t, EncryptionUserPassword, userPassAttr.Encryption)
	}

	// Verify NAS-IP-Address (ID 4)
	nasIPAttr, exists := idMap[4]
	assert.True(t, exists, "nas-ip-address attribute should exist")
	if exists {
		assert.Equal(t, "nas-ip-address", nasIPAttr.Name)
		assert.Equal(t, DataTypeIPAddr, nasIPAttr.DataType)
	}

	// Verify Framed-IP-Address (ID 8)
	framedIPAttr, exists := idMap[8]
	assert.True(t, exists, "framed-ip-address attribute should exist")
	if exists {
		assert.Equal(t, "framed-ip-address", framedIPAttr.Name)
		assert.Equal(t, DataTypeIPAddr, framedIPAttr.DataType)
	}
}

func TestNoDuplicateStandardAttributeIDs(t *testing.T) {
	seen := make(map[uint32]string)

	for _, attr := range StandardRFCAttributes {
		if existing, exists := seen[attr.ID]; exists {
			t.Errorf("Duplicate attribute ID %d: %s and %s", attr.ID, existing, attr.Name)
		}
		seen[attr.ID] = attr.Name
	}
}

func TestNoDuplicateStandardAttributeNames(t *testing.T) {
	seen := make(map[string]uint32)

	for _, attr := range StandardRFCAttributes {
		if existing, exists := seen[attr.Name]; exists {
			t.Errorf("Duplicate attribute name %s: ID %d and %d", attr.Name, existing, attr.ID)
		}
		seen[attr.Name] = attr.ID
	}
}

// TestRFC6929ExtendedVendorSpecificCatchAll pins the RFC 6929 Section 4
// Extended-Vendor-Specific-1..6 definitions on 241.26 to 246.26, each the
// VendorID 0 catch-all of its base type in the default dictionary.
func TestRFC6929ExtendedVendorSpecificCatchAll(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	for i := range 6 {
		base := uint8(241 + i)
		name := fmt.Sprintf("extended-vendor-specific-%d", i+1)
		def, ok := dict.LookupStandardByName(name)
		require.True(t, ok, name)
		assert.Equal(t, &AttributeDefinition{
			ID:       extID(base, EVSExtendedType),
			Name:     name,
			DataType: DataTypeEVS,
			Extended: true,
		}, def)
		assert.Same(t, def, dict.evsByKey[evsKey{extID(base, EVSExtendedType), 0, 0}], name)
	}
}

// TestIANAEnumeratedValues pins the IANA enumerated values added to existing
// attributes, including the RFC 5580 location-information-entity values.
func TestIANAEnumeratedValues(t *testing.T) {
	byName := make(map[string]*AttributeDefinition)
	for _, a := range StandardRFCAttributes {
		byName[a.Name] = a
	}
	location := byName["location-information"]
	require.NotNil(t, location)
	entity, ok := location.LookupChildByName("location-information-entity")
	require.True(t, ok)

	cases := []struct {
		def    *AttributeDefinition
		values map[string]uint32
	}{
		{
			def: byName["service-type"],
			values: map[string]uint32{
				"voice":                    12,
				"fax":                      13,
				"modem-relay":              14,
				"iapp-register":            15,
				"iapp-ap-check":            16,
				"additional-authorization": 19,
			},
		},
		{
			def:    byName["framed-protocol"],
			values: map[string]uint32{"gprs-pdp-context": 7},
		},
		{
			def: byName["acct-status-type"],
			values: map[string]uint32{
				"subsystem-on":  18,
				"subsystem-off": 19,
			},
		},
		{
			def:    byName["acct-terminate-cause"],
			values: map[string]uint32{"lost-power": 23},
		},
		{
			def: byName["nas-port-type"],
			values: map[string]uint32{
				"wireless-cdma2000":                22,
				"wireless-umts":                    23,
				"wireless-1x-ev":                   24,
				"iapp":                             25,
				"fttp-fiber-to-the-premises":       26,
				"wireless-ieee-802.16":             27,
				"wireless-ieee-802.20":             28,
				"wireless-ieee-802.22":             29,
				"xpon-passive-optical-network":     35,
				"wireless-xgp":                     36,
				"wimax-pre-release-8-iwk-function": 37,
				"wimax-wifi-iwk":                   38,
				"wimax-sff":                        39,
				"wimax-ha-lma":                     40,
				"wimax-dhcp":                       41,
				"wimax-lbs":                        42,
				"wimax-wvs":                        43,
			},
		},
		{
			def: entity,
			values: map[string]uint32{
				"location-of-the-users-client-device": 0,
				"location-of-the-radius-client":       1,
			},
		},
	}
	for _, tc := range cases {
		require.NotNil(t, tc.def)
		for name, want := range tc.values {
			got, ok := tc.def.Values[name]
			assert.True(t, ok, "%s: missing value %q", tc.def.Name, name)
			assert.Equal(t, want, got, "%s: value %q", tc.def.Name, name)
		}
	}
}

func TestIPv4PrefixAttributes(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	for _, name := range []string{"pmip6-home-ipv4-hoa", "pmip6-visited-ipv4-hoa"} {
		t.Run(name, func(t *testing.T) {
			pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
			require.NoError(t, pkt.AddAttributeByName(name, "10.0.0.0/8"))
			require.NoError(t, pkt.AddAttributeByName(name, []byte{0, 8, 10, 0, 0, 0}))

			raw, err := pkt.Encode()
			require.NoError(t, err)
			decoded, err := Decode(raw)
			require.NoError(t, err)
			decoded.Dict = dict

			vals := decoded.GetAttribute(name)
			require.Len(t, vals, 2)
			assert.Equal(t, "10.0.0.0/8", vals[0].String())
			assert.Equal(t, "10.0.0.0/8", vals[1].String())
		})
	}
}

func TestIANANasPortTypeDecodesName(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
	require.NoError(t, pkt.AddAttributeByName("nas-port-type", uint32(35)))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("nas-port-type")
	require.Len(t, vals, 1)
	assert.Equal(t, "xpon-passive-optical-network", vals[0].String())
}

// TestRFC7499FragStatusRoundTrip confirms Frag-Status (241.1) is carried in the
// RFC 6929 short form and decodes its value name back.
func TestRFC7499FragStatusRoundTrip(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
	require.NoError(t, pkt.AddAttributeByName("frag-status", "more-data-pending"))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	require.Len(t, raw, 20+7)
	assert.Equal(t, []byte{0xf1, 0x07, 0x01, 0x00, 0x00, 0x00, 0x02}, raw[20:27])

	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("frag-status")
	require.Len(t, vals, 1)
	assert.Equal(t, "more-data-pending", vals[0].String())
}

// TestRFC7499ProxyStateLengthRoundTrip confirms Proxy-State-Length (241.2) is carried
// in the RFC 6929 short form as a 4-octet integer.
func TestRFC7499ProxyStateLengthRoundTrip(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
	require.NoError(t, pkt.AddAttributeByName("proxy-state-length", 300))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	require.Len(t, raw, 20+7)
	assert.Equal(t, []byte{0xf1, 0x07, 0x02, 0x00, 0x00, 0x01, 0x2c}, raw[20:27])

	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("proxy-state-length")
	require.Len(t, vals, 1)
	assert.Equal(t, "300", vals[0].String())
}

// TestRFC8559OperatorNASIdentifierRoundTrip confirms Operator-NAS-Identifier (241.8) is
// carried in the RFC 6929 short form as opaque octets.
func TestRFC8559OperatorNASIdentifierRoundTrip(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	want := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
	require.NoError(t, pkt.AddAttributeByName("operator-nas-identifier", want))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	require.Len(t, raw, 20+19)
	assert.Equal(t, []byte{
		0xf1, 0x13, 0x08,
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	}, raw[20:39])

	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("operator-nas-identifier")
	require.Len(t, vals, 1)
	assert.Equal(t, want, vals[0].Value)
}

// TestRFC10065UserAccessGroupIDRoundTrip confirms User-Access-Group-ID (241.12) may repeat
// and each instance is carried in the RFC 6929 short form as opaque octets, in order.
func TestRFC10065UserAccessGroupIDRoundTrip(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	first := []byte{0xaa, 0xbb}
	second := []byte{0xcc, 0xdd, 0xee}
	pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
	require.NoError(t, pkt.AddAttributeByName("user-access-group-id", first))
	require.NoError(t, pkt.AddAttributeByName("user-access-group-id", second))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	require.Len(t, raw, 20+5+6)
	assert.Equal(t, []byte{
		0xf1, 0x05, 0x0c, 0xaa, 0xbb,
		0xf1, 0x06, 0x0c, 0xcc, 0xdd, 0xee,
	}, raw[20:31])

	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("user-access-group-id")
	require.Len(t, vals, 2)
	assert.Equal(t, first, vals[0].Value)
	assert.Equal(t, second, vals[1].Value)
}

// TestRFC7833SAMLAssertionFragmentation confirms SAML-Assertion (245.1) splits a 600
// octet value into 251, 251 and 98 octet long extended fragments, sets the More flag
// on all but the last, and reassembles to the original string.
func TestRFC7833SAMLAssertionFragmentation(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	want := strings.Repeat("a", 600)
	pkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
	require.NoError(t, pkt.AddAttributeByName("saml-assertion", want))

	require.Len(t, pkt.Attributes, 3)
	sizes := []int{251, 251, 98}
	more := []byte{LongExtendedMoreBit, LongExtendedMoreBit, 0}
	for i, attr := range pkt.Attributes {
		assert.Equal(t, uint8(245), attr.Type)
		assert.Equal(t, uint8(1), attr.Value[0])
		assert.Equal(t, more[i], attr.Value[1])
		assert.Len(t, attr.Value[2:], sizes[i])
	}

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("saml-assertion")
	require.Len(t, vals, 1)
	assert.Equal(t, want, string(vals[0].Value))
}

// TestRFC7833SAMLProtocolFragmentation confirms SAML-Protocol (245.2) splits a 300
// octet value into 251 and 49 octet long extended fragments, sets the More flag on
// the first only, and reassembles to the original string.
func TestRFC7833SAMLProtocolFragmentation(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	want := strings.Repeat("b", 300)
	pkt := NewPacketWithDictionary(CodeAccessRequest, 8, dict)
	require.NoError(t, pkt.AddAttributeByName("saml-protocol", want))

	require.Len(t, pkt.Attributes, 2)
	sizes := []int{251, 49}
	more := []byte{LongExtendedMoreBit, 0}
	for i, attr := range pkt.Attributes {
		assert.Equal(t, uint8(245), attr.Type)
		assert.Equal(t, uint8(2), attr.Value[0])
		assert.Equal(t, more[i], attr.Value[1])
		assert.Len(t, attr.Value[2:], sizes[i])
	}

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("saml-protocol")
	require.Len(t, vals, 1)
	assert.Equal(t, want, vals[0].String())
	assert.Equal(t, want, vals[0].Decoded())
}

// TestRFC9445DHCPv6OptionsFragmentation confirms DHCPv6-Options (245.3) splits a 400
// octet value into 251 and 149 octet long extended fragments, sets the More flag on
// the first only, and reassembles to the original octets.
func TestRFC9445DHCPv6OptionsFragmentation(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	want := make([]byte, 400)
	for i := range want {
		want[i] = byte(i*7 + 3)
	}
	pkt := NewPacketWithDictionary(CodeAccessRequest, 9, dict)
	require.NoError(t, pkt.AddAttributeByName("dhcpv6-options", want))

	require.Len(t, pkt.Attributes, 2)
	sizes := []int{251, 149}
	more := []byte{LongExtendedMoreBit, 0}
	for i, attr := range pkt.Attributes {
		assert.Equal(t, uint8(245), attr.Type)
		assert.Equal(t, uint8(3), attr.Value[0])
		assert.Equal(t, more[i], attr.Value[1])
		assert.Len(t, attr.Value[2:], sizes[i])
	}

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("dhcpv6-options")
	require.Len(t, vals, 1)
	assert.Equal(t, want, vals[0].Value)
}

// TestRFC9445DHCPv4OptionsFragmentation confirms DHCPv4-Options (245.4) splits a 400
// octet value into 251 and 149 octet long extended fragments, sets the More flag on
// the first only, and reassembles to the original octets.
func TestRFC9445DHCPv4OptionsFragmentation(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	want := make([]byte, 400)
	for i := range want {
		want[i] = byte(i*11 + 5)
	}
	pkt := NewPacketWithDictionary(CodeAccessRequest, 10, dict)
	require.NoError(t, pkt.AddAttributeByName("dhcpv4-options", want))

	require.Len(t, pkt.Attributes, 2)
	sizes := []int{251, 149}
	more := []byte{LongExtendedMoreBit, 0}
	for i, attr := range pkt.Attributes {
		assert.Equal(t, uint8(245), attr.Type)
		assert.Equal(t, uint8(4), attr.Value[0])
		assert.Equal(t, more[i], attr.Value[1])
		assert.Len(t, attr.Value[2:], sizes[i])
	}

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	vals := decoded.GetAttribute("dhcpv4-options")
	require.Len(t, vals, 1)
	assert.Equal(t, want, vals[0].Value)
}

// TestOriginalPacketCodeAcceptsCodeNames checks that every packet code name
// is a value name of original-packet-code (RFC 7930), so
// AddAttributeByName("original-packet-code", code.String()) works.
func TestOriginalPacketCodeAcceptsCodeNames(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)
	def, ok := dict.LookupStandardByName("original-packet-code")
	require.True(t, ok)
	for name, code := range CodeByName {
		v, ok := def.Values[name]
		if assert.True(t, ok, name) {
			assert.Equal(t, uint32(code), v, name)
		}
	}
}

func TestFramedManagementProtocolName(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)
	def, ok := dict.LookupStandardByID(133)
	require.True(t, ok)
	assert.Equal(t, "framed-management-protocol", def.Name)
}

// TestIANATLVRequiredChildren covers the mandatory sub-TLVs of RFC 8045
// Section 3.1 and RFC 8658 Sections 3.1 to 3.3: a TLV missing one is refused
// on send, and a complete one is sent.
func TestIANATLVRequiredChildren(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	const (
		mapE     = "softwire46-configuration-softwire46-map-e"
		mapEBR   = "softwire46-configuration-softwire46-map-e-softwire46-br"
		bmrE     = "softwire46-configuration-softwire46-map-e-softwire46-rule-bmr"
		bmrEEA   = "softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-ea-length"
		bmrEIPv6 = "softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-rule-ipv6-prefix"
		mapT     = "softwire46-configuration-softwire46-map-t"
		mapTDMR  = "softwire46-configuration-softwire46-map-t-softwire46-dmr"
		bmrT     = "softwire46-configuration-softwire46-map-t-softwire46-rule-bmr"
		lw       = "softwire46-configuration-softwire46-lightweight-4over6"
		lwBR     = "softwire46-configuration-softwire46-lightweight-4over6-softwire46-br"
		lwBind   = "softwire46-configuration-softwire46-lightweight-4over6-softwire46-v4v6bind"
		lwBindV4 = "softwire46-configuration-softwire46-lightweight-4over6-softwire46-v4v6bind-ipv4-address"
		lwBindV6 = "softwire46-configuration-softwire46-lightweight-4over6-softwire46-v4v6bind-bind-ipv6-prefix"
		asm      = "softwire46-multicast-asm-prefix64"
		ssm      = "softwire46-multicast-ssm-prefix64"
		uni      = "softwire46-multicast-u-prefix64"
	)
	rule := func(prefix string) map[string]any {
		return map[string]any{
			fmt.Sprintf("%s-rule-ipv6-prefix", prefix): "2001:db8::/32",
			fmt.Sprintf("%s-rule-ipv4-prefix", prefix): "192.0.2.0/24",
			fmt.Sprintf("%s-ea-length", prefix):        uint32(16),
		}
	}

	for _, tc := range []struct {
		name    string
		attr    string
		value   map[string]any
		missing string
		oneOf   []string
	}{
		{
			name:    "limit-info without limit",
			attr:    "ip-port-limit-info",
			value:   map[string]any{"ip-port-limit-info-ip-port-type": uint32(6)},
			missing: "ip-port-limit-info-ip-port-limit",
		},
		{
			name:  "limit-info with limit",
			attr:  "ip-port-limit-info",
			value: map[string]any{"ip-port-limit-info-ip-port-limit": uint32(100)},
		},
		{
			name: "range without alloc",
			attr: "ip-port-range",
			value: map[string]any{
				"ip-port-range-ip-port-range-start": uint32(1024),
				"ip-port-range-ip-port-range-end":   uint32(2047),
			},
			missing: "ip-port-range-ip-port-alloc",
		},
		{
			name: "range allocation without end",
			attr: "ip-port-range",
			value: map[string]any{
				"ip-port-range-ip-port-alloc":       "allocation",
				"ip-port-range-ip-port-range-start": uint32(1024),
			},
			missing: "ip-port-range-ip-port-range-end",
		},
		{
			name:  "range deallocation of all ports",
			attr:  "ip-port-range",
			value: map[string]any{"ip-port-range-ip-port-alloc": "deallocation"},
		},
		{
			name: "forwarding map without external port",
			attr: "ip-port-forwarding-map",
			value: map[string]any{
				"ip-port-forwarding-map-ip-port-int-ipv4-addr": "192.0.2.10",
				"ip-port-forwarding-map-ip-port-int-port":      uint32(80),
			},
			missing: "ip-port-forwarding-map-ip-port-ext-port",
		},
		{
			name: "forwarding map without internal address",
			attr: "ip-port-forwarding-map",
			value: map[string]any{
				"ip-port-forwarding-map-ip-port-int-port": uint32(80),
				"ip-port-forwarding-map-ip-port-ext-port": uint32(8080),
			},
			oneOf: []string{"ip-port-forwarding-map-ip-port-int-ipv4-addr", "ip-port-forwarding-map-ip-port-int-ipv6-addr"},
		},
		{
			name: "forwarding map with internal IPv6 address",
			attr: "ip-port-forwarding-map",
			value: map[string]any{
				"ip-port-forwarding-map-ip-port-int-ipv6-addr": "2001:db8::10",
				"ip-port-forwarding-map-ip-port-int-port":      uint32(80),
				"ip-port-forwarding-map-ip-port-ext-port":      uint32(8080),
			},
		},
		{
			name:  "configuration without a mechanism",
			attr:  "softwire46-configuration",
			value: map[string]any{"99": []byte{1}},
			oneOf: []string{mapE, mapT, lw},
		},
		{
			name:    "map-e without BR",
			attr:    "softwire46-configuration",
			value:   map[string]any{mapE: map[string]any{bmrE: rule(bmrE)}},
			missing: mapEBR,
		},
		{
			name: "map-e rule without IPv6 prefix",
			attr: "softwire46-configuration",
			value: map[string]any{mapE: map[string]any{
				bmrE:   map[string]any{bmrEEA: uint32(16)},
				mapEBR: []any{"2001:db8::1"},
			}},
			missing: bmrEIPv6,
		},
		{
			name: "complete map-e",
			attr: "softwire46-configuration",
			value: map[string]any{mapE: map[string]any{
				bmrE:   rule(bmrE),
				mapEBR: []any{"2001:db8::1"},
			}},
		},
		{
			name:    "map-t without DMR",
			attr:    "softwire46-configuration",
			value:   map[string]any{mapT: map[string]any{bmrT: rule(bmrT)}},
			missing: mapTDMR,
		},
		{
			name:    "map-t without BMR",
			attr:    "softwire46-configuration",
			value:   map[string]any{mapT: map[string]any{mapTDMR: "2001:db8:ffff::/64"}},
			missing: bmrT,
		},
		{
			name:    "lightweight 4over6 without binding",
			attr:    "softwire46-configuration",
			value:   map[string]any{lw: map[string]any{lwBR: []any{"2001:db8::1"}}},
			missing: lwBind,
		},
		{
			name: "complete lightweight 4over6",
			attr: "softwire46-configuration",
			value: map[string]any{lw: map[string]any{
				lwBR: []any{"2001:db8::1"},
				lwBind: map[string]any{
					lwBindV4: "192.0.2.1",
					lwBindV6: "2001:db8:1::/48",
				},
			}},
		},
		{
			name:    "priority without option code",
			attr:    "softwire46-priority",
			value:   map[string]any{"99": []byte{1}},
			missing: "softwire46-priority-softwire46-option-code",
		},
		{
			name:  "multicast without ASM or SSM prefix",
			attr:  "softwire46-multicast",
			value: map[string]any{uni: "2001:db8::/32"},
			oneOf: []string{asm, ssm},
		},
		{
			name:    "multicast SSM without unicast prefix",
			attr:    "softwire46-multicast",
			value:   map[string]any{ssm: "ff3e::/96"},
			missing: uni,
		},
		{
			name:  "multicast ASM only",
			attr:  "softwire46-multicast",
			value: map[string]any{asm: "ff0e::/96"},
		},
		{
			name:  "multicast SSM with unicast prefix",
			attr:  "softwire46-multicast",
			value: map[string]any{ssm: "ff3e::/96", uni: "2001:db8::/32"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
			err := pkt.AddAttributeByName(tc.attr, tc.value)
			switch {
			case tc.missing != "":
				assert.ErrorContains(t, err, fmt.Sprintf("missing required child %q", tc.missing))
				assert.Empty(t, pkt.Attributes)
			case tc.oneOf != nil:
				quoted := make([]string, len(tc.oneOf))
				for i, name := range tc.oneOf {
					quoted[i] = fmt.Sprintf("%q", name)
				}
				assert.ErrorContains(t, err, fmt.Sprintf("requires one of %s", strings.Join(quoted, ", ")))
				assert.Empty(t, pkt.Attributes)
			default:
				require.NoError(t, err)
				assert.Len(t, pkt.Attributes, 1)
			}
		})
	}
}
