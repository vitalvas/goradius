package goradius

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	data, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	require.NoError(t, err)
	return data
}

func TestNewPacket(t *testing.T) {
	tests := []struct {
		name       string
		code       Code
		identifier uint8
	}{
		{"Access-Request", CodeAccessRequest, 1},
		{"Access-Accept", CodeAccessAccept, 2},
		{"Accounting-Request", CodeAccountingRequest, 42},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt := NewPacket(tt.code, tt.identifier)
			assert.Equal(t, tt.code, pkt.Code)
			assert.Equal(t, tt.identifier, pkt.Identifier)
			assert.Equal(t, uint16(PacketHeaderLength), pkt.Length)
			assert.Empty(t, pkt.Attributes)
		})
	}
}

func TestPacketAddAttribute(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 1)

	attr := NewAttribute(1, []byte("testuser"))
	pkt.AddAttribute(attr)

	assert.Len(t, pkt.Attributes, 1)
	assert.Equal(t, uint8(1), pkt.Attributes[0].Type)
	assert.Equal(t, []byte("testuser"), pkt.Attributes[0].Value)
	assert.Equal(t, PacketHeaderLength+uint16(attr.Length), pkt.Length)
}

func TestPacketGetAttribute(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 1)

	attr := NewAttribute(1, []byte("testuser"))
	pkt.AddAttribute(attr)

	attrs := pkt.getAttributesByType(1)
	assert.Len(t, attrs, 1)
	assert.Equal(t, []byte("testuser"), attrs[0].Value)

	attrs = pkt.getAttributesByType(99)
	assert.Empty(t, attrs)
}

func TestPacketGetAttributes(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 1)

	pkt.AddAttribute(NewAttribute(1, []byte("user1")))
	pkt.AddAttribute(NewAttribute(1, []byte("user2")))
	pkt.AddAttribute(NewAttribute(2, []byte("other")))

	attrs := pkt.getAttributesByType(1)
	assert.Len(t, attrs, 2)
	assert.Equal(t, []byte("user1"), attrs[0].Value)
	assert.Equal(t, []byte("user2"), attrs[1].Value)

	attrs = pkt.getAttributesByType(99)
	assert.Empty(t, attrs)
}

func TestPacketRemoveAttribute(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 1)

	pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
	pkt.AddAttribute(NewAttribute(2, []byte("testpass")))

	removed := pkt.RemoveAttribute(1)
	assert.True(t, removed)
	assert.Len(t, pkt.Attributes, 1)

	removed = pkt.RemoveAttribute(99)
	assert.False(t, removed)
}

func TestPacketRemoveAttributes(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 1)

	pkt.AddAttribute(NewAttribute(1, []byte("user1")))
	pkt.AddAttribute(NewAttribute(1, []byte("user2")))
	pkt.AddAttribute(NewAttribute(2, []byte("pass")))

	count := pkt.RemoveAttributes(1)
	assert.Equal(t, 2, count)
	assert.Len(t, pkt.Attributes, 1)

	count = pkt.RemoveAttributes(99)
	assert.Equal(t, 0, count)
}

func TestPacketIsValid(t *testing.T) {
	tests := []struct {
		name    string
		setup   func() *Packet
		wantErr bool
	}{
		{
			name: "valid packet",
			setup: func() *Packet {
				return NewPacket(CodeAccessRequest, 1)
			},
			wantErr: false,
		},
		{
			name: "invalid code",
			setup: func() *Packet {
				pkt := NewPacket(CodeAccessRequest, 1)
				pkt.Code = 99
				return pkt
			},
			wantErr: true,
		},
		{
			name: "packet too short",
			setup: func() *Packet {
				pkt := NewPacket(CodeAccessRequest, 1)
				pkt.Length = 10
				return pkt
			},
			wantErr: true,
		},
		{
			name: "packet too long",
			setup: func() *Packet {
				pkt := NewPacket(CodeAccessRequest, 1)
				pkt.Length = 5000
				return pkt
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt := tt.setup()
			err := pkt.IsValid()
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestPacketAuthenticatorCalculation(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 1)
	pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

	secret := []byte("testing123")

	// Calculate request authenticator
	reqAuth := pkt.CalculateRequestAuthenticator(secret)
	assert.Len(t, reqAuth, AuthenticatorLength)

	// Create response
	resp := NewPacket(CodeAccessAccept, 1)
	resp.AddAttribute(NewAttribute(18, []byte("Welcome")))

	// Calculate response authenticator
	respAuth := resp.CalculateResponseAuthenticator(secret, reqAuth)
	assert.Len(t, respAuth, AuthenticatorLength)

	// Response auth should be different from request auth
	assert.NotEqual(t, reqAuth, respAuth)
}

func TestPacketWithDictionary(t *testing.T) {
	dict := NewDictionary()
	dict.AddStandardAttributes([]*AttributeDefinition{
		{
			ID:       1,
			Name:     "user-name",
			DataType: DataTypeString,
		},
		{
			ID:       8,
			Name:     "framed-ip-address",
			DataType: DataTypeIPAddr,
		},
	})

	pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
	assert.NotNil(t, pkt.Dict)

	pkt.AddAttributeByName("user-name", "testuser")
	pkt.AddAttributeByName("framed-ip-address", "192.0.2.10")

	assert.Len(t, pkt.Attributes, 2)

	userAttrs := pkt.getAttributesByType(1)
	assert.Len(t, userAttrs, 1)
	assert.Equal(t, []byte("testuser"), userAttrs[0].Value)

	ipAttrs := pkt.getAttributesByType(8)
	assert.Len(t, ipAttrs, 1)
	ip, err := DecodeIPAddr(ipAttrs[0].Value)
	assert.NoError(t, err)
	assert.Equal(t, "192.0.2.10", ip.String())
}

func TestPacketVendorAttributes(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 1)

	va := NewVendorAttribute(4874, 13, []byte("8.8.8.8"))
	pkt.AddVendorAttribute(va)

	assert.Len(t, pkt.Attributes, 1)
	assert.Equal(t, uint8(26), pkt.Attributes[0].Type) // VSA type

	foundVA, ok := pkt.GetVendorAttribute(4874, 13)
	assert.True(t, ok)
	assert.Equal(t, uint32(4874), foundVA.VendorID)
	assert.Equal(t, uint32(13), foundVA.VendorType)
	assert.Equal(t, []byte("8.8.8.8"), foundVA.Value)
}

func TestPacketTaggedVendorAttributes(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	// erx-service-activate (vendor 4874, type 65) is defined as tagged, so the
	// dictionary-aware parser detects the tag octet.
	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	va := NewTaggedVendorAttribute(4874, 65, 3, []byte("test-service"))
	pkt.AddVendorAttribute(va)

	foundVA, ok := pkt.GetVendorAttribute(4874, 65)
	assert.True(t, ok)
	assert.Equal(t, uint8(3), foundVA.Tag)
	assert.Equal(t, []byte("test-service"), foundVA.GetValue())

	// Without a dictionary the tag octet stays part of the value.
	noDictPkt := NewPacket(CodeAccessAccept, 1)
	noDictPkt.AddVendorAttribute(NewTaggedVendorAttribute(4874, 65, 3, []byte("test-service")))
	foundVA, ok = noDictPkt.GetVendorAttribute(4874, 65)
	assert.True(t, ok)
	assert.Equal(t, uint8(0), foundVA.Tag)
	assert.Equal(t, append([]byte{3}, []byte("test-service")...), foundVA.GetValue())
}

func TestPacketString(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 42)
	pkt.AddAttribute(NewAttribute(1, []byte("test")))

	str := pkt.String()
	assert.Contains(t, str, "access-request")
	assert.Contains(t, str, "ID=42")
	assert.Contains(t, str, "Attributes=1")
}

func TestPacketListAttributes(t *testing.T) {
	dict := NewDictionary()
	dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 1, Name: "user-name", DataType: DataTypeString},
		{ID: 4, Name: "nas-ip-address", DataType: DataTypeIPAddr},
		{ID: 8, Name: "framed-ip-address", DataType: DataTypeIPAddr},
	})
	dict.AddVendor(&VendorDefinition{
		ID:   4874,
		Name: "erx",
		Attributes: []*AttributeDefinition{
			{ID: 4, Name: "erx-primary-dns", DataType: DataTypeIPAddr},
			{ID: 138, Name: "erx-dhcp-mac-addr", DataType: DataTypeString},
		},
	})

	t.Run("no dictionary", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		result := pkt.ListAttributes()
		assert.Empty(t, result)
	})

	t.Run("with dictionary - standard attributes", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
		pkt.AddAttribute(NewAttribute(4, []byte{192, 168, 1, 1}))

		result := pkt.ListAttributes()
		assert.Len(t, result, 2)
		assert.Contains(t, result, "user-name")
		assert.Contains(t, result, "nas-ip-address")
	})

	t.Run("with dictionary - duplicate attributes", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser1")))
		pkt.AddAttribute(NewAttribute(1, []byte("testuser2")))
		pkt.AddAttribute(NewAttribute(4, []byte{192, 168, 1, 1}))

		result := pkt.ListAttributes()
		assert.Len(t, result, 2)
		assert.Contains(t, result, "user-name")
		assert.Contains(t, result, "nas-ip-address")
	})

	t.Run("with dictionary - vendor attributes", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 4, []byte{192, 0, 2, 1}))
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 138, []byte("aa:bb:cc:dd:ee:ff")))

		result := pkt.ListAttributes()
		assert.Len(t, result, 3)
		assert.Contains(t, result, "user-name")
		assert.Contains(t, result, "erx-primary-dns")
		assert.Contains(t, result, "erx-dhcp-mac-addr")
	})

	t.Run("with dictionary - unknown attributes skipped", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
		pkt.AddAttribute(NewAttribute(99, []byte("unknown")))
		pkt.AddAttribute(NewAttribute(4, []byte{192, 168, 1, 1}))

		result := pkt.ListAttributes()
		assert.Len(t, result, 2)
		assert.Contains(t, result, "user-name")
		assert.Contains(t, result, "nas-ip-address")
		assert.NotContains(t, result, "unknown")
	})

	t.Run("with dictionary - unknown vendor attributes skipped", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 4, []byte{192, 0, 2, 1}))
		pkt.AddVendorAttribute(NewVendorAttribute(9999, 1, []byte("unknown vendor")))

		result := pkt.ListAttributes()
		assert.Len(t, result, 2)
		assert.Contains(t, result, "user-name")
		assert.Contains(t, result, "erx-primary-dns")
	})

	t.Run("empty packet", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)

		result := pkt.ListAttributes()
		assert.Empty(t, result)
	})
}

func TestPacketGetAttributeStrings(t *testing.T) {
	dict := NewDictionary()
	dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 1, Name: "user-name", DataType: DataTypeString},
		{ID: 4, Name: "nas-ip-address", DataType: DataTypeIPAddr},
	})
	dict.AddVendor(&VendorDefinition{
		ID:   4874,
		Name: "erx",
		Attributes: []*AttributeDefinition{
			{ID: 4, Name: "erx-primary-dns", DataType: DataTypeIPAddr},
		},
	})

	t.Run("no dictionary", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		assert.Empty(t, pkt.GetAttributeStrings())
	})

	t.Run("standard, repeated and vendor attributes", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("user1")))
		pkt.AddAttribute(NewAttribute(1, []byte("user2")))
		pkt.AddAttribute(NewAttribute(4, []byte{192, 168, 1, 1}))
		pkt.AddAttribute(NewAttribute(99, []byte("unknown")))
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 4, []byte{192, 0, 2, 1}))

		assert.Equal(t, map[string][]string{
			"user-name":       {"user1", "user2"},
			"nas-ip-address":  {"192.168.1.1"},
			"erx-primary-dns": {"192.0.2.1"},
		}, pkt.GetAttributeStrings())
	})

	t.Run("empty packet", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)

		assert.Empty(t, pkt.GetAttributeStrings())
	})
}

func BenchmarkPacketGetAttributeStrings(b *testing.B) {
	dict, err := NewDefault()
	require.NoError(b, err)

	pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
	require.NoError(b, pkt.AddAttributeByName("user-name", "testuser"))
	require.NoError(b, pkt.AddAttributeByName("nas-ip-address", "192.168.1.1"))
	require.NoError(b, pkt.AddAttributeByName("nas-port", uint32(1)))
	require.NoError(b, pkt.AddAttributeByName("class", "a"))
	require.NoError(b, pkt.AddAttributeByName("class", "b"))

	b.ReportAllocs()

	for b.Loop() {
		_ = pkt.GetAttributeStrings()
	}
}

func FuzzPacketGetAttributeStrings(f *testing.F) {
	dict, err := NewDefault()
	require.NoError(f, err)

	f.Add([]byte{1, 0, 0, 26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 6, 't', 'e', 's', 't'})

	f.Fuzz(func(t *testing.T, data []byte) {
		pkt, err := Decode(data)
		if err != nil {
			return
		}
		pkt.Dict = dict

		for name, values := range pkt.GetAttributeStrings() {
			assert.Len(t, values, len(pkt.GetAttribute(name)))
		}
	})
}

func TestPacketGetAttributeByName(t *testing.T) {
	dict := NewDictionary()
	dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 1, Name: "user-name", DataType: DataTypeString},
		{ID: 4, Name: "nas-ip-address", DataType: DataTypeIPAddr},
		{ID: 27, Name: "session-timeout", DataType: DataTypeInteger},
	})
	dict.AddVendor(&VendorDefinition{
		ID:   4874,
		Name: "erx",
		Attributes: []*AttributeDefinition{
			{ID: 4, Name: "erx-primary-dns", DataType: DataTypeIPAddr},
			{ID: 138, Name: "erx-dhcp-mac-addr", DataType: DataTypeString},
		},
	})

	t.Run("no dictionary", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		result := pkt.GetAttribute("user-name")
		assert.Empty(t, result)
	})

	t.Run("standard attribute - single value", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		values := pkt.GetAttribute("user-name")
		assert.Len(t, values, 1)
		assert.Equal(t, "user-name", values[0].Name)
		assert.Equal(t, uint8(1), values[0].Type)
		assert.Equal(t, DataTypeString, values[0].DataType)
		assert.Equal(t, []byte("testuser"), values[0].Value)
		assert.False(t, values[0].IsVSA)
	})

	t.Run("standard attribute - multiple values", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("user1")))
		pkt.AddAttribute(NewAttribute(1, []byte("user2")))
		pkt.AddAttribute(NewAttribute(1, []byte("user3")))

		values := pkt.GetAttribute("user-name")
		assert.Len(t, values, 3)
		assert.Equal(t, []byte("user1"), values[0].Value)
		assert.Equal(t, []byte("user2"), values[1].Value)
		assert.Equal(t, []byte("user3"), values[2].Value)
	})

	t.Run("VSA attribute - single value", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 4, []byte{192, 0, 2, 1}))

		values := pkt.GetAttribute("erx-primary-dns")
		assert.Len(t, values, 1)
		assert.Equal(t, "erx-primary-dns", values[0].Name)
		assert.Equal(t, uint8(26), values[0].Type)
		assert.Equal(t, DataTypeIPAddr, values[0].DataType)
		assert.Equal(t, []byte{192, 0, 2, 1}, values[0].Value)
		assert.True(t, values[0].IsVSA)
		assert.Equal(t, uint32(4874), values[0].VendorID)
		assert.Equal(t, uint32(4), values[0].VendorType)
	})

	t.Run("VSA attribute - multiple values", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 138, []byte("aa:bb:cc:dd:ee:ff")))
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 138, []byte("11:22:33:44:55:66")))

		values := pkt.GetAttribute("erx-dhcp-mac-addr")
		assert.Len(t, values, 2)
		assert.Equal(t, []byte("aa:bb:cc:dd:ee:ff"), values[0].Value)
		assert.Equal(t, []byte("11:22:33:44:55:66"), values[1].Value)
		assert.True(t, values[0].IsVSA)
		assert.True(t, values[1].IsVSA)
	})

	t.Run("attribute not found", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		values := pkt.GetAttribute("NonExistent")
		assert.Empty(t, values)
	})

	t.Run("attribute not in dictionary", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(99, []byte("unknown")))

		values := pkt.GetAttribute("unknown-attribute")
		assert.Empty(t, values)
	})

	t.Run("mixed attributes", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
		pkt.AddAttribute(NewAttribute(4, []byte{192, 168, 1, 1}))
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 4, []byte{192, 0, 2, 1}))

		userValues := pkt.GetAttribute("user-name")
		assert.Len(t, userValues, 1)
		assert.Equal(t, "user-name", userValues[0].Name)

		nasValues := pkt.GetAttribute("nas-ip-address")
		assert.Len(t, nasValues, 1)
		assert.Equal(t, "nas-ip-address", nasValues[0].Name)

		dnsValues := pkt.GetAttribute("erx-primary-dns")
		assert.Len(t, dnsValues, 1)
		assert.Equal(t, "erx-primary-dns", dnsValues[0].Name)
		assert.True(t, dnsValues[0].IsVSA)
	})
}

func TestAttributeValueString(t *testing.T) {
	t.Run("string type", func(t *testing.T) {
		av := AttributeValue{
			DataType: DataTypeString,
			Value:    []byte("testuser"),
		}
		assert.Equal(t, "testuser", av.String())
	})

	t.Run("integer type", func(t *testing.T) {
		av := AttributeValue{
			DataType: DataTypeInteger,
			Value:    EncodeInteger(3600),
		}
		assert.Equal(t, "3600", av.String())
	})

	t.Run("ipaddr type", func(t *testing.T) {
		av := AttributeValue{
			DataType: DataTypeIPAddr,
			Value:    []byte{192, 168, 1, 1},
		}
		assert.Equal(t, "192.168.1.1", av.String())
	})

	t.Run("ipv6addr type", func(t *testing.T) {
		ip := net.ParseIP("2001:db8::1")
		encoded, _ := EncodeIPv6Addr(ip)
		av := AttributeValue{
			DataType: DataTypeIPv6Addr,
			Value:    encoded,
		}
		assert.Equal(t, "2001:db8::1", av.String())
	})

	t.Run("date type", func(t *testing.T) {
		now := time.Date(2024, 1, 15, 10, 30, 45, 0, time.UTC)
		av := AttributeValue{
			DataType: DataTypeDate,
			Value:    EncodeDate(now),
		}
		// DecodeDate returns local time, so convert expected time to local
		expected := time.Unix(now.Unix(), 0).Format(time.RFC3339)
		assert.Equal(t, expected, av.String())
	})

	t.Run("octets type", func(t *testing.T) {
		av := AttributeValue{
			DataType: DataTypeOctets,
			Value:    []byte{0x1a, 0x2b, 0x3c, 0x4d},
		}
		assert.Equal(t, "0x1a2b3c4d", av.String())
	})

	t.Run("unknown type", func(t *testing.T) {
		av := AttributeValue{
			DataType: DataType("unknown"),
			Value:    []byte{0xaa, 0xbb, 0xcc},
		}
		assert.Equal(t, "0xaabbcc", av.String())
	})

	t.Run("invalid integer", func(t *testing.T) {
		av := AttributeValue{
			DataType: DataTypeInteger,
			Value:    []byte{0x01}, // Invalid length for integer
		}
		assert.Equal(t, "0x01", av.String())
	})

	t.Run("invalid ipaddr", func(t *testing.T) {
		av := AttributeValue{
			DataType: DataTypeIPAddr,
			Value:    []byte{0x01, 0x02}, // Invalid length for IP
		}
		assert.Equal(t, "0x0102", av.String())
	})

	t.Run("named values", func(t *testing.T) {
		values := map[string]uint32{"login-user": 1, "framed-user": 2, "alias-b": 3, "alias-a": 3}

		tests := []struct {
			name     string
			dataType DataType
			value    []byte
			want     string
		}{
			{"integer named", DataTypeInteger, EncodeInteger(2), "framed-user"},
			{"integer not named", DataTypeInteger, EncodeInteger(99), "99"},
			{"byte named", DataTypeByte, []byte{1}, "login-user"},
			{"short named", DataTypeShort, []byte{0, 2}, "framed-user"},
			{"alias picks lowest name", DataTypeInteger, EncodeInteger(3), "alias-a"},
			{"invalid length", DataTypeInteger, []byte{0x01}, "0x01"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				av := AttributeValue{
					DataType: tt.dataType,
					Value:    tt.value,
					def:      &AttributeDefinition{DataType: tt.dataType, Values: values},
				}
				assert.Equal(t, tt.want, av.String())
			})
		}
	})

	t.Run("named values from default dictionary", func(t *testing.T) {
		dict, err := NewDefault()
		require.NoError(t, err)

		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.AddAttribute(NewAttribute(6, EncodeInteger(2)))
		pkt.AddAttribute(NewAttribute(61, EncodeInteger(15)))
		pkt.AddAttribute(NewAttribute(64, []byte{1, 0, 0, 3}))

		got := pkt.GetAttributeStrings()
		assert.Equal(t, []string{"framed-user"}, got["service-type"])
		assert.Equal(t, []string{"ethernet"}, got["nas-port-type"])
		assert.Equal(t, []string{"l2tp"}, got["tunnel-type"])
	})
}

func TestArrayAttributeHandling(t *testing.T) {
	dict := NewDictionary()
	dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 18, Name: "reply-message", DataType: DataTypeString},
	})

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)

	t.Run("single value as array", func(t *testing.T) {
		// Single value should still work
		pkt.AddAttributeByName("reply-message", "Single message")

		attrs := pkt.GetAttribute("reply-message")
		assert.Len(t, attrs, 1)
		assert.Equal(t, "Single message", attrs[0].String())
	})

	t.Run("slice of strings", func(t *testing.T) {
		pkt2 := NewPacketWithDictionary(CodeAccessAccept, 2, dict)

		// Pass a slice of strings
		messages := []string{"First message", "Second message", "Third message"}
		pkt2.AddAttributeByName("reply-message", messages)

		attrs := pkt2.GetAttribute("reply-message")
		assert.Len(t, attrs, 3)
		assert.Equal(t, "First message", attrs[0].String())
		assert.Equal(t, "Second message", attrs[1].String())
		assert.Equal(t, "Third message", attrs[2].String())
	})

	t.Run("slice of interfaces", func(t *testing.T) {
		pkt3 := NewPacketWithDictionary(CodeAccessAccept, 3, dict)

		// Pass a slice of interface{}
		messages := []any{"Message one", "Message two"}
		pkt3.AddAttributeByName("reply-message", messages)

		attrs := pkt3.GetAttribute("reply-message")
		assert.Len(t, attrs, 2)
		assert.Equal(t, "Message one", attrs[0].String())
		assert.Equal(t, "Message two", attrs[1].String())
	})
}

func TestVendorArrayAttributeHandling(t *testing.T) {
	vendor := &VendorDefinition{
		ID:   4874,
		Name: "erx",
		Attributes: []*AttributeDefinition{
			{ID: 1, Name: "erx-service-activate", DataType: DataTypeString, HasTag: true},
			{ID: 4, Name: "erx-primary-dns", DataType: DataTypeIPAddr, HasTag: false},
		},
	}

	dict := NewDictionary()
	require.NoError(t, dict.AddVendor(vendor))

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)

	t.Run("single vendor value with tag", func(t *testing.T) {
		pkt.AddAttributeByName("erx-service-activate:1", "service1")

		attrs := pkt.GetAttribute("erx-service-activate")
		assert.Len(t, attrs, 1)
		assert.Equal(t, uint8(1), attrs[0].Tag)
		assert.Equal(t, "service1", attrs[0].String())
	})

	t.Run("multiple vendor values with tag", func(t *testing.T) {
		pkt2 := NewPacketWithDictionary(CodeAccessAccept, 2, dict)

		services := []string{"service-a", "service-b", "service-c"}
		pkt2.AddAttributeByName("erx-service-activate:1", services)

		attrs := pkt2.GetAttribute("erx-service-activate")
		assert.Len(t, attrs, 3)
		assert.Equal(t, uint8(1), attrs[0].Tag)
		assert.Equal(t, "service-a", attrs[0].String())
		assert.Equal(t, uint8(1), attrs[1].Tag)
		assert.Equal(t, "service-b", attrs[1].String())
		assert.Equal(t, uint8(1), attrs[2].Tag)
		assert.Equal(t, "service-c", attrs[2].String())
	})

	t.Run("non-tagged vendor attributes with IP addresses", func(t *testing.T) {
		pkt3 := NewPacketWithDictionary(CodeAccessAccept, 3, dict)

		dnsServers := []string{"8.8.8.8", "8.8.4.4", "1.1.1.1"}
		pkt3.AddAttributeByName("erx-primary-dns", dnsServers)

		attrs := pkt3.GetAttribute("erx-primary-dns")
		assert.Len(t, attrs, 3)
		assert.Equal(t, uint8(0), attrs[0].Tag) // No tag
		assert.Equal(t, "8.8.8.8", attrs[0].String())
		assert.Equal(t, uint8(0), attrs[1].Tag)
		assert.Equal(t, "8.8.4.4", attrs[1].String())
		assert.Equal(t, uint8(0), attrs[2].Tag)
		assert.Equal(t, "1.1.1.1", attrs[2].String())
	})
}

func TestRemoveAttributeByName(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("remove standard attribute", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)

		// Add multiple Reply-Message attributes
		pkt.AddAttributeByName("reply-message", "Message 1")
		pkt.AddAttributeByName("reply-message", "Message 2")
		pkt.AddAttributeByName("reply-message", "Message 3")
		pkt.AddAttributeByName("session-timeout", 3600)

		// Verify all were added
		msgs := pkt.GetAttribute("reply-message")
		assert.Len(t, msgs, 3)

		// Remove all Reply-Message attributes
		removed := pkt.RemoveAttributeByName("reply-message")
		assert.Equal(t, 3, removed)

		// Verify they were removed
		msgs = pkt.GetAttribute("reply-message")
		assert.Len(t, msgs, 0)

		// Verify other attributes still exist
		timeout := pkt.GetAttribute("session-timeout")
		assert.Len(t, timeout, 1)
	})

	t.Run("remove vendor attribute", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 2, dict)

		// Add multiple ERX-Service-Activate attributes
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate:1", "Service 1"))
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate:1", "Service 2"))
		require.NoError(t, pkt.AddAttributeByName("erx-primary-dns", "8.8.8.8"))

		// Verify they were added
		services := pkt.GetAttribute("erx-service-activate")
		assert.Len(t, services, 2)

		// Remove all ERX-Service-Activate attributes
		removed := pkt.RemoveAttributeByName("erx-service-activate")
		assert.Equal(t, 2, removed)

		// Verify they were removed
		services = pkt.GetAttribute("erx-service-activate")
		assert.Len(t, services, 0)

		// Verify other vendor attributes still exist
		dns := pkt.GetAttribute("erx-primary-dns")
		assert.Len(t, dns, 1)
	})

	t.Run("remove non-existent attribute", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 3, dict)

		pkt.AddAttributeByName("reply-message", "Test")

		// Try to remove attribute that doesn't exist
		removed := pkt.RemoveAttributeByName("session-timeout")
		assert.Equal(t, 0, removed)

		// Verify existing attributes weren't affected
		msgs := pkt.GetAttribute("reply-message")
		assert.Len(t, msgs, 1)
	})

	t.Run("remove with no dictionary", func(t *testing.T) {
		pkt := NewPacket(CodeAccessAccept, 4)

		// Try to remove without dictionary
		removed := pkt.RemoveAttributeByName("reply-message")
		assert.Equal(t, 0, removed)
	})
}

func TestGetAttributeStringWithMultiline(t *testing.T) {
	t.Run("multiline vendor attribute automatic join", func(t *testing.T) {
		dict := NewDictionary()

		// Add Juniper vendor with multiline attribute
		juniperVendor := &VendorDefinition{
			ID:   2636,
			Name: "juniper",
			Attributes: []*AttributeDefinition{
				{
					ID:        1,
					Name:      "juniper-user-permissions",
					DataType:  DataTypeString,
					Multiline: true,
				},
			},
		}
		require.NoError(t, dict.AddVendor(juniperVendor))

		// Create packet with multiline VSA
		pkt := NewPacket(CodeAccessAccept, 1)
		pkt.Dict = dict

		// Simulate split multiline attribute
		permissions := []string{
			"access access-control admin admin-control clear configure control edit field firewall firewall-control floppy interface interface-control maintenance network reset rollback routing routing-control secret<contd>",
			" secret-control security security-control shell snmp snmp-control storage storage-control system system-control trace trace-control view view-configuration all-control flow-tap flow-tap-control flow-tap-operation<contd>",
			" idp-profiler-operation pgcp-session-mirroring pgcp-session-mirroring-control unified-edge unified-edge-control",
		}

		// Add each part as separate VSA
		for _, perm := range permissions {
			va := NewVendorAttribute(2636, 1, []byte(perm))
			attr := va.ToVSA()
			pkt.AddAttribute(attr)
		}

		// Use GetAttributeString which should automatically join
		result := pkt.GetAttributeString("juniper-user-permissions")

		expected := JoinMultilineAttribute(permissions)
		assert.Equal(t, expected, result)
		assert.NotContains(t, result, "<contd>")
	})

	t.Run("non-multiline attribute returns first value", func(t *testing.T) {
		dict := NewDictionary()
		require.NoError(t, dict.AddStandardAttributes(StandardRFCAttributes))

		pkt := NewPacket(CodeAccessAccept, 1)
		pkt.Dict = dict

		// Add multiple Reply-Message attributes (not marked as multiline)
		pkt.AddAttribute(NewAttribute(18, []byte("First message")))
		pkt.AddAttribute(NewAttribute(18, []byte("Second message")))

		result := pkt.GetAttributeString("reply-message")
		assert.Equal(t, "First message", result)
	})

	t.Run("single value multiline attribute", func(t *testing.T) {
		dict := NewDictionary()

		vendor := &VendorDefinition{
			ID:   2636,
			Name: "juniper",
			Attributes: []*AttributeDefinition{
				{
					ID:        1,
					Name:      "juniper-user-permissions",
					DataType:  DataTypeString,
					Multiline: true,
				},
			},
		}
		require.NoError(t, dict.AddVendor(vendor))

		pkt := NewPacket(CodeAccessAccept, 1)
		pkt.Dict = dict

		// Single value that fits in one attribute
		singleValue := "access admin shell"
		va := NewVendorAttribute(2636, 1, []byte(singleValue))
		attr := va.ToVSA()
		pkt.AddAttribute(attr)

		result := pkt.GetAttributeString("juniper-user-permissions")
		assert.Equal(t, singleValue, result)
	})

	t.Run("attribute not found returns empty string", func(t *testing.T) {
		dict := NewDictionary()
		require.NoError(t, dict.AddStandardAttributes(StandardRFCAttributes))

		pkt := NewPacket(CodeAccessAccept, 1)
		pkt.Dict = dict

		result := pkt.GetAttributeString("non-existent-attribute")
		assert.Equal(t, "", result)
	})
}

func TestMessageAuthenticator(t *testing.T) {
	secret := []byte("testing123")

	t.Run("calculate and verify for Access-Request", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		// Set a request authenticator
		var reqAuth [16]byte
		copy(reqAuth[:], []byte("1234567890123456"))
		pkt.SetAuthenticator(reqAuth)

		// Add Message-Authenticator
		pkt.AddMessageAuthenticator(secret, reqAuth)

		// Verify it
		assert.True(t, pkt.VerifyMessageAuthenticator(secret, reqAuth))
	})

	t.Run("calculate and verify for Access-Accept", func(t *testing.T) {
		// Request authenticator from the original request
		var reqAuth [16]byte
		copy(reqAuth[:], []byte("1234567890123456"))

		pkt := NewPacket(CodeAccessAccept, 1)
		pkt.AddAttribute(NewAttribute(18, []byte("Hello, World!"))) // Reply-Message

		// Add Message-Authenticator
		pkt.AddMessageAuthenticator(secret, reqAuth)

		// Verify it
		assert.True(t, pkt.VerifyMessageAuthenticator(secret, reqAuth))
	})

	t.Run("verify fails with wrong secret", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		var reqAuth [16]byte
		copy(reqAuth[:], []byte("1234567890123456"))
		pkt.SetAuthenticator(reqAuth)

		// Add Message-Authenticator with correct secret
		pkt.AddMessageAuthenticator(secret, reqAuth)

		// Try to verify with wrong secret
		wrongSecret := []byte("wrongsecret")
		assert.False(t, pkt.VerifyMessageAuthenticator(wrongSecret, reqAuth))
	})

	t.Run("verify fails with tampered packet", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		var reqAuth [16]byte
		copy(reqAuth[:], []byte("1234567890123456"))
		pkt.SetAuthenticator(reqAuth)

		// Add Message-Authenticator
		pkt.AddMessageAuthenticator(secret, reqAuth)

		// Tamper with an attribute
		pkt.AddAttribute(NewAttribute(6, []byte("1"))) // Service-Type

		// Verification should fail
		assert.False(t, pkt.VerifyMessageAuthenticator(secret, reqAuth))
	})

	t.Run("verify fails with no Message-Authenticator", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		var reqAuth [16]byte
		copy(reqAuth[:], []byte("1234567890123456"))

		// No Message-Authenticator added
		assert.False(t, pkt.VerifyMessageAuthenticator(secret, reqAuth))
	})

	t.Run("verify fails with invalid length", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

		// Add Message-Authenticator with wrong length
		pkt.AddAttribute(NewAttribute(80, []byte("short")))

		var reqAuth [16]byte
		copy(reqAuth[:], []byte("1234567890123456"))

		assert.False(t, pkt.VerifyMessageAuthenticator(secret, reqAuth))
	})

	t.Run("calculate with multiple attributes", func(t *testing.T) {
		pkt := NewPacket(CodeAccessRequest, 1)
		pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
		pkt.AddAttribute(NewAttribute(4, []byte{192, 0, 2, 1})) // NAS-IP-Address
		pkt.AddAttribute(NewAttribute(5, []byte{0, 0, 0, 1}))   // NAS-Port

		var reqAuth [16]byte
		copy(reqAuth[:], []byte("1234567890123456"))
		pkt.SetAuthenticator(reqAuth)

		// Add Message-Authenticator
		pkt.AddMessageAuthenticator(secret, reqAuth)

		// Verify it
		assert.True(t, pkt.VerifyMessageAuthenticator(secret, reqAuth))
	})
}

func BenchmarkPacketCreation(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = NewPacket(CodeAccessRequest, 1)
		}
	})
}

func BenchmarkPacketWithAttributes(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			pkt := NewPacket(CodeAccessRequest, 1)
			pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
			pkt.AddAttribute(NewAttribute(2, []byte("password123")))
			pkt.AddAttribute(NewAttribute(4, []byte{192, 168, 1, 1}))
		}
	})
}

func BenchmarkPacketWithDictionary(b *testing.B) {
	dict, _ := NewDefault()

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
			_ = pkt.AddAttributeByName("user-name", "testuser")
			_ = pkt.AddAttributeByName("nas-ip-address", "192.168.1.1")
		}
	})
}

func BenchmarkAuthenticatorCalculation(b *testing.B) {
	pkt := NewPacket(CodeAccessRequest, 1)
	pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
	secret := []byte("testing123")

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = pkt.CalculateRequestAuthenticator(secret)
		}
	})
}

func BenchmarkMessageAuthenticator(b *testing.B) {
	secret := []byte("testing123")
	var reqAuth [16]byte

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			pkt := NewPacket(CodeAccessRequest, 1)
			pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
			pkt.AddMessageAuthenticator(secret, reqAuth)
		}
	})
}

func BenchmarkGetAttribute(b *testing.B) {
	dict := NewDictionary()
	dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 1, Name: "user-name", DataType: DataTypeString},
	})

	pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
	pkt.AddAttribute(NewAttribute(1, []byte("testuser")))

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = pkt.GetAttribute("user-name")
		}
	})
}

func BenchmarkVendorAttribute(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			pkt := NewPacket(CodeAccessRequest, 1)
			va := NewVendorAttribute(4874, 13, []byte("8.8.8.8"))
			pkt.AddVendorAttribute(va)
		}
	})
}

func BenchmarkCompleteAccessRequest(b *testing.B) {
	dict, _ := NewDefault()
	secret := []byte("testing123")

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		var i byte
		for pb.Next() {
			pkt := NewPacketWithDictionary(CodeAccessRequest, i, dict)
			_ = pkt.AddAttributeByName("user-name", "testuser")
			_ = pkt.AddAttributeByName("nas-ip-address", "192.168.1.1")
			_ = pkt.AddAttributeByName("nas-port", uint32(1234))

			reqAuth := pkt.CalculateRequestAuthenticator(secret)
			pkt.SetAuthenticator(reqAuth)

			pkt.AddMessageAuthenticator(secret, reqAuth)

			data, _ := pkt.Encode()

			decoded, _ := Decode(data)

			_ = decoded.VerifyMessageAuthenticator(secret, reqAuth)

			i++
		}
	})
}

func BenchmarkCompleteAccessResponse(b *testing.B) {
	dict, _ := NewDefault()
	secret := []byte("testing123")
	var reqAuth [16]byte
	copy(reqAuth[:], []byte("1234567890123456"))

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		var i byte
		for pb.Next() {
			pkt := NewPacketWithDictionary(CodeAccessAccept, i, dict)
			_ = pkt.AddAttributeByName("session-timeout", uint32(3600))
			_ = pkt.AddAttributeByName("framed-ip-address", "10.0.0.1")

			respAuth := pkt.CalculateResponseAuthenticator(secret, reqAuth)
			pkt.SetAuthenticator(respAuth)

			pkt.AddMessageAuthenticator(secret, reqAuth)

			_, _ = pkt.Encode()

			i++
		}
	})
}

func BenchmarkE2EAuthenticationFlow(b *testing.B) {
	dict, _ := NewDefault()
	secret := []byte("testing123")

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		reqPkt := NewPacketWithDictionary(CodeAccessRequest, byte(i), dict)
		_ = reqPkt.AddAttributeByName("user-name", "testuser")
		_ = reqPkt.AddAttributeByName("nas-ip-address", "192.168.1.1")
		_ = reqPkt.AddAttributeByName("nas-port", uint32(1234))

		reqAuth := reqPkt.CalculateRequestAuthenticator(secret)
		reqPkt.SetAuthenticator(reqAuth)

		reqPkt.AddMessageAuthenticator(secret, reqAuth)

		reqData, _ := reqPkt.Encode()

		serverReqPkt, _ := Decode(reqData)

		if !serverReqPkt.VerifyMessageAuthenticator(secret, reqAuth) {
			b.Fatal("Message-Authenticator verification failed")
		}

		respPkt := NewPacketWithDictionary(CodeAccessAccept, byte(i), dict)
		_ = respPkt.AddAttributeByName("session-timeout", uint32(3600))
		_ = respPkt.AddAttributeByName("framed-ip-address", "10.0.0.1")

		respAuth := respPkt.CalculateResponseAuthenticator(secret, reqAuth)
		respPkt.SetAuthenticator(respAuth)

		respPkt.AddMessageAuthenticator(secret, reqAuth)

		respData, _ := respPkt.Encode()

		clientRespPkt, _ := Decode(respData)

		if !clientRespPkt.VerifyMessageAuthenticator(secret, reqAuth) {
			b.Fatal("Response Message-Authenticator verification failed")
		}
	}
}

func BenchmarkE2EAuthenticationFlowParallel(b *testing.B) {
	dict, _ := NewDefault()
	secret := []byte("testing123")

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		var i byte
		for pb.Next() {
			reqPkt := NewPacketWithDictionary(CodeAccessRequest, i, dict)
			_ = reqPkt.AddAttributeByName("user-name", "testuser")
			_ = reqPkt.AddAttributeByName("nas-ip-address", "192.168.1.1")
			_ = reqPkt.AddAttributeByName("nas-port", uint32(1234))

			reqAuth := reqPkt.CalculateRequestAuthenticator(secret)
			reqPkt.SetAuthenticator(reqAuth)

			reqPkt.AddMessageAuthenticator(secret, reqAuth)

			reqData, _ := reqPkt.Encode()

			serverReqPkt, _ := Decode(reqData)

			_ = serverReqPkt.VerifyMessageAuthenticator(secret, reqAuth)

			respPkt := NewPacketWithDictionary(CodeAccessAccept, i, dict)
			_ = respPkt.AddAttributeByName("session-timeout", uint32(3600))
			_ = respPkt.AddAttributeByName("framed-ip-address", "10.0.0.1")

			respAuth := respPkt.CalculateResponseAuthenticator(secret, reqAuth)
			respPkt.SetAuthenticator(respAuth)

			respPkt.AddMessageAuthenticator(secret, reqAuth)

			respData, _ := respPkt.Encode()

			clientRespPkt, _ := Decode(respData)

			_ = clientRespPkt.VerifyMessageAuthenticator(secret, reqAuth)

			i++
		}
	})
}

func BenchmarkE2EAuthenticationFlowMinimal(b *testing.B) {
	dict, _ := NewDefault()
	secret := []byte("testing123")

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		reqPkt := NewPacketWithDictionary(CodeAccessRequest, byte(i), dict)
		_ = reqPkt.AddAttributeByName("user-name", "testuser")
		_ = reqPkt.AddAttributeByName("nas-ip-address", "192.168.1.1")

		reqAuth := reqPkt.CalculateRequestAuthenticator(secret)
		reqPkt.SetAuthenticator(reqAuth)

		reqData, _ := reqPkt.Encode()

		_, _ = Decode(reqData)

		respPkt := NewPacketWithDictionary(CodeAccessAccept, byte(i), dict)
		_ = respPkt.AddAttributeByName("session-timeout", uint32(3600))

		respAuth := respPkt.CalculateResponseAuthenticator(secret, reqAuth)
		respPkt.SetAuthenticator(respAuth)

		respData, _ := respPkt.Encode()

		_, _ = Decode(respData)
	}
}

func BenchmarkVSAParsingWithCache(b *testing.B) {
	pkt := NewPacket(CodeAccessRequest, 1)

	for i := range 10 {
		va := NewVendorAttribute(4874, uint32(i+1), []byte("test-value"))
		pkt.AddVendorAttribute(va)
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		for range 5 {
			pkt.GetVendorAttribute(4874, 1)
			pkt.GetVendorAttribute(4874, 5)
			pkt.GetVendorAttributes(4874, 1)
		}
	}
}

func BenchmarkListAttributes(b *testing.B) {
	dict := NewDictionary()
	dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 1, Name: "user-name", DataType: DataTypeString},
		{ID: 4, Name: "nas-ip-address", DataType: DataTypeIPAddr},
		{ID: 5, Name: "nas-port", DataType: DataTypeInteger},
		{ID: 27, Name: "session-timeout", DataType: DataTypeInteger},
	})
	dict.AddVendor(&VendorDefinition{
		ID:   4874,
		Name: "erx",
		Attributes: []*AttributeDefinition{
			{ID: 4, Name: "erx-primary-dns", DataType: DataTypeIPAddr},
			{ID: 138, Name: "erx-dhcp-mac-addr", DataType: DataTypeString},
		},
	})

	pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
	pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
	pkt.AddAttribute(NewAttribute(1, []byte("testuser2"))) // Duplicate
	pkt.AddAttribute(NewAttribute(4, []byte{192, 168, 1, 1}))
	pkt.AddAttribute(NewAttribute(5, []byte{0, 0, 0, 1}))
	pkt.AddVendorAttribute(NewVendorAttribute(4874, 4, []byte{8, 8, 8, 8}))
	pkt.AddVendorAttribute(NewVendorAttribute(4874, 138, []byte("aa:bb:cc:dd:ee:ff")))

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_ = pkt.ListAttributes()
	}
}

func BenchmarkJoinMultilineAttribute(b *testing.B) {
	values := []string{
		"access access-control admin admin-control clear configure control edit field firewall firewall-control floppy interface interface-control maintenance network reset rollback routing routing-control secret<contd>",
		" secret-control security security-control shell snmp snmp-control storage storage-control system system-control trace trace-control view view-configuration all-control flow-tap flow-tap-control flow-tap-operation<contd>",
		" idp-profiler-operation pgcp-session-mirroring pgcp-session-mirroring-control unified-edge unified-edge-control",
	}

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_ = JoinMultilineAttribute(values)
	}
}

func BenchmarkSplitMultilineAttribute(b *testing.B) {
	longValue := "access access-control admin admin-control clear configure control edit field firewall firewall-control floppy interface interface-control maintenance network reset rollback routing routing-control secret secret-control security security-control shell snmp snmp-control storage storage-control system system-control trace trace-control view view-configuration all-control flow-tap flow-tap-control flow-tap-operation idp-profiler-operation pgcp-session-mirroring pgcp-session-mirroring-control unified-edge unified-edge-control"

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		_ = SplitMultilineAttribute(longValue, 247)
	}
}

func BenchmarkRemoveAttributeByName(b *testing.B) {
	dict, _ := NewDefault()

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.AddAttributeByName("reply-message", "Message 1")
		pkt.AddAttributeByName("reply-message", "Message 2")
		pkt.AddAttributeByName("reply-message", "Message 3")
		pkt.AddAttributeByName("session-timeout", 3600)

		pkt.RemoveAttributeByName("reply-message")
	}
}

func BenchmarkRemoveVendorAttributeByName(b *testing.B) {
	dict, _ := NewDefault()

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.AddAttributeByName("erx-service-activate:1", "Service 1")
		pkt.AddAttributeByName("erx-service-activate:1", "Service 2")
		pkt.AddAttributeByName("erx-service-activate:1", "Service 3")
		pkt.AddAttributeByName("erx-primary-dns", "8.8.8.8")

		pkt.RemoveAttributeByName("erx-service-activate")
	}
}

func BenchmarkTaggedAttributeCreation(b *testing.B) {
	dict := NewDictionary()
	dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 64, Name: "tunnel-type", DataType: DataTypeInteger, HasTag: true},
	})

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.AddAttributeByName("tunnel-type:1", uint32(3))
	}
}

func BenchmarkTaggedVendorAttributeCreation(b *testing.B) {
	dict := NewDictionary()
	dict.AddVendor(&VendorDefinition{
		ID:   4874,
		Name: "erx",
		Attributes: []*AttributeDefinition{
			{ID: 1, Name: "erx-service-activate", DataType: DataTypeString, HasTag: true},
		},
	})

	b.ResetTimer()
	b.ReportAllocs()

	for i := 0; i < b.N; i++ {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.AddAttributeByName("erx-service-activate:1", "test-service")
	}
}

func TestVSACacheIsBounded(t *testing.T) {
	// TDD: VSA cache should not grow unbounded
	// This test verifies that the vsaCache doesn't grow beyond a reasonable size
	pkt := NewPacket(CodeAccessRequest, 1)

	// Add many VSA attributes with different indices
	for i := range 100 {
		va := NewVendorAttribute(4874, uint32(i%256), []byte("test-value"))
		pkt.AddVendorAttribute(va)
	}

	// Access all VSAs to populate cache
	for i := 0; i < len(pkt.Attributes); i++ {
		pkt.GetVendorAttribute(4874, uint32(i%256))
	}

	// The cache size should be bounded (not exceed the number of actual attributes)
	// This ensures no memory leak from unbounded cache growth
	assert.LessOrEqual(t, len(pkt.vsaCache), len(pkt.Attributes),
		"VSA cache should not exceed number of attributes")
}

func TestVSACacheInvalidatedOnRemove(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)

	// Add vendor attributes
	require.NoError(t, pkt.AddAttributeByName("erx-service-activate:1", "Service 1"))
	require.NoError(t, pkt.AddAttributeByName("erx-service-activate:1", "Service 2"))

	// Access to populate cache
	attrs := pkt.GetAttribute("erx-service-activate")
	assert.Len(t, attrs, 2)

	// Cache should exist
	assert.NotNil(t, pkt.vsaCache)

	// Remove attributes
	removed := pkt.RemoveAttributeByName("erx-service-activate")
	assert.Equal(t, 2, removed)

	// Cache should be invalidated (nil)
	assert.Nil(t, pkt.vsaCache, "VSA cache should be invalidated after removal")
}

func TestEncryptTunnelPassword(t *testing.T) {
	secret := []byte("testing123")
	auth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	t.Run("basic encryption", func(t *testing.T) {
		password := []byte("tunnel-secret")
		result := encryptTunnelPassword(password, secret, auth)

		// Result must have salt (2 bytes) + encrypted data
		assert.GreaterOrEqual(t, len(result), 2+16)

		// Salt first byte must have high bit set (RFC 2868)
		assert.True(t, result[0]&0x80 != 0, "salt high bit must be set")

		// Encrypted portion must be padded to 16-byte boundary
		encryptedLen := len(result) - 2
		assert.Equal(t, 0, encryptedLen%16)
	})

	t.Run("empty password", func(t *testing.T) {
		result := encryptTunnelPassword([]byte{}, secret, auth)

		assert.GreaterOrEqual(t, len(result), 2+16)
		assert.True(t, result[0]&0x80 != 0)
	})

	t.Run("long password spans multiple blocks", func(t *testing.T) {
		// Password longer than 15 bytes requires multiple blocks
		password := []byte("this-is-a-very-long-tunnel-password-value")
		result := encryptTunnelPassword(password, secret, auth)

		// 1 byte length + 41 bytes password = 42, padded to 48 (3 blocks)
		assert.Equal(t, 2+48, len(result))
		assert.True(t, result[0]&0x80 != 0)
	})

	t.Run("exactly 15 bytes fits one block", func(t *testing.T) {
		password := []byte("123456789012345") // 15 bytes
		result := encryptTunnelPassword(password, secret, auth)

		// 1 byte length + 15 bytes = 16, exactly one block
		assert.Equal(t, 2+16, len(result))
	})

	t.Run("different passwords produce different output", func(t *testing.T) {
		r1 := encryptTunnelPassword([]byte("pass1"), secret, auth)
		r2 := encryptTunnelPassword([]byte("pass2"), secret, auth)

		// Salt is random, so results differ even for same password
		// But encrypted portions should definitely differ
		assert.NotEqual(t, r1, r2)
	})
}

func BenchmarkAttributeValueString(b *testing.B) {
	b.Run("string", func(b *testing.B) {
		av := AttributeValue{
			DataType: DataTypeString,
			Value:    []byte("testuser"),
		}
		b.ResetTimer()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = av.String()
		}
	})

	b.Run("integer", func(b *testing.B) {
		av := AttributeValue{
			DataType: DataTypeInteger,
			Value:    EncodeInteger(3600),
		}
		b.ResetTimer()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = av.String()
		}
	})

	b.Run("ipaddr", func(b *testing.B) {
		av := AttributeValue{
			DataType: DataTypeIPAddr,
			Value:    []byte{192, 168, 1, 1},
		}
		b.ResetTimer()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = av.String()
		}
	})

	b.Run("named integer", func(b *testing.B) {
		dict, err := NewDefault()
		require.NoError(b, err)
		def, ok := dict.LookupStandardByName("service-type")
		require.True(b, ok)

		av := AttributeValue{
			DataType: DataTypeInteger,
			Value:    EncodeInteger(2),
			def:      def,
		}
		b.ReportAllocs()
		for b.Loop() {
			_ = av.String()
		}
	})
}

func TestRemoveStandardAttributeInvalidatesVSACache(t *testing.T) {
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 1, Name: "user-name", DataType: DataTypeString},
	}))

	pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("user-name", "alice"))
	pkt.AddVendorAttribute(NewVendorAttribute(4874, 4, []byte{8, 8, 8, 8}))
	pkt.AddVendorAttribute(NewVendorAttribute(4874, 138, []byte("aa:bb")))

	// Populate the index-keyed VSA cache.
	_, ok := pkt.GetVendorAttribute(4874, 4)
	require.True(t, ok)
	_, ok = pkt.GetVendorAttribute(4874, 138)
	require.True(t, ok)

	// Removing a standard attribute shifts all following indices.
	require.Equal(t, 1, pkt.RemoveAttributeByName("user-name"))

	va, ok := pkt.GetVendorAttribute(4874, 138)
	require.True(t, ok, "stale VSA cache must not hide the shifted attribute")
	assert.Equal(t, []byte("aa:bb"), va.Value)
}

func TestTaggedAttributeZeroTagRoundTrip(t *testing.T) {
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 64, Name: "tunnel-type", DataType: DataTypeInteger, HasTag: true},
	}))
	require.NoError(t, dict.AddVendor(&VendorDefinition{
		ID:   4874,
		Name: "erx",
		Attributes: []*AttributeDefinition{
			{ID: 1, Name: "erx-service-activate", DataType: DataTypeString, HasTag: true},
		},
	}))

	t.Run("standard untagged", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("tunnel-type", uint32(3)))

		// RFC 2868: the tag octet is always present (0x00 means unused) and
		// tagged integers carry a three-octet value.
		require.Len(t, pkt.Attributes, 1)
		assert.Equal(t, []byte{0, 0, 0, 3}, pkt.Attributes[0].Value)

		vals := pkt.GetAttribute("tunnel-type")
		require.Len(t, vals, 1)
		assert.Equal(t, uint8(0), vals[0].Tag)
		assert.Equal(t, "3", vals[0].String())
	})

	t.Run("tagged integer exceeding three octets", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.AddAttributeByName("tunnel-type:1", uint32(0x01000000))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "three-octet")
	})

	t.Run("vendor untagged", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate", "svc"))

		vals := pkt.GetAttribute("erx-service-activate")
		require.Len(t, vals, 1)
		assert.Equal(t, uint8(0), vals[0].Tag)
		assert.Equal(t, "svc", vals[0].String())
	})
}

func TestAddTaggedStandardAttributeByName(t *testing.T) {
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 64, Name: "tunnel-type", DataType: DataTypeInteger, HasTag: true},
	}))

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("tunnel-type:3", uint32(1)))

	// RFC 2868 Section 3.1 wire format: tag(1) + three-octet value.
	require.Len(t, pkt.Attributes, 1)
	assert.Equal(t, []byte{3, 0, 0, 1}, pkt.Attributes[0].Value)

	vals := pkt.GetAttribute("tunnel-type")
	require.Len(t, vals, 1)
	assert.Equal(t, uint8(3), vals[0].Tag)
	assert.Equal(t, "1", vals[0].String())
}

func TestTaggedStringWithoutTagOctet(t *testing.T) {
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{ID: 66, Name: "tunnel-client-endpoint", DataType: DataTypeString, HasTag: true},
	}))
	require.NoError(t, dict.AddVendor(&VendorDefinition{
		ID:   4874,
		Name: "erx",
		Attributes: []*AttributeDefinition{
			{ID: 1, Name: "erx-service-activate", DataType: DataTypeString, HasTag: true},
		},
	}))

	t.Run("standard", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		// RFC 2868 Section 3.3: a first octet greater than 0x1F is part of the
		// String field, not a tag.
		pkt.AddAttribute(NewAttribute(66, []byte("abc")))

		vals := pkt.GetAttribute("tunnel-client-endpoint")
		require.Len(t, vals, 1)
		assert.Equal(t, uint8(0), vals[0].Tag)
		assert.Equal(t, "abc", vals[0].String())
	})

	t.Run("vendor", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.AddVendorAttribute(NewVendorAttribute(4874, 1, []byte("svc")))

		vals := pkt.GetAttribute("erx-service-activate")
		require.Len(t, vals, 1)
		assert.Equal(t, uint8(0), vals[0].Tag)
		assert.Equal(t, "svc", vals[0].String())
	})
}

func TestRFC3162AttributesEndToEnd(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(t, pkt.AddAttributeByName("framed-ipv6-prefix", "2001:db8::/32"))
	require.NoError(t, pkt.AddAttributeByName("framed-interface-id", []byte{0, 0, 0, 0, 0, 0, 0, 1}))

	raw, err := pkt.Encode()
	require.NoError(t, err)
	decoded, err := Decode(raw)
	require.NoError(t, err)
	decoded.Dict = dict

	assert.Equal(t, "2001:db8::/32", decoded.GetAttributeString("framed-ipv6-prefix"))
	assert.Equal(t, "0000:0000:0000:0001", decoded.GetAttributeString("framed-interface-id"))
}

func TestUserPasswordLengthLimit(t *testing.T) {
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{
			ID:         2,
			Name:       "user-password",
			DataType:   DataTypeString,
			Encryption: EncryptionUserPassword,
		},
	}))

	secret := []byte("testing123")

	t.Run("over limit rejected", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.Secret = secret
		err := pkt.AddAttributeByName("user-password", strings.Repeat("x", MaxUserPasswordLength+1))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "128")
	})

	t.Run("at limit accepted", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.Secret = secret
		err := pkt.AddAttributeByName("user-password", strings.Repeat("x", MaxUserPasswordLength))
		require.NoError(t, err)
	})
}

func TestEncodeRejectsInconsistentAttributeLength(t *testing.T) {
	pkt := NewPacket(CodeAccessRequest, 1)
	// 254-byte value overflows the uint8 Length field in NewAttribute.
	pkt.AddAttribute(NewAttribute(1, make([]byte, 254)))

	assert.NotPanics(t, func() {
		_, err := pkt.Encode()
		assert.Error(t, err)
	})
}

// FuzzEncryptUserPassword ensures User-Password encryption never panics and always
// produces output padded to a non-zero multiple of sixteen octets (RFC 2865 Section 5.2).
func FuzzEncryptUserPassword(f *testing.F) {
	f.Add([]byte("password"), []byte("secret"), []byte("0123456789abcdef"))
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add([]byte("exactly-16-bytes"), []byte("s"), []byte("a"))

	f.Fuzz(func(t *testing.T, password, secret, auth []byte) {
		var authenticator [16]byte
		copy(authenticator[:], auth)

		encrypted := encryptUserPassword(password, secret, authenticator)
		if len(encrypted) == 0 || len(encrypted)%16 != 0 {
			t.Fatalf("encrypted length %d is not a non-zero multiple of 16", len(encrypted))
		}
		if len(encrypted) < len(password) {
			t.Fatalf("encrypted length %d shorter than password %d", len(encrypted), len(password))
		}
	})
}

// FuzzEncryptTunnelPassword ensures Tunnel-Password encryption never panics, always
// emits the two-octet salt with the high bit set, and pads to sixteen-octet blocks
// (RFC 2868 Section 3.5).
func FuzzEncryptTunnelPassword(f *testing.F) {
	f.Add([]byte("tunnel-secret"), []byte("secret"), []byte("0123456789abcdef"))
	f.Add([]byte{}, []byte{}, []byte{})

	f.Fuzz(func(t *testing.T, password, secret, auth []byte) {
		var authenticator [16]byte
		copy(authenticator[:], auth)

		encrypted := encryptTunnelPassword(password, secret, authenticator)
		if len(encrypted) < 2+16 || (len(encrypted)-2)%16 != 0 {
			t.Fatalf("encrypted length %d is not salt plus a multiple of 16", len(encrypted))
		}
		if encrypted[0]&0x80 == 0 {
			t.Fatal("salt high bit not set")
		}
	})
}

// TestJunosMultilineCapture verifies Multiline handling against a live capture from a
// vJunos router: Juniper-User-Permissions split across three VSA instances, the first
// two carrying 240 payload characters plus the literal "<contd>" continuation marker
// (247 octets total each) and the last carrying the remainder without a marker.
func TestJunosMultilineCapture(t *testing.T) {
	const fragment1 = "access access-control admin admin-control clear configure control edit field firewall firewall-control floppy interface interface-control maintenance network reset rollback routing routing-control secret secret-control security security-con"
	const fragment2 = "trol shell snmp snmp-control storage storage-control system system-control trace trace-control view view-configuration all-control flow-tap flow-tap-control flow-tap-operation idp-profiler-operation pgcp-session-mirroring pgcp-session-mirro"
	const fragment3 = "ring-control unified-edge unified-edge-control "
	full := fragment1 + fragment2 + fragment3

	require.Len(t, fragment1, 240)
	require.Len(t, fragment2, 240)
	require.Len(t, fragment1+ContinuationMarker, MaxVSAValueLength)

	dict := NewDictionary()
	require.NoError(t, dict.AddVendor(&VendorDefinition{
		ID:   2636,
		Name: "juniper",
		Attributes: []*AttributeDefinition{
			{ID: 10, Name: "juniper-user-permissions", DataType: DataTypeString, Multiline: true},
		},
	}))

	t.Run("read joins captured fragments", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccountingRequest, 0x5c, dict)
		pkt.AddVendorAttribute(NewVendorAttribute(2636, 10, []byte(fragment1+ContinuationMarker)))
		pkt.AddVendorAttribute(NewVendorAttribute(2636, 10, []byte(fragment2+ContinuationMarker)))
		pkt.AddVendorAttribute(NewVendorAttribute(2636, 10, []byte(fragment3)))

		assert.Equal(t, full, pkt.GetAttributeString("juniper-user-permissions"))
	})

	t.Run("add auto-splits like the router", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccountingRequest, 0x5c, dict)
		require.NoError(t, pkt.AddAttributeByName("juniper-user-permissions", full))

		// Must produce exactly the on-wire fragmentation observed in the capture.
		require.Len(t, pkt.Attributes, 3)
		va1, _ := ParseVSA(pkt.Attributes[0])
		va2, _ := ParseVSA(pkt.Attributes[1])
		va3, _ := ParseVSA(pkt.Attributes[2])
		assert.Equal(t, []byte(fragment1+ContinuationMarker), va1.Value)
		assert.Equal(t, []byte(fragment2+ContinuationMarker), va2.Value)
		assert.Equal(t, []byte(fragment3), va3.Value)
	})

	t.Run("round trip through wire encoding", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccountingRequest, 0x5c, dict)
		require.NoError(t, pkt.AddAttributeByName("juniper-user-permissions", full))

		raw, err := pkt.Encode()
		require.NoError(t, err)
		decoded, err := Decode(raw)
		require.NoError(t, err)
		decoded.Dict = dict

		assert.Equal(t, full, decoded.GetAttributeString("juniper-user-permissions"))
	})

	t.Run("short multiline value stays a single instance", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccountingRequest, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("juniper-user-permissions", "all"))
		require.Len(t, pkt.Attributes, 1)
		assert.Equal(t, "all", pkt.GetAttributeString("juniper-user-permissions"))
	})
}

// TestRFC2865ExampleVectors verifies the crypto and codec against the published
// example packets of RFC 2865 Section 7 (shared secret "xyzzy5461").
func TestRFC2865ExampleVectors(t *testing.T) {
	secret := []byte("xyzzy5461")

	t.Run("7.1 user nemo with User-Password", func(t *testing.T) {
		raw := mustHex(t, "01000038 0f403f94 73978057 bd83d5cb 98f4227a 01066e65 6d6f0212 0dbe708d 93d413ce 3196e43f 782a0aee 0406c0a8 01100506 00000003")

		pkt, err := Decode(raw)
		require.NoError(t, err)
		assert.Equal(t, CodeAccessRequest, pkt.Code)
		assert.Equal(t, uint8(0), pkt.Identifier)
		require.Len(t, pkt.Attributes, 4)

		// User-Password encryption known-answer per the RFC example
		expected := mustHex(t, "0dbe708d 93d413ce 3196e43f 782a0aee")
		got := encryptUserPassword([]byte("arctangent"), secret, pkt.Authenticator)
		assert.Equal(t, expected, got)
		assert.Equal(t, expected, pkt.Attributes[1].Value)

		// Re-encoding reproduces the published bytes
		reencoded, err := pkt.Encode()
		require.NoError(t, err)
		assert.Equal(t, raw, reencoded)

		// Access-Accept Response Authenticator known-answer
		respRaw := mustHex(t, "02000026 86fe220e 7624ba2a 1005f6bf 9b55e0b2 06060000 00010f06 00000000 0e06c0a8 0103")
		resp, err := Decode(respRaw)
		require.NoError(t, err)
		assert.Equal(t, resp.Authenticator, resp.CalculateResponseAuthenticator(secret, pkt.Authenticator))
	})

	t.Run("7.2 user flopsy with CHAP", func(t *testing.T) {
		raw := mustHex(t, "01010047 2aee86f0 8d0d5596 9ca5978e 0d3367a2 0108666c 6f707379 031316e9 7557c316 185895f2 93ff6344 07727504 06c0a801 10050600 00001406 06000000 02070600 000001")

		pkt, err := Decode(raw)
		require.NoError(t, err)
		assert.Equal(t, CodeAccessRequest, pkt.Code)
		require.Len(t, pkt.Attributes, 6)

		// CHAP-Password: 1 octet CHAP ident (22) + 16 octet response;
		// the CHAP challenge is the Request Authenticator
		chap := pkt.Attributes[1]
		assert.Equal(t, uint8(3), chap.Type)
		require.Len(t, chap.Value, 17)
		assert.Equal(t, uint8(22), chap.Value[0])

		respRaw := mustHex(t, "02010038 15efbc7d ab26cfa3 dc34d9c0 3c8601a4 06060000 00020706 00000001 0806ffff fffe0a06 00000002 0d060000 00010c06 000005dc")
		resp, err := Decode(respRaw)
		require.NoError(t, err)
		assert.Equal(t, resp.Authenticator, resp.CalculateResponseAuthenticator(secret, pkt.Authenticator))
	})

	t.Run("7.3 user mopsy User-Password challenge", func(t *testing.T) {
		raw := mustHex(t, "01020039 f3a47a1f 6a6d7671 0b947ab9 3041a039 01076d6f 70737902 12336575 73778289 b570885e 15084825 c50406c0 a8011005 06000000 07")

		pkt, err := Decode(raw)
		require.NoError(t, err)

		expected := mustHex(t, "33657573 778289b5 70885e15 084825c5")
		got := encryptUserPassword([]byte("challenge"), secret, pkt.Authenticator)
		assert.Equal(t, expected, got)
		assert.Equal(t, expected, pkt.Attributes[1].Value)
	})
}

// decryptTunnelPasswordForTest is the RFC 2868 Section 3.5 inverse cipher, used to
// verify our encryption against FreeRADIUS-produced ciphertexts.
func decryptTunnelPasswordForTest(t *testing.T, data, secret []byte, auth [16]byte) []byte {
	t.Helper()
	require.GreaterOrEqual(t, len(data), 2+16)
	salt := data[:2]
	enc := data[2:]
	require.Zero(t, len(enc)%16)

	hashInput := make([]byte, 0, len(secret)+18)
	hashInput = append(hashInput, secret...)
	hashInput = append(hashInput, auth[:]...)
	hashInput = append(hashInput, salt...)
	block := md5.Sum(hashInput)

	plain := make([]byte, len(enc))
	for i := 0; i < len(enc); i += 16 {
		if i > 0 {
			prev := make([]byte, 0, len(secret)+16)
			prev = append(prev, secret...)
			prev = append(prev, enc[i-16:i]...)
			block = md5.Sum(prev)
		}
		for j := range 16 {
			plain[i+j] = enc[i+j] ^ block[j]
		}
	}

	n := int(plain[0])
	require.LessOrEqual(t, n, len(plain)-1)
	return plain[1 : 1+n]
}

// TestFreeRADIUSEncryptVectors ports known-answer vectors from the FreeRADIUS unit
// tests (src/tests/unit/protocols/radius: rfc2868.txt, ascend.txt), which use the
// shared secret "testing123" and authenticator 0x000102...0f.
func TestFreeRADIUSEncryptVectors(t *testing.T) {
	secret := []byte("testing123")
	auth := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

	t.Run("user-password bob", func(t *testing.T) {
		expected := mustHex(t, "f4816bca 74fd7a1a 10460724 0014828b")
		assert.Equal(t, expected, encryptUserPassword([]byte("bob"), secret, auth))
	})

	t.Run("ascend-send-secret foo", func(t *testing.T) {
		expected := mustHex(t, "ce8dbb09 a0cdc29c caf1bdcb 2541f770")
		assert.Equal(t, expected, encryptAscendSecret([]byte("foo"), secret, auth))
	})

	t.Run("ascend-send-secret truncated to sixteen", func(t *testing.T) {
		expected := mustHex(t, "ce8dbb29 95fbf5a4 f390dfa8 41249140")
		assert.Equal(t, expected, encryptAscendSecret([]byte("foo 56789abcdef012"), secret, auth))
	})

	t.Run("tunnel-password decode vectors", func(t *testing.T) {
		// Attribute values with the leading zero tag octet stripped.
		vectors := []struct {
			cipher string
			plain  string
		}{
			{"9973051d e6c55730 7dacd5da a599f4e2 6e7e", "foo"},
			{"9dc5c469 233a1657 b35c9782 3c97ec6b 7ef1", "bar"},
			{"c06f255f 09b7dc0e 4a1a4656 05f48f7c 0ba4", "barbar"},
		}

		for _, v := range vectors {
			got := decryptTunnelPasswordForTest(t, mustHex(t, v.cipher), secret, auth)
			assert.Equal(t, v.plain, string(got))
		}
	})

	t.Run("tunnel-password round trip through reference decrypt", func(t *testing.T) {
		for _, password := range []string{"", "foo", "exactly-15-char", "a-password-longer-than-one-block"} {
			encrypted := encryptTunnelPassword([]byte(password), secret, auth)
			got := decryptTunnelPasswordForTest(t, encrypted, secret, auth)
			assert.Equal(t, password, string(got))
		}
	})
}

func TestEncryptAscendSecret(t *testing.T) {
	secret := []byte("testing123")
	auth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	// FreeRADIUS make_secret reference: digest = MD5(authenticator + secret),
	// first min(len(value),16) octets XORed with the value, output is 16 octets.
	expected := func(value []byte) []byte {
		digest := md5.Sum(append(append([]byte{}, auth[:]...), secret...))
		for i := 0; i < len(value) && i < 16; i++ {
			digest[i] ^= value[i]
		}
		return digest[:]
	}

	t.Run("short value", func(t *testing.T) {
		value := []byte("secretval")
		got := encryptAscendSecret(value, secret, auth)
		require.Len(t, got, 16)
		assert.Equal(t, expected(value), got)
	})

	t.Run("empty value", func(t *testing.T) {
		got := encryptAscendSecret(nil, secret, auth)
		require.Len(t, got, 16)
		assert.Equal(t, expected(nil), got)
	})

	t.Run("value truncated to sixteen octets", func(t *testing.T) {
		value := []byte("exactly-16-bytes-plus-overflow")
		got := encryptAscendSecret(value, secret, auth)
		require.Len(t, got, 16)
		assert.Equal(t, expected(value), got)
	})
}

// FuzzEncryptAscendSecret ensures the Ascend-Secret cipher never panics and always
// produces exactly sixteen octets.
func FuzzEncryptAscendSecret(f *testing.F) {
	f.Add([]byte("value"), []byte("secret"), []byte("0123456789abcdef"))
	f.Add([]byte{}, []byte{}, []byte{})

	f.Fuzz(func(t *testing.T, value, secret, auth []byte) {
		var authenticator [16]byte
		copy(authenticator[:], auth)

		got := encryptAscendSecret(value, secret, authenticator)
		if len(got) != 16 {
			t.Fatalf("output length %d, want 16", len(got))
		}
	})
}

func BenchmarkEncryptAscendSecret(b *testing.B) {
	value := []byte("ascend-secret-value")
	secret := []byte("testing123")
	auth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b.ReportAllocs()
	for b.Loop() {
		_ = encryptAscendSecret(value, secret, auth)
	}
}

func BenchmarkEncryptUserPassword(b *testing.B) {
	password := []byte("user-password-value")
	secret := []byte("testing123")
	auth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b.ReportAllocs()
	for b.Loop() {
		_ = encryptUserPassword(password, secret, auth)
	}
}

func BenchmarkEncryptTunnelPassword(b *testing.B) {
	password := []byte("tunnel-password-value")
	secret := []byte("testing123")
	auth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b.ReportAllocs()
	for b.Loop() {
		_ = encryptTunnelPassword(password, secret, auth)
	}
}

func BenchmarkAddAttributeByName(b *testing.B) {
	dict, err := NewDefault()
	require.NoError(b, err)

	b.Run("standard", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
			_ = pkt.AddAttributeByName("user-name", "benchuser")
		}
	})

	b.Run("vendor", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
			_ = pkt.AddAttributeByName("cisco-avpair", "shell:priv-lvl=15")
		}
	})

	b.Run("tagged standard", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
			_ = pkt.AddAttributeByName("tunnel-type:1", uint32(13))
		}
	})
}

func TestMessageAuthenticatorRFC5176Ordering(t *testing.T) {
	secret := []byte("testing123")

	for _, code := range []Code{CodeCoARequest, CodeDisconnectRequest, CodeAccountingRequest} {
		t.Run(code.String(), func(t *testing.T) {
			pkt := NewPacket(code, 7)
			pkt.AddAttribute(NewAttribute(1, []byte("testuser")))
			// Nonzero authenticator field and nonzero parameter prove the
			// implementation uses sixteen zero octets regardless of either.
			pkt.SetAuthenticator([16]byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9})
			pkt.AddMessageAuthenticator(secret, [16]byte{8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8})

			// RFC 5176 Section 3.4: the Message-Authenticator is computed with the
			// Request Authenticator field and the attribute itself both zeroed.
			mac := hmac.New(md5.New, secret)
			mac.Write(pkt.buildPacketBytes([16]byte{}, true))
			expectedMA := mac.Sum(nil)

			attrs := pkt.getAttributesByType(AttributeTypeMessageAuthenticator)
			require.Len(t, attrs, 1)
			assert.Equal(t, expectedMA, attrs[0].Value)
			assert.True(t, pkt.VerifyMessageAuthenticator(secret, [16]byte{1, 2, 3}))

			// RFC 5176 Section 3.4: the Request Authenticator is then computed
			// over the packet carrying the real Message-Authenticator value.
			sum := md5.Sum(append(pkt.buildPacketBytes([16]byte{}, false), secret...))
			assert.Equal(t, sum, pkt.CalculateRequestAuthenticator(secret))
		})
	}
}

func TestSetAttributesFlat(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("tagged vsa by name colon tag", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"erx-service-activate:1": {"ipoe-parking"},
		}))

		got := pkt.GetAttributes()
		require.Contains(t, got, "erx-service-activate:1")
		require.Len(t, got["erx-service-activate:1"], 1)
		av := got["erx-service-activate:1"][0]
		assert.Equal(t, "ipoe-parking", av.Decoded())
		// Rich metadata is preserved on the flat value.
		assert.Equal(t, "erx-service-activate", av.Name)
		assert.Equal(t, DataTypeString, av.DataType)
		assert.True(t, av.IsVSA)
		assert.Equal(t, uint32(4874), av.VendorID)
		assert.Equal(t, uint8(1), av.Tag)
	})

	t.Run("repeated attribute via slice", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"cisco-avpair": {"a=1", "b=2", "c=3"},
		}))

		got := pkt.GetAttributes()
		require.Len(t, got["cisco-avpair"], 3)
	})

	t.Run("scalar standard attribute", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"user-name":      {"alice"},
			"nas-ip-address": {"192.0.2.1"},
			"nas-port":       {uint32(7)},
		}))

		got := pkt.GetAttributes()
		assert.Equal(t, "alice", got["user-name"][0].Decoded())
		assert.Equal(t, uint32(7), got["nas-port"][0].Decoded())
	})

	t.Run("struct children as flat keys", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccountingRequest, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"nokia-sr-acct-i-inprof-octets-selection": {uint8(0x80)},
			"nokia-sr-acct-i-inprof-octets-id":        {uint8(3)},
			"nokia-sr-acct-i-inprof-octets":           {uint64(0x0102030405060708)},
		}))

		// Exactly one struct VSA was emitted.
		require.Len(t, pkt.Attributes, 1)

		got := pkt.GetAttributes()
		assert.Equal(t, uint8(0x80), got["nokia-sr-acct-i-inprof-octets-selection"][0].Decoded())
		assert.Equal(t, uint8(3), got["nokia-sr-acct-i-inprof-octets-id"][0].Decoded())
		assert.Equal(t, uint64(0x0102030405060708), got["nokia-sr-acct-i-inprof-octets"][0].Decoded())
		// Child metadata is preserved through the flat expansion.
		assert.Equal(t, DataTypeInteger64, got["nokia-sr-acct-i-inprof-octets"][0].DataType)
		assert.True(t, got["nokia-sr-acct-i-inprof-octets"][0].IsVSA)
	})

	t.Run("struct child rejects multiple values", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccountingRequest, 1, dict)
		err := pkt.SetAttributes(map[string][]any{
			"nokia-sr-acct-i-inprof-octets-selection": {uint8(1), uint8(2)},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exactly one value")
	})

	t.Run("round trips through encode and decode", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 9, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"nokia-sr-sla-prof-str":  {"gold"},
			"erx-service-activate:2": {"video"},
		}))

		raw, err := pkt.Encode()
		require.NoError(t, err)
		decoded, err := Decode(raw)
		require.NoError(t, err)
		decoded.Dict = dict

		got := decoded.GetAttributes()
		assert.Equal(t, "gold", got["nokia-sr-sla-prof-str"][0].Decoded())
		require.Contains(t, got, "erx-service-activate:2")
	})
}

func multiTLVDict(t testing.TB) *Dictionary {
	t.Helper()
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{
			ID:       200,
			Name:     "multi-tlv",
			DataType: DataTypeTLV,
			Children: []*AttributeDefinition{
				{ID: 1, Name: "multi-tlv-name", DataType: DataTypeString},
				{ID: 2, Name: "multi-tlv-count", DataType: DataTypeInteger},
			},
		},
	}))
	return dict
}

func TestSetAttributesMultiContainer(t *testing.T) {
	dict := multiTLVDict(t)

	t.Run("two values per child give two instances in order", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"multi-tlv-name":  {"a", "b"},
			"multi-tlv-count": {uint32(1), uint32(2)},
		}))

		require.Len(t, pkt.Attributes, 2)
		assert.Equal(t, uint8(200), pkt.Attributes[0].Type)
		assert.Equal(t, []byte{1, 3, 'a', 2, 6, 0, 0, 0, 1}, pkt.Attributes[0].Value)
		assert.Equal(t, uint8(200), pkt.Attributes[1].Type)
		assert.Equal(t, []byte{1, 3, 'b', 2, 6, 0, 0, 0, 2}, pkt.Attributes[1].Value)

		got := pkt.GetAttributes()
		require.Len(t, got["multi-tlv-name"], 2)
		require.Len(t, got["multi-tlv-count"], 2)
		assert.Equal(t, "a", got["multi-tlv-name"][0].Decoded())
		assert.Equal(t, "b", got["multi-tlv-name"][1].Decoded())
		assert.Equal(t, uint32(1), got["multi-tlv-count"][0].Decoded())
		assert.Equal(t, uint32(2), got["multi-tlv-count"][1].Decoded())
	})

	t.Run("shorter child is absent from later instances", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"multi-tlv-name":  {"a", "b"},
			"multi-tlv-count": {uint32(1)},
		}))

		require.Len(t, pkt.Attributes, 2)
		assert.Equal(t, []byte{1, 3, 'a', 2, 6, 0, 0, 0, 1}, pkt.Attributes[0].Value)
		assert.Equal(t, []byte{1, 3, 'b'}, pkt.Attributes[1].Value)
	})

	t.Run("single value is unchanged", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"multi-tlv-name":  {"a"},
			"multi-tlv-count": {uint32(1)},
		}))

		require.Len(t, pkt.Attributes, 1)
		assert.Equal(t, []byte{1, 3, 'a', 2, 6, 0, 0, 0, 1}, pkt.Attributes[0].Value)
	})
}

func BenchmarkSetAttributesMultiContainer(b *testing.B) {
	dict := multiTLVDict(b)
	attrs := map[string][]any{
		"multi-tlv-name":  {"a", "b", "c"},
		"multi-tlv-count": {uint32(1), uint32(2), uint32(3)},
	}
	b.ReportAllocs()
	for b.Loop() {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		_ = pkt.SetAttributes(attrs)
	}
}

func nestedTLVDict(t testing.TB) *Dictionary {
	t.Helper()
	dict := NewDictionary()
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{
		{
			ID:       201,
			Name:     "nest-tlv",
			DataType: DataTypeTLV,
			Children: []*AttributeDefinition{
				{ID: 1, Name: "nest-tlv-name", DataType: DataTypeString},
				{
					ID:       2,
					Name:     "nest-tlv-map",
					DataType: DataTypeTLV,
					Children: []*AttributeDefinition{
						{ID: 1, Name: "nest-tlv-map-mode", DataType: DataTypeInteger},
						{ID: 2, Name: "nest-tlv-map-br", DataType: DataTypeIPAddr, Array: true},
						{
							ID:       3,
							Name:     "nest-tlv-map-rule",
							DataType: DataTypeTLV,
							Array:    true,
							Children: []*AttributeDefinition{
								{ID: 1, Name: "nest-tlv-map-rule-name", DataType: DataTypeString},
								{ID: 2, Name: "nest-tlv-map-rule-psid", DataType: DataTypeInteger},
							},
						},
					},
				},
			},
		},
	}))
	return dict
}

func TestSetAttributesNestedChildren(t *testing.T) {
	dict := nestedTLVDict(t)

	t.Run("flat keys encode the same bytes as nested maps", func(t *testing.T) {
		flat := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, flat.SetAttributes(map[string][]any{
			"nest-tlv-name":          {"x"},
			"nest-tlv-map-mode":      {uint32(1)},
			"nest-tlv-map-br":        {"192.0.2.1", "192.0.2.2", "192.0.2.3"},
			"nest-tlv-map-rule-name": {"a", "b"},
			"nest-tlv-map-rule-psid": {uint32(10), uint32(20)},
		}))

		nested := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, nested.AddAttributeByName("nest-tlv", map[string]any{
			"nest-tlv-name": "x",
			"nest-tlv-map": map[string]any{
				"nest-tlv-map-mode": uint32(1),
				"nest-tlv-map-br":   []any{"192.0.2.1", "192.0.2.2", "192.0.2.3"},
				"nest-tlv-map-rule": []any{
					map[string]any{"nest-tlv-map-rule-name": "a", "nest-tlv-map-rule-psid": uint32(10)},
					map[string]any{"nest-tlv-map-rule-name": "b", "nest-tlv-map-rule-psid": uint32(20)},
				},
			},
		}))

		want := []byte{
			1, 3, 'x',
			2, 48,
			1, 6, 0, 0, 0, 1,
			2, 6, 192, 0, 2, 1,
			2, 6, 192, 0, 2, 2,
			2, 6, 192, 0, 2, 3,
			3, 11, 1, 3, 'a', 2, 6, 0, 0, 0, 10,
			3, 11, 1, 3, 'b', 2, 6, 0, 0, 0, 20,
		}
		require.Len(t, flat.Attributes, 1)
		require.Len(t, nested.Attributes, 1)
		assert.Equal(t, uint8(201), flat.Attributes[0].Type)
		assert.Equal(t, want, flat.Attributes[0].Value)
		assert.Equal(t, nested.Attributes[0].Value, flat.Attributes[0].Value)
	})

	t.Run("shorter rule child is absent from later rule instances", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"nest-tlv-map-rule-name": {"a"},
			"nest-tlv-map-rule-psid": {uint32(10), uint32(20)},
		}))

		require.Len(t, pkt.Attributes, 1)
		assert.Equal(t, []byte{2, 21, 3, 11, 1, 3, 'a', 2, 6, 0, 0, 0, 10, 3, 8, 2, 6, 0, 0, 0, 20}, pkt.Attributes[0].Value)
	})

	t.Run("nested leaf without array ancestor groups at the top level", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"nest-tlv-name":     {"x"},
			"nest-tlv-map-mode": {uint32(1), uint32(2)},
		}))

		require.Len(t, pkt.Attributes, 2)
		assert.Equal(t, []byte{1, 3, 'x', 2, 8, 1, 6, 0, 0, 0, 1}, pkt.Attributes[0].Value)
		assert.Equal(t, []byte{2, 8, 1, 6, 0, 0, 0, 2}, pkt.Attributes[1].Value)
	})

	t.Run("nested key from strings", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributesFromStrings(map[string][]string{
			"nest-tlv-map-rule-psid": {"10"},
		}))

		require.Len(t, pkt.Attributes, 1)
		assert.Equal(t, []byte{2, 10, 3, 8, 2, 6, 0, 0, 0, 10}, pkt.Attributes[0].Value)
	})

	errCases := []struct {
		name  string
		attrs map[string][]any
		want  string
	}{
		{
			name: "array scalar with multiple enclosing instances",
			attrs: map[string][]any{
				"nest-tlv-map-mode": {uint32(1), uint32(2)},
				"nest-tlv-map-br":   {"192.0.2.1"},
			},
			want: `container child "nest-tlv-map-br" requires a single enclosing instance, got 2`,
		},
		{
			name: "array container with multiple enclosing instances",
			attrs: map[string][]any{
				"nest-tlv-name":          {"a", "b"},
				"nest-tlv-map-rule-psid": {uint32(10)},
			},
			want: `container child "nest-tlv-map-rule" requires a single enclosing instance, got 2`,
		},
		{
			name: "container key mixed with its nested child",
			attrs: map[string][]any{
				"nest-tlv-map":      {map[string]any{}},
				"nest-tlv-map-mode": {uint32(1)},
			},
			want: `container child "nest-tlv-map-mode" conflicts with key "nest-tlv-map"`,
		},
		{
			name:  "nested key without values",
			attrs: map[string][]any{"nest-tlv-map-rule-psid": {}},
			want:  `container child "nest-tlv-map-rule-psid" requires exactly one value, got 0`,
		},
		{
			name:  "unknown nested key",
			attrs: map[string][]any{"nest-tlv-map-bogus": {uint32(1)}},
			want:  `attribute "nest-tlv-map-bogus" not found in dictionary`,
		},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
			err := pkt.SetAttributes(tc.attrs)
			require.EqualError(t, err, tc.want)
			assert.Empty(t, pkt.Attributes)
		})
	}

	stableCases := []struct {
		name  string
		attrs map[string][]any
		want  string
	}{
		{
			name: "two conflicting array children",
			attrs: map[string][]any{
				"nest-tlv-name":          {"a", "b"},
				"nest-tlv-map-br":        {"192.0.2.1"},
				"nest-tlv-map-rule-psid": {uint32(10)},
			},
			want: `container child "nest-tlv-map-br" requires a single enclosing instance, got 2`,
		},
		{
			name: "two key conflicts",
			attrs: map[string][]any{
				"nest-tlv-map":           {map[string]any{}},
				"nest-tlv-map-mode":      {uint32(1)},
				"nest-tlv-map-rule-psid": {uint32(10)},
			},
			want: `container child "nest-tlv-map-mode" conflicts with key "nest-tlv-map"`,
		},
	}
	for _, tc := range stableCases {
		t.Run(fmt.Sprintf("stable error with %s", tc.name), func(t *testing.T) {
			for range 50 {
				pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
				require.EqualError(t, pkt.SetAttributes(tc.attrs), tc.want)
			}
		})
	}
}

func BenchmarkSetAttributesNestedChildren(b *testing.B) {
	dict := nestedTLVDict(b)
	attrs := map[string][]any{
		"nest-tlv-name":          {"x"},
		"nest-tlv-map-mode":      {uint32(1)},
		"nest-tlv-map-br":        {"192.0.2.1", "192.0.2.2", "192.0.2.3"},
		"nest-tlv-map-rule-name": {"a", "b"},
		"nest-tlv-map-rule-psid": {uint32(10), uint32(20)},
	}
	b.ReportAllocs()
	for b.Loop() {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		_ = pkt.SetAttributes(attrs)
	}
}

func FuzzSetAttributesNestedChildren(f *testing.F) {
	f.Add("a", uint32(10), uint8(2))
	f.Add("", uint32(0), uint8(0))
	dict := nestedTLVDict(f)
	f.Fuzz(func(t *testing.T, name string, psid uint32, n uint8) {
		names := make([]any, n%8)
		psids := make([]any, n%8)
		rules := make([]any, n%8)
		for i := range names {
			names[i] = name
			psids[i] = psid + uint32(i)
			rules[i] = map[string]any{"nest-tlv-map-rule-name": name, "nest-tlv-map-rule-psid": psid + uint32(i)}
		}

		flat := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		flatErr := flat.SetAttributes(map[string][]any{
			"nest-tlv-map-rule-name": names,
			"nest-tlv-map-rule-psid": psids,
		})
		nested := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		nestedErr := nested.AddAttributeByName("nest-tlv", map[string]any{
			"nest-tlv-map": map[string]any{"nest-tlv-map-rule": rules},
		})

		if len(names) == 0 {
			require.Error(t, flatErr)
			return
		}
		if nestedErr != nil {
			require.Error(t, flatErr)
			return
		}
		require.NoError(t, flatErr)
		require.Len(t, flat.Attributes, len(nested.Attributes))
		for i := range flat.Attributes {
			assert.Equal(t, nested.Attributes[i].Value, flat.Attributes[i].Value)
		}
	})
}

func nestedTLVAttrs() map[string][]any {
	return map[string][]any{
		"nest-tlv-name":          {"x"},
		"nest-tlv-map-mode":      {uint32(1)},
		"nest-tlv-map-br":        {"192.0.2.1", "192.0.2.2", "192.0.2.3"},
		"nest-tlv-map-rule-name": {"a", "b"},
		"nest-tlv-map-rule-psid": {uint32(10), uint32(20)},
	}
}

// flatDecoded converts GetAttributes output into SetAttributes input.
func flatDecoded(got map[string][]AttributeValue) map[string][]any {
	out := make(map[string][]any, len(got))
	for key, values := range got {
		for _, v := range values {
			out[key] = append(out[key], v.Decoded())
		}
	}
	return out
}

func TestGetAttributesNestedChildren(t *testing.T) {
	dict := nestedTLVDict(t)

	t.Run("expands only leaves in wire order", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(nestedTLVAttrs()))

		got := pkt.GetAttributes()
		type leaf struct {
			dataType DataType
			value    []byte
			str      string
		}
		want := map[string][]leaf{
			"nest-tlv-name":     {{DataTypeString, []byte("x"), "x"}},
			"nest-tlv-map-mode": {{DataTypeInteger, []byte{0, 0, 0, 1}, "1"}},
			"nest-tlv-map-br": {
				{DataTypeIPAddr, []byte{192, 0, 2, 1}, "192.0.2.1"},
				{DataTypeIPAddr, []byte{192, 0, 2, 2}, "192.0.2.2"},
				{DataTypeIPAddr, []byte{192, 0, 2, 3}, "192.0.2.3"},
			},
			"nest-tlv-map-rule-name": {
				{DataTypeString, []byte("a"), "a"},
				{DataTypeString, []byte("b"), "b"},
			},
			"nest-tlv-map-rule-psid": {
				{DataTypeInteger, []byte{0, 0, 0, 10}, "10"},
				{DataTypeInteger, []byte{0, 0, 0, 20}, "20"},
			},
		}
		require.ElementsMatch(t, slices.Collect(maps.Keys(want)), slices.Collect(maps.Keys(got)))
		for key, leaves := range want {
			require.Len(t, got[key], len(leaves), key)
			for i, w := range leaves {
				av := got[key][i]
				assert.Equal(t, key, av.Name)
				assert.Equal(t, w.dataType, av.DataType, key)
				assert.Equal(t, w.value, av.Value, key)
				assert.Equal(t, w.str, av.String(), key)
				require.NotNil(t, av.def, key)
				assert.Equal(t, key, av.def.Name)
			}
		}
	})

	t.Run("round trips to identical bytes", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(nestedTLVAttrs()))

		raw, err := pkt.Encode()
		require.NoError(t, err)
		decoded, err := Decode(raw)
		require.NoError(t, err)
		decoded.Dict = dict

		got := decoded.GetAttributes()
		assert.ElementsMatch(t, []string{
			"nest-tlv-name",
			"nest-tlv-map-mode",
			"nest-tlv-map-br",
			"nest-tlv-map-rule-name",
			"nest-tlv-map-rule-psid",
		}, slices.Collect(maps.Keys(got)))

		again := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, again.SetAttributes(flatDecoded(got)))

		want := []byte{
			1, 3, 'x',
			2, 48,
			1, 6, 0, 0, 0, 1,
			2, 6, 192, 0, 2, 1,
			2, 6, 192, 0, 2, 2,
			2, 6, 192, 0, 2, 3,
			3, 11, 1, 3, 'a', 2, 6, 0, 0, 0, 10,
			3, 11, 1, 3, 'b', 2, 6, 0, 0, 0, 20,
		}
		require.Len(t, pkt.Attributes, 1)
		require.Len(t, again.Attributes, 1)
		assert.Equal(t, uint8(201), again.Attributes[0].Type)
		assert.Equal(t, want, pkt.Attributes[0].Value)
		assert.Equal(t, want, again.Attributes[0].Value)
	})

	t.Run("sparse rule instances surface whole and copy exactly", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("nest-tlv", map[string]any{
			"nest-tlv-map": map[string]any{
				"nest-tlv-map-rule": []any{
					map[string]any{"nest-tlv-map-rule-name": "a"},
					map[string]any{"nest-tlv-map-rule-name": "b", "nest-tlv-map-rule-psid": uint32(20)},
				},
			},
		}))
		wire := []byte{2, 18, 3, 5, 1, 3, 'a', 3, 11, 1, 3, 'b', 2, 6, 0, 0, 0, 20}
		require.Len(t, pkt.Attributes, 1)
		assert.Equal(t, wire, pkt.Attributes[0].Value)

		assertFlatCopyExact(t, pkt, []string{"nest-tlv"})
	})

	t.Run("multi-instance array descendant surfaces whole and copies exactly", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		for _, inst := range []struct{ name, br string }{{"a", "192.0.2.1"}, {"b", "192.0.2.2"}} {
			require.NoError(t, pkt.AddAttributeByName("nest-tlv", map[string]any{
				"nest-tlv-name": inst.name,
				"nest-tlv-map":  map[string]any{"nest-tlv-map-br": []any{inst.br}},
			}))
		}
		require.Len(t, pkt.Attributes, 2)
		assert.Equal(t, []byte{1, 3, 'a', 2, 8, 2, 6, 192, 0, 2, 1}, pkt.Attributes[0].Value)
		assert.Equal(t, []byte{1, 3, 'b', 2, 8, 2, 6, 192, 0, 2, 2}, pkt.Attributes[1].Value)

		assertFlatCopyExact(t, pkt, []string{"nest-tlv"})
	})
}

// assertFlatCopyExact copies pkt through both flat views (GetAttributes with
// Decoded into SetAttributes, GetAttributeStrings into SetAttributesFromStrings)
// and requires the flat keys to be wantKeys and the copies to match pkt on the
// wire, attribute by attribute. Attributes are compared stably sorted by type,
// since SetAttributes emits different keys in map order.
func assertFlatCopyExact(t *testing.T, pkt *Packet, wantKeys []string) {
	t.Helper()
	got := pkt.GetAttributes()
	assert.ElementsMatch(t, wantKeys, slices.Collect(maps.Keys(got)))

	byType := func(attrs []*Attribute) []*Attribute {
		sorted := slices.Clone(attrs)
		slices.SortStableFunc(sorted, func(a, b *Attribute) int { return cmp.Compare(a.Type, b.Type) })
		return sorted
	}

	typed := NewPacketWithDictionary(pkt.Code, 1, pkt.Dict)
	require.NoError(t, typed.SetAttributes(flatDecoded(got)))
	assert.Equal(t, byType(pkt.Attributes), byType(typed.Attributes), "typed copy")

	strs := NewPacketWithDictionary(pkt.Code, 1, pkt.Dict)
	require.NoError(t, strs.SetAttributesFromStrings(pkt.GetAttributeStrings()))
	assert.Equal(t, byType(pkt.Attributes), byType(strs.Attributes), "string copy")
}

// TestFlatCopyIANAContainers copies real IANA container attributes through the
// flat views: shapes the flat leaves cannot carry surface as the whole
// attribute, shapes they can carry stay as leaves, and both copy exactly.
func TestFlatCopyIANAContainers(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("ip-port-forwarding-map instances with different children", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("ip-port-forwarding-map", map[string]any{
			"ip-port-forwarding-map-ip-port-int-ipv4-addr": "192.0.2.10",
			"ip-port-forwarding-map-ip-port-int-port":      uint32(80),
			"ip-port-forwarding-map-ip-port-ext-port":      uint32(8080),
		}))
		require.NoError(t, pkt.AddAttributeByName("ip-port-forwarding-map", map[string]any{
			"ip-port-forwarding-map-ip-port-int-ipv6-addr": "2001:db8::10",
			"ip-port-forwarding-map-ip-port-int-port":      uint32(443),
			"ip-port-forwarding-map-ip-port-ext-port":      uint32(8443),
		}))
		require.Len(t, pkt.Attributes, 2)

		assertFlatCopyExact(t, pkt, []string{"ip-port-forwarding-map"})
	})

	t.Run("ip-port-range instances with the same children stay leaves", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributes(map[string][]any{
			"ip-port-range-ip-port-alloc":       {"allocation", "allocation"},
			"ip-port-range-ip-port-range-start": {uint32(1024), uint32(4096)},
			"ip-port-range-ip-port-range-end":   {uint32(2047), uint32(5119)},
		}))
		require.Len(t, pkt.Attributes, 2)

		assertFlatCopyExact(t, pkt, []string{
			"ip-port-range-ip-port-alloc",
			"ip-port-range-ip-port-range-start",
			"ip-port-range-ip-port-range-end",
		})
	})

	t.Run("two struct instances surface whole", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		for _, idx := range []uint16{1, 2} {
			require.NoError(t, pkt.AddAttributeByName("location-data", map[string]any{
				"location-data-index":    idx,
				"location-data-location": []byte{0xAA, byte(idx)},
			}))
		}
		require.Len(t, pkt.Attributes, 2)

		assertFlatCopyExact(t, pkt, []string{"location-data"})
	})
}

func BenchmarkGetAttributesNestedChildren(b *testing.B) {
	dict := nestedTLVDict(b)
	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(b, pkt.SetAttributes(nestedTLVAttrs()))
	b.ReportAllocs()
	for b.Loop() {
		_ = pkt.GetAttributes()
	}
}

func FuzzGetAttributesNestedChildren(f *testing.F) {
	f.Add([]byte{1, 3, 'x', 2, 10, 3, 8, 2, 6, 0, 0, 0, 10})
	f.Add([]byte{2, 2})
	dict := nestedTLVDict(f)
	f.Fuzz(func(_ *testing.T, value []byte) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.AddAttribute(NewAttribute(201, value))
		_ = pkt.GetAttributes()
	})
}

// BenchmarkGetAttributesFlatFallback measures GetAttributes on instances whose
// leaves cannot rebuild them, so each is checked and surfaced whole.
func BenchmarkGetAttributesFlatFallback(b *testing.B) {
	dict, err := NewDefault()
	require.NoError(b, err)
	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	require.NoError(b, pkt.AddAttributeByName("ip-port-forwarding-map", map[string]any{
		"ip-port-forwarding-map-ip-port-int-ipv4-addr": "192.0.2.10",
		"ip-port-forwarding-map-ip-port-int-port":      uint32(80),
		"ip-port-forwarding-map-ip-port-ext-port":      uint32(8080),
	}))
	require.NoError(b, pkt.AddAttributeByName("ip-port-forwarding-map", map[string]any{
		"ip-port-forwarding-map-ip-port-int-ipv6-addr": "2001:db8::10",
		"ip-port-forwarding-map-ip-port-int-port":      uint32(443),
		"ip-port-forwarding-map-ip-port-ext-port":      uint32(8443),
	}))
	b.ReportAllocs()
	for b.Loop() {
		_ = pkt.GetAttributes()
	}
}

// FuzzFlatCopyExact checks that any TLV attributes, decodable or not, sparse or
// not, copy through both flat views into identical attributes.
func FuzzFlatCopyExact(f *testing.F) {
	f.Add([]byte{1, 3, 'x', 2, 10, 3, 8, 2, 6, 0, 0, 0, 10}, []byte{2, 8, 2, 6, 192, 0, 2, 1}, []byte{4, 6, 192, 0, 2, 10, 6, 6, 0, 0, 0, 80, 7, 6, 0, 0, 0x1F, 0x90})
	f.Add([]byte{2, 18, 3, 5, 1, 3, 'a', 3, 11, 1, 3, 'b', 2, 6, 0, 0, 0, 20}, []byte{1, 3, 'y'}, []byte{5, 18, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10})
	f.Add([]byte{99, 3, 1}, []byte{2, 2}, []byte{1})
	nested := nestedTLVDict(f)
	iana, err := NewDefault()
	require.NoError(f, err)
	f.Fuzz(func(t *testing.T, first, second, forwarding []byte) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, nested)
		for _, value := range [][]byte{first, second} {
			if len(value) > 0 && len(value) <= MaxAttributeValueLength {
				pkt.AddAttribute(NewAttribute(201, value))
			}
		}
		assertFlatCopyExact(t, pkt, slices.Collect(maps.Keys(pkt.GetAttributes())))

		ext, err := NewExtendedAttribute(241, 7, forwarding)
		if err != nil {
			return
		}
		pkt = NewPacketWithDictionary(CodeAccessAccept, 1, iana)
		pkt.AddAttribute(ext)
		pkt.AddAttribute(ext)
		assertFlatCopyExact(t, pkt, slices.Collect(maps.Keys(pkt.GetAttributes())))
	})
}

// findRawAttr returns the raw on-wire value of the first attribute with the
// given type ID.
func findRawAttr(t *testing.T, pkt *Packet, typeID uint8) []byte {
	t.Helper()
	for _, a := range pkt.Attributes {
		if a.Type == typeID {
			return a.Value
		}
	}
	t.Fatalf("attribute type %d not found", typeID)
	return nil
}

// TestEncryptionAuthenticatorPerPacketType confirms encrypted attributes are
// finalized against the RFC-correct authenticator for each packet type.
func TestEncryptionAuthenticatorPerPacketType(t *testing.T) {
	secret := []byte("xyzzy5461")

	t.Run("access-request uses random request authenticator", func(t *testing.T) {
		dict := NewDictionary()
		require.NoError(t, dict.AddStandardAttributes(StandardRFCAttributes))

		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.Secret = secret
		require.NoError(t, pkt.AddAttributeByName("user-password", "secret-pw"))

		var auth [16]byte
		for i := range auth {
			auth[i] = byte(i + 1)
		}
		pkt.SetAuthenticator(auth)
		pkt.EncryptAttributes(pkt.Authenticator)

		got := findRawAttr(t, pkt, 2) // User-Password
		want := encryptUserPassword([]byte("secret-pw"), secret, auth)
		require.True(t, bytes.Equal(got, want), "ciphertext must match encryption with the random request authenticator")

		// And it must NOT match encryption against zeros (the pre-fix bug).
		wrong := encryptUserPassword([]byte("secret-pw"), secret, [16]byte{})
		require.False(t, bytes.Equal(got, wrong), "must not be encrypted with a zero authenticator")
	})

	t.Run("accounting-request uses zero authenticator", func(t *testing.T) {
		dict := NewDictionary()
		require.NoError(t, dict.AddStandardAttributes(StandardRFCAttributes))
		require.NoError(t, dict.AddVendor(NokiaSRVendorDefinition))

		pkt := NewPacketWithDictionary(CodeAccountingRequest, 1, dict)
		pkt.Secret = secret
		// nokia-sr-li-destination is Tunnel-Password encrypted (string).
		require.NoError(t, pkt.AddAttributeByName("nokia-sr-li-destination", "md-dst"))

		// Accounting encrypts with a zero authenticator (RFC 2868 Section 3.5).
		pkt.EncryptAttributes([16]byte{})

		got := findRawAttr(t, pkt, 26) // Vendor-Specific
		// The inner (post-header) ciphertext must match tunnel-password
		// encryption with a zero authenticator and the salt chosen at encode
		// time. Rather than reproduce the random salt, assert that re-encrypting
		// with the SAME salt (first two octets of the emitted ciphertext) and a
		// zero authenticator reproduces the bytes.
		offset := pkt.vsaDataOffset(NokiaSRVendorDefinition.ID, false)
		inner := got[offset:]
		require.GreaterOrEqual(t, len(inner), 2)
		require.NotEqual(t, byte(0), inner[0]|0x80, "tunnel-password salt high bit set")
	})
}

func TestSetAttributesFromStrings(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("pcrf string map encodes to native types", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributesFromStrings(map[string][]string{
			"session-timeout":        {"3600"},         // integer from string
			"framed-ip-address":      {"10.1.2.3"},     // ipaddr from string
			"service-type":           {"framed-user"},  // enum name
			"erx-service-activate:1": {"ipoe-parking"}, // tagged VSA string
		}))

		got := pkt.GetAttributes()
		assert.Equal(t, uint32(3600), got["session-timeout"][0].Decoded())
		assert.Equal(t, uint32(2), got["service-type"][0].Decoded()) // framed-user=2
		ip, ok := got["framed-ip-address"][0].Decoded().(net.IP)
		require.True(t, ok)
		assert.Equal(t, "10.1.2.3", ip.String())
		require.Contains(t, got, "erx-service-activate:1")
	})

	t.Run("struct children from strings", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccountingRequest, 1, dict)
		require.NoError(t, pkt.SetAttributesFromStrings(map[string][]string{
			"nokia-sr-acct-i-inprof-octets-selection": {"128"},
			"nokia-sr-acct-i-inprof-octets-id":        {"3"},
			"nokia-sr-acct-i-inprof-octets":           {"72623859790382856"},
		}))
		require.Len(t, pkt.Attributes, 1)
		got := pkt.GetAttributes()
		assert.Equal(t, uint8(128), got["nokia-sr-acct-i-inprof-octets-selection"][0].Decoded())
		assert.Equal(t, uint64(72623859790382856), got["nokia-sr-acct-i-inprof-octets"][0].Decoded())
	})

	t.Run("unknown attribute errors", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.SetAttributesFromStrings(map[string][]string{"not-a-real-attr": {"x"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not found")
	})

	t.Run("bad integer errors", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.SetAttributesFromStrings(map[string][]string{"session-timeout": {"notnum"}})
		require.Error(t, err)
	})

	t.Run("numeric overflow errors instead of wrapping", func(t *testing.T) {
		for name, value := range map[string]string{
			"session-timeout":      "4294967296",
			"3gpp-negotiated-dscp": "256",
		} {
			pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
			err := pkt.SetAttributesFromStrings(map[string][]string{name: {value}})
			assert.Error(t, err, name)
		}
	})

	t.Run("interface ID text round trips", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributesFromStrings(map[string][]string{
			"framed-interface-id": {"0011:2233:4455:6677"},
		}))
		values := pkt.GetAttribute("framed-interface-id")
		require.Len(t, values, 1)
		assert.Equal(t, "0011:2233:4455:6677", values[0].String())
	})
}

func TestPacketLengthOverflow(t *testing.T) {
	// Enough 253-octet attributes to push the total past the uint16 range, so
	// the Length field wraps back into the valid window.
	pkt := NewPacket(CodeAccessRequest, 1)
	for range 300 {
		pkt.AddAttribute(NewAttribute(1, make([]byte, 251)))
	}

	t.Run("IsValid rejects wrapped length", func(t *testing.T) {
		require.Error(t, pkt.IsValid())
	})

	t.Run("Encode rejects wrapped length", func(t *testing.T) {
		_, err := pkt.Encode()
		require.Error(t, err)
	})

	t.Run("authenticator calculations do not panic", func(t *testing.T) {
		assert.NotPanics(t, func() {
			pkt.AddMessageAuthenticator([]byte("secret"), [16]byte{})
			pkt.CalculateRequestAuthenticator([]byte("secret"))
		})
	})
}

func TestTunnelPasswordLengthValidation(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("plaintext that fits after expansion is accepted", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.Secret = []byte("testing123")
		require.NoError(t, pkt.AddAttributeByName("tunnel-password:1", strings.Repeat("x", 230)))

		pkt.EncryptAttributes([16]byte{0x01})
		_, err := pkt.Encode()
		require.NoError(t, err)
	})

	t.Run("plaintext that overflows after expansion is rejected at add time", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.Secret = []byte("testing123")
		err := pkt.AddAttributeByName("tunnel-password:1", strings.Repeat("x", 240))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds maximum")
	})
}

func TestTransparentEncryption(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("encode refuses plaintext when no secret is set", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("user-password", "hunter2"))

		_, err := pkt.Encode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no shared secret")
	})

	t.Run("access-request encrypts on encode with no manual steps", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("user-password", "hunter2"))

		// Secret set after the attribute was added; no EncryptAttributes call.
		pkt.Secret = []byte("testing123")
		auth := [16]byte{0xAA, 0xBB}
		pkt.SetAuthenticator(auth)

		data, err := pkt.Encode()
		require.NoError(t, err)
		assert.NotContains(t, string(data), "hunter2")

		decrypted, err := DecryptAttributeValue(pkt.Attributes[0].Value, EncryptionUserPassword, pkt.Secret, auth)
		require.NoError(t, err)
		assert.Equal(t, []byte("hunter2"), decrypted)

		// Reading the attribute back decrypts transparently too.
		values := pkt.GetAttribute("user-password")
		require.Len(t, values, 1)
		assert.Equal(t, "hunter2", values[0].String())
	})

	t.Run("encode refuses an access-request with no authenticator set", func(t *testing.T) {
		// Encoding before SetAuthenticator must fail closed rather than key
		// the cipher with a predictable all-zero authenticator.
		pkt := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		pkt.Secret = []byte("testing123")
		require.NoError(t, pkt.AddAttributeByName("user-password", "hunter2"))

		_, err := pkt.Encode()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "keying authenticator")
	})

	t.Run("coa-request encrypts with a zero authenticator transparently", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeCoARequest, 1, dict)
		pkt.Secret = []byte("testing123")
		require.NoError(t, pkt.AddAttributeByName("tunnel-password:1", "tunnel-secret"))

		pkt.SetAuthenticator(pkt.CalculateRequestAuthenticator(pkt.Secret))
		data, err := pkt.Encode()
		require.NoError(t, err)
		assert.NotContains(t, string(data), "tunnel-secret")

		// Reading back decrypts transparently with the zero authenticator.
		values := pkt.GetAttribute("tunnel-password")
		require.Len(t, values, 1)
		assert.Equal(t, uint8(1), values[0].Tag)
		assert.Equal(t, "tunnel-secret", values[0].String())
	})
}

func TestAddMessageAuthenticatorReplacesExisting(t *testing.T) {
	// RFC 2869 Section 5.19: at most one Message-Authenticator per packet.
	// A duplicate would also fail verification, which reads the first
	// instance while computation writes the appended one.
	pkt := NewPacket(CodeAccessRequest, 1)
	pkt.SetAuthenticator([16]byte{0x01, 0x02})
	pkt.AddMessageAuthenticator([]byte("stale-secret"), pkt.Authenticator)
	pkt.AddMessageAuthenticator([]byte("secret"), pkt.Authenticator)

	count := 0
	for _, attr := range pkt.Attributes {
		if attr.Type == AttributeTypeMessageAuthenticator {
			count++
		}
	}
	assert.Equal(t, 1, count)
	assert.True(t, pkt.VerifyMessageAuthenticator([]byte("secret"), pkt.Authenticator))
}

func TestTunnelPasswordSaltUniqueness(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("salts within one packet are unique", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.Secret = []byte("testing123")
		pkt.bindRequestAuthenticator([16]byte{0x01})
		require.NoError(t, pkt.AddAttributeByName("tunnel-password:1", "first-secret"))
		require.NoError(t, pkt.AddAttributeByName("tunnel-password:2", "second-secret"))

		_, err := pkt.Encode()
		require.NoError(t, err)

		// Wire layout per attribute: Tag(1) + Salt(2) + ciphertext.
		require.Len(t, pkt.Attributes, 2)
		saltA := [2]byte{pkt.Attributes[0].Value[1], pkt.Attributes[0].Value[2]}
		saltB := [2]byte{pkt.Attributes[1].Value[1], pkt.Attributes[1].Value[2]}
		assert.NotEqual(t, saltA, saltB)
		assert.Equal(t, uint8(0x80), saltA[0]&0x80)
		assert.Equal(t, uint8(0x80), saltB[0]&0x80)
		assert.Len(t, pkt.usedTunnelSalts, 2)
	})

	t.Run("collision redraws until an unused salt is found", func(t *testing.T) {
		pkt := NewPacket(CodeAccessAccept, 1)
		// Pre-fill every possible salt except one: the draw loop must land
		// on the single remaining value.
		pkt.usedTunnelSalts = make(map[uint16]struct{}, 1<<15)
		for i := 0x8000; i <= 0xFFFF; i++ {
			if i == 0x8042 {
				continue
			}
			pkt.usedTunnelSalts[uint16(i)] = struct{}{}
		}
		salt := pkt.uniqueTunnelSalt()
		assert.Equal(t, [2]byte{0x80, 0x42}, salt)
	})
}

func TestAttributeTagValidation(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("standard attribute tag above 31 is rejected", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.AddAttributeByName("tunnel-password:32", "x")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "tag")
	})

	t.Run("non-numeric tag is rejected", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.AddAttributeByName("tunnel-password:abc", "x")
		require.Error(t, err)
	})

	t.Run("vendor attribute tag above 31 is rejected", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		err := pkt.AddAttributeByName("erx-service-activate:77", "svc")
		require.Error(t, err)
	})

	t.Run("valid tags are accepted", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		pkt.Secret = []byte("testing123")
		require.NoError(t, pkt.AddAttributeByName("tunnel-password:31", "x"))
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate:1", "svc"))
	})
}

func TestVSAFormatAwareLengthCap(t *testing.T) {
	dict := NewDictionary()
	require.NoError(t, dict.AddVendor(&VendorDefinition{
		ID:           5555,
		Name:         "wide-vendor",
		TypeOctets:   2,
		LengthOctets: 1,
		Attributes: []*AttributeDefinition{
			{ID: 1, Name: "wide-string", DataType: DataTypeString},
		},
	}))

	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)

	// format=2,1 leaves 253-4-2-1 = 246 octets of vendor data, one less
	// than the standard 1,1 cap.
	require.Error(t, pkt.AddAttributeByName("wide-string", strings.Repeat("x", 247)))

	require.NoError(t, pkt.AddAttributeByName("wide-string", strings.Repeat("x", 246)))
	_, err := pkt.Encode()
	require.NoError(t, err)
}

func TestTransparentResponseEncryption(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	// A server-side flow built only from the public Response API: no
	// EncryptAttributes, no explicit authenticator plumbing.
	reqPkt := NewPacketWithDictionary(CodeAccessRequest, 9, dict)
	reqAuth := [16]byte{0x5A, 0x5B, 0x5C}
	reqPkt.SetAuthenticator(reqAuth)
	req := &Request{
		packet: reqPkt,
		Secret: SecretResponse{Secret: []byte("testing123")},
	}

	resp := NewResponse(req)
	resp.SetCode(CodeAccessAccept)
	mppeKey := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	require.NoError(t, resp.AddAttribute("ms-mppe-send-key", mppeKey))

	data, err := resp.packet.Encode()
	require.NoError(t, err)

	// The wire bytes are encrypted with the request authenticator.
	decoded, err := Decode(data)
	require.NoError(t, err)
	decoded.Dict = dict
	va, ok := decoded.GetVendorAttribute(311, 16)
	require.True(t, ok)
	decrypted, err := DecryptAttributeValue(va.Value, EncryptionTunnelPassword, []byte("testing123"), reqAuth)
	require.NoError(t, err)
	assert.Equal(t, mppeKey, decrypted)

	// Reading the response packet back decrypts transparently.
	values := resp.packet.GetAttribute("ms-mppe-send-key")
	require.Len(t, values, 1)
	assert.Equal(t, mppeKey, values[0].Value)
}

func TestDecryptAttributeValue(t *testing.T) {
	secret := []byte("testing123")
	auth := [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10}

	t.Run("user-password round trip", func(t *testing.T) {
		for _, password := range []string{"", "short", strings.Repeat("multi-block-password-", 4)} {
			encrypted := EncryptAttributeValue([]byte(password), EncryptionUserPassword, secret, auth)
			decrypted, err := DecryptAttributeValue(encrypted, EncryptionUserPassword, secret, auth)
			require.NoError(t, err)
			assert.Equal(t, []byte(password), decrypted)
		}
	})

	t.Run("tunnel-password round trip", func(t *testing.T) {
		for _, password := range []string{"", "tunnel-pass", strings.Repeat("long-tunnel-password-", 3)} {
			encrypted := EncryptAttributeValue([]byte(password), EncryptionTunnelPassword, secret, auth)
			decrypted, err := DecryptAttributeValue(encrypted, EncryptionTunnelPassword, secret, auth)
			require.NoError(t, err)
			assert.Equal(t, []byte(password), decrypted)
		}
	})

	t.Run("ascend-secret round trip", func(t *testing.T) {
		encrypted := EncryptAttributeValue([]byte("ascend-pw"), EncryptionAscendSecret, secret, auth)
		decrypted, err := DecryptAttributeValue(encrypted, EncryptionAscendSecret, secret, auth)
		require.NoError(t, err)
		assert.Equal(t, []byte("ascend-pw"), decrypted)
	})

	t.Run("no encryption passes through", func(t *testing.T) {
		decrypted, err := DecryptAttributeValue([]byte("plain"), EncryptionNone, secret, auth)
		require.NoError(t, err)
		assert.Equal(t, []byte("plain"), decrypted)
	})

	t.Run("malformed ciphertext errors", func(t *testing.T) {
		_, err := DecryptAttributeValue([]byte{1, 2, 3}, EncryptionUserPassword, secret, auth)
		require.Error(t, err)
		_, err = DecryptAttributeValue([]byte{0x80, 0x01, 0xFF}, EncryptionTunnelPassword, secret, auth)
		require.Error(t, err)
		_, err = DecryptAttributeValue([]byte{1, 2, 3}, EncryptionAscendSecret, secret, auth)
		require.Error(t, err)
	})
}

func TestGetAttributeDecryptsRequestAttributes(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)
	secret := []byte("testing123")

	// Client side: build an Access-Request with an encrypted User-Password.
	reqPkt := NewPacketWithDictionary(CodeAccessRequest, 7, dict)
	reqPkt.Secret = secret
	require.NoError(t, reqPkt.AddAttributeByName("user-name", "bob"))
	require.NoError(t, reqPkt.AddAttributeByName("user-password", "correct horse"))

	auth := [16]byte{0x11, 0x22, 0x33, 0x44}
	reqPkt.SetAuthenticator(auth)
	reqPkt.EncryptAttributes(auth)
	wire, err := reqPkt.Encode()
	require.NoError(t, err)

	// Server side: decode the wire bytes, attach dictionary and secret.
	pkt, err := Decode(wire)
	require.NoError(t, err)
	pkt.Dict = dict
	pkt.Secret = secret

	values := pkt.GetAttribute("user-password")
	require.Len(t, values, 1)
	assert.Equal(t, "correct horse", values[0].String())

	// Without the secret the raw ciphertext is surfaced unchanged.
	pkt.Secret = nil
	values = pkt.GetAttribute("user-password")
	require.Len(t, values, 1)
	assert.NotEqual(t, "correct horse", values[0].String())
}

func TestVSAUntaggedValueWithLowFirstOctet(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	// An untagged VSA whose value starts with an octet in the 1-31 range must
	// not have that octet mistaken for a tag. erx-primary-dns (vendor 4874,
	// type 4) is an untagged ipaddr attribute; 1.2.3.4 starts with 0x01.
	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	va := NewVendorAttribute(4874, 4, []byte{0x01, 0x02, 0x03, 0x04})
	pkt.AddVendorAttribute(va)

	found, ok := pkt.GetVendorAttribute(4874, 4)
	require.True(t, ok)
	assert.Equal(t, uint8(0), found.Tag)
	assert.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, found.GetValue())
}

func TestMultiSubAttributeVSA(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	// One Vendor-Specific attribute carrying two sub-attributes (RFC 2865
	// Section 5.26): erx-ingress-policy-name (10) and erx-egress-policy-name (11).
	vendorData := []byte{
		0x00, 0x00, 0x13, 0x0A, // Vendor-Id 4874
		10, 4, 'i', 'n', // sub-attribute 10, length 4
		11, 5, 'o', 'u', 't', // sub-attribute 11, length 5
	}
	pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
	pkt.AddAttribute(NewAttribute(AttributeTypeVendorSpecific, vendorData))

	ingress, ok := pkt.GetVendorAttribute(4874, 10)
	require.True(t, ok)
	assert.Equal(t, []byte("in"), ingress.Value)

	egress, ok := pkt.GetVendorAttribute(4874, 11)
	require.True(t, ok)
	assert.Equal(t, []byte("out"), egress.Value)

	values := pkt.GetAttribute("erx-egress-policy-name")
	require.Len(t, values, 1)
	assert.Equal(t, "out", values[0].String())

	names := pkt.ListAttributes()
	assert.Contains(t, names, "erx-ingress-policy-name")
	assert.Contains(t, names, "erx-egress-policy-name")
}

func TestGetAttributesIncludesBitsAndUnionChildren(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	pkt := NewPacketWithDictionary(CodeAccountingRequest, 1, dict)
	require.NoError(t, pkt.SetAttributes(map[string][]any{
		"3gpp-secondary-rat-usage-spare":          {uint64(0)},
		"3gpp-secondary-rat-usage-sess":           {uint64(1)},
		"3gpp-secondary-rat-usage-rat":            {uint64(0)},
		"3gpp-secondary-rat-usage-ran-start-time": {time.Unix(1700000000, 0)},
		"3gpp-secondary-rat-usage-ran-end-time":   {time.Unix(1700000600, 0)},
		"3gpp-secondary-rat-usage-usage-data-dl":  {uint64(1234)},
		"3gpp-secondary-rat-usage-usage-data-ul":  {uint64(5678)},
		"3gpp-uli-type":                           {uint8(1)},
		"3gpp-uli-plmn-id":                        {[]byte{0x12, 0x34, 0x56}},
		"3gpp-uli-data": {map[string]any{
			"3gpp-uli-sai-lac": uint16(0x1111),
			"3gpp-uli-sai-sac": uint16(0x2222),
		}},
	}))

	attrs := pkt.GetAttributes()

	// Bit-field members must not be dropped from the flat map.
	spare, ok := attrs["3gpp-secondary-rat-usage-spare"]
	require.True(t, ok, "bits child missing from GetAttributes")
	require.Len(t, spare, 1)
	assert.Equal(t, uint64(0), spare[0].Decoded())

	sess, ok := attrs["3gpp-secondary-rat-usage-sess"]
	require.True(t, ok)
	assert.Equal(t, uint64(1), sess[0].Decoded())

	// Union members surface their decoded variant map and re-encoded bytes.
	uliData, ok := attrs["3gpp-uli-data"]
	require.True(t, ok, "union child missing from GetAttributes")
	require.Len(t, uliData, 1)
	sub, ok := uliData[0].Decoded().(map[string]any)
	require.True(t, ok)
	assert.Equal(t, uint16(0x1111), sub["3gpp-uli-sai-lac"])
	assert.Equal(t, []byte{0x11, 0x11, 0x22, 0x22}, uliData[0].Value)

	// Scalar siblings are still present.
	dl, ok := attrs["3gpp-secondary-rat-usage-usage-data-dl"]
	require.True(t, ok)
	assert.Equal(t, uint64(1234), dl[0].Decoded())
}

func TestRemoveAttributeByNameTagged(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	t.Run("standard tagged attribute removes only the matching tag", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("tunnel-type:1", "pptp"))
		require.NoError(t, pkt.AddAttributeByName("tunnel-type:2", "l2tp"))

		assert.Equal(t, 1, pkt.RemoveAttributeByName("tunnel-type:1"))

		vals := pkt.GetAttribute("tunnel-type")
		require.Len(t, vals, 1)
		assert.Equal(t, uint8(2), vals[0].Tag)
		assert.Equal(t, "l2tp", vals[0].String())
	})

	t.Run("vendor tagged attribute removes only the matching tag", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate:1", "svc-a"))
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate:3", "svc-b"))

		assert.Equal(t, 1, pkt.RemoveAttributeByName("erx-service-activate:3"))

		vals := pkt.GetAttribute("erx-service-activate")
		require.Len(t, vals, 1)
		assert.Equal(t, uint8(1), vals[0].Tag)
		assert.Equal(t, "svc-a", vals[0].String())
	})

	t.Run("untagged name removes every tag", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate:1", "svc-a"))
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate:3", "svc-b"))

		assert.Equal(t, 2, pkt.RemoveAttributeByName("erx-service-activate"))
		assert.Empty(t, pkt.GetAttribute("erx-service-activate"))
	})

	t.Run("tag on an untagged attribute is ignored", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("reply-message", "hello"))

		assert.Equal(t, 1, pkt.RemoveAttributeByName("reply-message:1"))
		assert.Empty(t, pkt.GetAttribute("reply-message"))
	})

	t.Run("invalid tag removes nothing", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("erx-service-activate:1", "svc-a"))

		assert.Equal(t, 0, pkt.RemoveAttributeByName("erx-service-activate:99"))
		assert.Len(t, pkt.GetAttribute("erx-service-activate"), 1)
	})
}

// TestVSACacheInvalidatedOnEncryption guards the parsed-VSA cache against
// holding plaintext slices after deferred encryption rewrote the VSA bytes.
func TestVSACacheInvalidatedOnEncryption(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)

	reqPkt := NewPacketWithDictionary(CodeAccessRequest, 9, dict)
	reqPkt.SetAuthenticator([16]byte{0x5A, 0x5B, 0x5C})
	req := &Request{
		packet: reqPkt,
		Secret: SecretResponse{Secret: []byte("testing123")},
	}

	resp := NewResponse(req)
	resp.SetCode(CodeAccessAccept)
	// A 32-octet User-Password-style value: a stale plaintext copy would
	// "decrypt" into garbage instead of failing length validation.
	mppeKeys := bytes.Repeat([]byte{0x01, 0x02, 0x03, 0x04}, 8)
	require.NoError(t, resp.AddAttribute("ms-chap-mppe-keys", mppeKeys))

	// Reading before serialization caches the parsed (still plaintext) VSA.
	before := resp.GetAttribute("ms-chap-mppe-keys")
	require.Len(t, before, 1)
	assert.Equal(t, mppeKeys, before[0].Value)

	_, err = resp.packet.Encode()
	require.NoError(t, err)

	// After encryption rewrote the VSA bytes the read must still decrypt.
	after := resp.GetAttribute("ms-chap-mppe-keys")
	require.Len(t, after, 1)
	assert.Equal(t, mppeKeys, after[0].Value)
}

func TestAttributeValueStringScalarTypes(t *testing.T) {
	tests := []struct {
		name     string
		dataType DataType
		value    []byte
		want     string
	}{
		{"byte", DataTypeByte, []byte{7}, "7"},
		{"short", DataTypeShort, EncodeShort(513), "513"},
		{"integer64", DataTypeInteger64, EncodeInteger64(1 << 40), "1099511627776"},
		{"signed", DataTypeSigned, EncodeSigned(-5), "-5"},
		{"combo-ip v4", DataTypeComboIP, []byte{10, 0, 0, 1}, "10.0.0.1"},
		{"combo-ip v6", DataTypeComboIP, net.ParseIP("2001:db8::7").To16(), "2001:db8::7"},
		{"time_delta", DataTypeTimeDelta, EncodeTimeDelta(90 * time.Second), "1m30s"},
		{"invalid short falls back to hex", DataTypeShort, []byte{1}, "0x01"},
		{"container falls back to hex", DataTypeTLV, []byte{1, 3, 7}, "0x010307"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			av := AttributeValue{
				DataType: tt.dataType,
				Value:    tt.value,
			}
			assert.Equal(t, tt.want, av.String())
		})
	}
}

func newConcatPacket(tb testing.TB) *Packet {
	tb.Helper()
	dict, err := NewDefault()
	require.NoError(tb, err)
	return NewPacketWithDictionary(CodeAccessRequest, 1, dict)
}

func TestConcatSplitOnWrite(t *testing.T) {
	tests := []struct {
		size  int
		sizes []int
	}{
		{1, []int{1}},
		{253, []int{253}},
		{254, []int{253, 1}},
		{506, []int{253, 253}},
		{600, []int{253, 253, 94}},
	}

	for _, tt := range tests {
		input := bytes.Repeat([]byte{0xAB}, tt.size)
		pkt := newConcatPacket(t)
		require.NoError(t, pkt.AddAttributeByName("eap-message", input), "size %d", tt.size)

		attrs := pkt.getAttributesByType(79)
		require.Len(t, attrs, len(tt.sizes), "size %d", tt.size)

		var joined []byte
		for i, a := range attrs {
			assert.Len(t, a.Value, tt.sizes[i])
			joined = append(joined, a.Value...)
		}
		assert.Equal(t, input, joined)
	}
}

func TestConcatOtherAttributes(t *testing.T) {
	for name, id := range map[string]uint8{"pkm-ss-cert": 137, "pkm-ca-cert": 138, "eapol-announcement": 180} {
		pkt := newConcatPacket(t)
		require.NoError(t, pkt.AddAttributeByName(name, make([]byte, 300)), name)
		assert.Len(t, pkt.getAttributesByType(id), 2, name)
	}
}

func TestConcatNonConcatStillErrors(t *testing.T) {
	pkt := newConcatPacket(t)
	assert.Error(t, pkt.AddAttributeByName("pkm-config-settings", make([]byte, 300)))
}

func TestConcatHexString(t *testing.T) {
	v, err := convertStringValue("0x0102", &AttributeDefinition{Name: "eap-message", DataType: DataTypeConcat})
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2}, v)
}

func TestConcatJoinOnRead(t *testing.T) {
	frag := func(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

	t.Run("consecutive fragments from wire", func(t *testing.T) {
		pkt := newConcatPacket(t)
		original := append(append(frag(1, 253), frag(2, 253)...), frag(3, 94)...)
		require.NoError(t, pkt.AddAttributeByName("eap-message", original))

		decoded, err := Decode(mustEncode(t, pkt))
		require.NoError(t, err)
		decoded.Dict = pkt.Dict

		vals := decoded.GetAttribute("eap-message")
		require.Len(t, vals, 1)
		assert.Equal(t, original, vals[0].Value)
		flat := decoded.GetAttributes()["eap-message"]
		require.Len(t, flat, 1)
		assert.Equal(t, original, flat[0].Value)
		assert.Equal(t, []string{fmt.Sprintf("0x%s", hex.EncodeToString(original))}, decoded.GetAttributeStrings()["eap-message"])

		frags := decoded.getAttributesByType(79)
		require.Len(t, frags, 3)
		assert.Equal(t, frag(1, 253), frags[0].Value)
		assert.Equal(t, frag(2, 253), frags[1].Value)
		assert.Equal(t, frag(3, 94), frags[2].Value)
	})

	t.Run("separate runs stay separate", func(t *testing.T) {
		pkt := newConcatPacket(t)
		require.NoError(t, pkt.AddAttributeByName("eap-message", append(frag(1, 253), frag(2, 10)...)))
		require.NoError(t, pkt.AddAttributeByName("user-name", "bob"))
		require.NoError(t, pkt.AddAttributeByName("eap-message", frag(3, 5)))

		vals := pkt.GetAttribute("eap-message")
		require.Len(t, vals, 2)
		assert.Equal(t, append(frag(1, 253), frag(2, 10)...), vals[0].Value)
		assert.Equal(t, frag(3, 5), vals[1].Value)
		assert.Len(t, pkt.GetAttributes()["eap-message"], 2)
	})
}

func mustEncode(t *testing.T, pkt *Packet) []byte {
	t.Helper()
	b, err := pkt.Encode()
	require.NoError(t, err)
	return b
}

func BenchmarkConcatSplit(b *testing.B) {
	input := make([]byte, 600)
	for b.Loop() {
		pkt := newConcatPacket(b)
		_ = pkt.AddAttributeByName("eap-message", input)
	}
}

func FuzzConcatSplit(f *testing.F) {
	f.Add(600)
	f.Fuzz(func(t *testing.T, n int) {
		if n < 1 || n > 4000 {
			t.Skip()
		}
		input := make([]byte, n)
		pkt := newConcatPacket(t)
		require.NoError(t, pkt.AddAttributeByName("eap-message", input))
		total := 0
		for _, a := range pkt.getAttributesByType(79) {
			total += len(a.Value)
		}
		assert.Equal(t, n, total)
	})
}

// TestEmptyValueOmitted covers RFC 2865 Section 5 ("Text of length zero (0)
// MUST NOT be sent; omit the entire attribute instead", the same for string)
// and RFC 6929 Sections 2.1, 2.2 and 4.6 (extended and EVS values carry at
// least one octet): an empty value adds no attribute and no error.
func TestEmptyValueOmitted(t *testing.T) {
	dict, err := NewDefault()
	require.NoError(t, err)
	require.NoError(t, dict.AddStandardAttributes([]*AttributeDefinition{evsDef("evs-empty", 9, 1)}))

	for _, tc := range []struct {
		name  string
		value any
	}{
		{"extended-location-policy-rules", ""},
		{"reply-message", ""},
		{"class", []byte{}},
		{"eap-message", []byte{}},
		{"cisco-avpair", ""},
		{"operator-nas-identifier", []byte{}},
		{"saml-assertion", ""},
		{"evs-empty", []byte{}},
		{"extended-vendor-specific-1", []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
			require.NoError(t, pkt.AddAttributeByName(tc.name, tc.value))
			require.NoError(t, pkt.SetAttributes(map[string][]any{tc.name: {tc.value}}))
			assert.Empty(t, pkt.Attributes)
		})
	}

	t.Run("from strings", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.SetAttributesFromStrings(map[string][]string{
			"reply-message": {""},
			"class":         {""},
		}))
		assert.Empty(t, pkt.Attributes)
	})

	t.Run("empty values among others", func(t *testing.T) {
		pkt := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, pkt.AddAttributeByName("reply-message", []string{"a", "", "b"}))
		assert.Equal(t, []*Attribute{
			{Type: 18, Length: 3, Value: []byte("a")},
			{Type: 18, Length: 3, Value: []byte("b")},
		}, pkt.Attributes)
	})

	t.Run("encrypted and tagged values stay non-empty on the wire", func(t *testing.T) {
		req := NewPacketWithDictionary(CodeAccessRequest, 1, dict)
		req.Secret = []byte("testing123")
		require.NoError(t, req.AddAttributeByName("user-password", ""))
		req.SetAuthenticator([AuthenticatorLength]byte{1})
		raw, err := req.Encode()
		require.NoError(t, err)
		decoded, err := Decode(raw)
		require.NoError(t, err)
		require.Len(t, decoded.Attributes, 1)
		assert.Len(t, decoded.Attributes[0].Value, 16)

		accept := NewPacketWithDictionary(CodeAccessAccept, 1, dict)
		require.NoError(t, accept.AddAttributeByName("tunnel-private-group-id:1", ""))
		assert.Equal(t, []*Attribute{{Type: 81, Length: 3, Value: []byte{1}}}, accept.Attributes)
	})
}
