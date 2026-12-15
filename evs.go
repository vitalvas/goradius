package goradius

import (
	"fmt"
)

// Extended-Vendor-Specific (EVS) wire-format constants per RFC 6929 Section 2.5.
const (
	// EVSExtendedType is the reserved extended type (26) that marks an
	// Extended-Vendor-Specific attribute.
	EVSExtendedType = 26
	// EVSVendorHeaderLength is the EVS vendor header after the extended-type byte:
	// Vendor-Id(4) + Vendor-Type(1).
	EVSVendorHeaderLength = 5
)

// NewEVSAttribute builds a short Extended-Vendor-Specific attribute (RFC 6929
// Section 2.5) for base types 241-244. The extended type is fixed at 26 (EVS) and the
// value is prefixed with the 4-byte Vendor-Id and 1-byte Vendor-Type. Wire format:
// Type(1) + Length(1) + Extended-Type(1=26) + Vendor-Id(4) + Vendor-Type(1) + Value.
func NewEVSAttribute(baseType uint8, vendorID uint32, vendorType uint8, value []byte) (*Attribute, error) {
	if !IsExtendedBaseType(baseType) || IsLongExtendedBaseType(baseType) {
		return nil, fmt.Errorf("invalid EVS base type %d (must be 241-244)", baseType)
	}
	// RFC 6929 Section 2.4: the EVS-Value field is one or more octets
	if len(value) == 0 {
		return nil, fmt.Errorf("EVS attribute requires a non-empty value")
	}

	return NewExtendedAttribute(baseType, EVSExtendedType, evsPayload(vendorID, vendorType, value))
}

// NewLongEVSAttributes builds a long Extended-Vendor-Specific attribute (RFC 6929
// Sections 2.2 and 2.4) for base types 245-246, fragmented like any long extended
// attribute. Only the first fragment carries the Vendor-Id and Vendor-Type. Wire
// format of the first fragment: Type(1) + Length(1) + Extended-Type(1=26) +
// Flags(1) + Vendor-Id(4) + Vendor-Type(1) + Value; later fragments carry Value only.
func NewLongEVSAttributes(baseType uint8, vendorID uint32, vendorType uint8, value []byte) ([]*Attribute, error) {
	if !IsLongExtendedBaseType(baseType) {
		return nil, fmt.Errorf("invalid long EVS base type %d (must be 245-246)", baseType)
	}
	// RFC 6929 Section 2.4: the EVS-Value field is one or more octets
	if len(value) == 0 {
		return nil, fmt.Errorf("EVS attribute requires a non-empty value")
	}
	return NewLongExtendedAttributes(baseType, EVSExtendedType, evsPayload(vendorID, vendorType, value))
}

// evsPayload prefixes value with the Vendor-Id and Vendor-Type header.
func evsPayload(vendorID uint32, vendorType uint8, value []byte) []byte {
	payload := make([]byte, EVSVendorHeaderLength+len(value))
	payload[0] = byte(vendorID >> 24)
	payload[1] = byte(vendorID >> 16)
	payload[2] = byte(vendorID >> 8)
	payload[3] = byte(vendorID)
	payload[4] = vendorType
	copy(payload[EVSVendorHeaderLength:], value)
	return payload
}

// ParseEVS extracts the Vendor-Id, Vendor-Type, and value from a short EVS attribute.
func ParseEVS(attr *Attribute) (vendorID uint32, vendorType uint8, value []byte, err error) {
	extType, payload, err := ParseExtendedAttribute(attr)
	if err != nil {
		return 0, 0, nil, err
	}
	if extType != EVSExtendedType {
		return 0, 0, nil, fmt.Errorf("attribute extended type %d is not EVS (%d)", extType, EVSExtendedType)
	}
	return splitEVSHeader(payload)
}

// splitEVSHeader splits an EVS payload (short, or a reassembled long chain) into
// its Vendor-Id, Vendor-Type and value.
func splitEVSHeader(payload []byte) (vendorID uint32, vendorType uint8, value []byte, err error) {
	// RFC 6929 Section 2.4: the vendor header is followed by at least one
	// EVS-Value octet
	if len(payload) < EVSVendorHeaderLength+1 {
		return 0, 0, nil, fmt.Errorf("EVS payload too short: %d bytes", len(payload))
	}

	vendorID = uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3])
	vendorType = payload[4]
	value = payload[EVSVendorHeaderLength:]
	return vendorID, vendorType, value, nil
}
