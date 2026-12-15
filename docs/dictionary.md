# RADIUS Dictionary Usage

This guide covers how to work with RADIUS
dictionaries for attribute definitions, validation,
and vendor-specific attributes.

## Dictionary Overview

The dictionary system provides:

- Fast attribute lookups by ID and name
- Vendor-specific attribute (VSA) support
- In-code dictionary definitions
- Type-safe attribute handling with data type support

## Dictionary Structure

The Dictionary uses efficient map-based lookups for
both standard and vendor-specific attributes.

### Creating a Dictionary

```go
import "go.vitalvas.com/goradius"

// Create a new dictionary
dict := goradius.NewDictionary()

// Add standard RFC attributes
dict.AddStandardAttributes(
    goradius.StandardRFCAttributes,
)

// Add vendor definitions
dict.AddVendor(goradius.ERXVendorDefinition)
```

## Data Types

### Supported Data Types

```go
const (
    DataTypeString     DataType = "string"
    DataTypeOctets     DataType = "octets"
    DataTypeInteger    DataType = "integer"
    DataTypeIPAddr     DataType = "ipaddr"
    DataTypeDate       DataType = "date"
    DataTypeIPv6Addr   DataType = "ipv6addr"
    DataTypeIPv6Prefix DataType = "ipv6prefix"
    DataTypeIfID       DataType = "ifid"
    DataTypeTLV        DataType = "tlv"
    DataTypeStruct     DataType = "struct"
    DataTypeEVS        DataType = "evs"
    DataTypeABinary    DataType = "abinary"

    // FreeRADIUS scalar types used by vendor dictionaries
    DataTypeByte      DataType = "byte"       // 1 octet
    DataTypeShort     DataType = "short"      // 2 octets
    DataTypeInteger64 DataType = "integer64"  // 8 octets
    DataTypeSigned    DataType = "signed"     // 4 octets, signed
    DataTypeComboIP   DataType = "combo-ip"   // 4 or 16 octets
    DataTypeTimeDelta DataType = "time_delta" // seconds, 4 octets

    // Struct members only
    DataTypeBits  DataType = "bits"
    DataTypeUnion DataType = "union"
)
```

Two more types come from RFC 8044:

```go
DataTypeIPv4Prefix DataType = "ipv4prefix"
DataTypeConcat     DataType = "concat"
```

`ipv4prefix` is a 6-octet value: a reserved octet, a
prefix length, and 4 address octets. It accepts a
`*net.IPNet`, a CIDR string, or a raw 6-octet `[]byte`
(reserved octet first, for example
`[]byte{0, 24, 192, 0, 2, 0}`). Decoding yields a
`*net.IPNet`. `pmip6-home-ipv4-hoa` and
`pmip6-visited-ipv4-hoa` use it:

```go
_, n, _ := net.ParseCIDR("192.0.2.0/24")
req.AddAttributeByName("pmip6-home-ipv4-hoa", n)
req.AddAttributeByName("pmip6-visited-ipv4-hoa", "198.51.100.0/24")

for _, v := range req.GetAttribute("pmip6-home-ipv4-hoa") {
    fmt.Println(v.Decoded().(*net.IPNet)) // 192.0.2.0/24
}
```

`concat` holds a value longer than 253 octets. The
library splits it into consecutive attributes on write
and joins them on read. A run that another attribute
breaks stays separate. `eap-message` and attributes 137
(`pkm-ss-cert`), 138 (`pkm-ca-cert`), and 180
(`eapol-announcement`) use it:

```go
req.AddAttributeByName("eap-message", make([]byte, 600))
// one joined value of 600 octets on read
len(req.GetAttribute("eap-message")) // 1
```

The container types `tlv`, `struct`, and `evs` describe
attributes whose value is composed of sub-attributes
(`Children`). `bits` and `union` are valid only as
struct members. See the "Complex Attribute Types"
section below for details.

### Attribute Definition Structure

```go
type AttributeDefinition struct {
    ID         uint32            // Attribute ID
    Name       string            // Attribute name
    DataType   DataType          // Data type
    Usage      AttributeUsage    // Per-packet-type bitmask
    Encryption EncryptionType    // Encryption
    HasTag     bool              // Tagging
    Array      bool              // Multi-value
    Multiline  bool              // Multiline continuation
    Extended   bool              // RFC 6929 extended attribute
    Size       int               // Fixed width for struct members
    Values     map[string]uint32 // Enum values
    Bits       int               // Width of a bits struct member
    UnionKey   string            // Sibling member selecting a union layout
    VendorID   uint32            // EVS vendor ID
    VendorType uint8             // EVS vendor type

    // Children holds sub-attributes for tlv, struct, and
    // evs container types, and the variants of a union.
    Children []*AttributeDefinition
}
```

`LookupChildByID` and `LookupChildByName` find a child
of a container definition:

```go
def, _ := dict.LookupByAttributeName("cisco-example-tlv")
child, ok := def.LookupChildByName("tlv-name")
child, ok = def.LookupChildByID(1)
```

Attribute names (and child names) must be lowercase only.

### Usage Bitmask

`Usage` restricts an attribute to specific packet types with
one bit per packet kind:

```go
UsageAccessRequest  UsageAccessAccept  UsageAccessReject
UsageAccessChallenge
UsageAccountingRequest  UsageAccountingResponse
UsageCoARequest  UsageCoAACK  UsageCoANAK
UsageDisconnectRequest  UsageDisconnectACK  UsageDisconnectNAK
```

Combined masks are available: `UsageAccessAll`,
`UsageAccountingAll`, `UsageCoAAll`, `UsageDisconnectAll`,
`UsageAllRequests`, `UsageAllResponses`, and `UsageAll`. The
zero value means unrestricted.

The standard RFC attributes ship with masks transcribed from
the RFC "Table of Attributes" sections (RFC 2865, 2866, 2868,
2869, 3162, 4372, 4675, 4818, 4849, and 5176). Vendor
dictionaries carry masks too. The check is in
`Packet.AddAttributeByName`, so it covers `SetAttributes`,
`SetAttributesFromStrings`, the client methods, and the
`Response` setters: an attribute not allowed in the packet
type is silently skipped. Packet codes with no usage bit
(Status-Server, Status-Client, Protocol-Error, and the RFC
3575 codes) are never restricted. Set the response code
before adding attributes so the right mask applies:

```go
resp := goradius.NewResponse(req)
resp.SetCode(goradius.CodeAccessAccept)
resp.SetAttribute("session-timeout", 3600)
```

`AttributeDefinition.AllowedIn(code)` exposes the same check
for custom validation on received packets.

### Encryption Types

```go
const (
    EncryptionNone           EncryptionType = ""
    EncryptionUserPassword   EncryptionType = "user-password"
    EncryptionTunnelPassword EncryptionType = "tunnel-password"
    EncryptionAscendSecret   EncryptionType = "ascend-secret"
)
```

## Dictionary Lookups

### Lookup Standard Attributes

```go
// Lookup by ID
attr, exists := dict.LookupStandardByID(1)
if exists {
    fmt.Printf(
        "Attribute: %s, Data Type: %s\n",
        attr.Name, attr.DataType,
    )
}

// Lookup by name
attr, exists = dict.LookupStandardByName(
    "user-name",
)
if exists {
    fmt.Printf(
        "Attribute ID: %d, Data Type: %s\n",
        attr.ID, attr.DataType,
    )
}
```

### Lookup Vendor Attributes

```go
// Lookup vendor by ID
vendor, exists := dict.LookupVendorByID(
    goradius.ERXVendorDefinition.ID,
)
if exists {
    fmt.Printf("Vendor: %s\n", vendor.Name)
}

// Lookup vendor attribute by IDs
attr, exists := dict.LookupVendorAttributeByID(
    goradius.ERXVendorDefinition.ID, 1,
)
if exists {
    fmt.Printf(
        "Vendor Attribute: %s\n", attr.Name,
    )
}

// Lookup any attribute by name
// (works for both standard and vendor attributes)
attr, exists = dict.LookupByAttributeName(
    "erx-service-activate",
)
if exists {
    fmt.Printf("Attribute ID: %d\n", attr.ID)
}

// Find vendor ID for a vendor attribute
vendorID, exists := dict.LookupVendorIDByAttributeName(
    "erx-service-activate",
)
if exists {
    fmt.Printf("Vendor ID: %d\n", vendorID)
}
```

### Get All Vendors

```go
vendors := dict.GetAllVendors()
for _, vendor := range vendors {
    fmt.Printf(
        "Vendor: %s (ID: %d)\n",
        vendor.Name, vendor.ID,
    )
    for _, attr := range vendor.Attributes {
        fmt.Printf(
            "  - %s (ID: %d, Type: %s)\n",
            attr.Name, attr.ID, attr.DataType,
        )
    }
}
```

### Get All Attributes

`GetAllAttributes` returns every top-level attribute
definition, standard and vendor alike, in no
particular order:

```go
for _, attr := range dict.GetAllAttributes() {
    fmt.Printf(
        "%s (ID: %d, Type: %s)\n",
        attr.Name, attr.ID, attr.DataType,
    )
}
```

## Using Dictionaries with Packets

### Adding Attributes by Name

```go
import "go.vitalvas.com/goradius"

// Create packet with dictionary
req := goradius.NewPacketWithDictionary(
    goradius.CodeAccessRequest, 1, dict,
)

// Add attribute by name
req.AddAttributeByName("user-name", "john.doe")
req.AddAttributeByName(
    "framed-ip-address", "192.0.2.11",
)

// Add vendor attribute by name; erx-primary-dns is
// only allowed in an Access-Accept
resp := goradius.NewPacketWithDictionary(
    goradius.CodeAccessAccept, 1, dict,
)
resp.AddAttributeByName(
    "erx-primary-dns", "8.8.8.8",
)
```

### Adding Attributes with Encryption

Encryption is transparent. Set the shared secret on
the packet and add the attribute by name:

```go
req.Secret = []byte("testing123")
req.AddAttributeByName("user-password", "secret123")
```

The value is encrypted on `Encode` with the packet's
authenticator, based on the attribute definition. See
[packets.md](packets.md).

### Working with Enumerated Values

```go
// If an attribute has enumerated values in
// the dictionary, you can use the string name
// instead of numeric value. Value names must
// be lowercase, like attribute names.
dict := goradius.NewDictionary()
attr := &goradius.AttributeDefinition{
    ID:       6,
    Name:     "service-type",
    DataType: goradius.DataTypeInteger,
    Values: map[string]uint32{
        "login-user":  1,
        "framed-user": 2,
    },
}

// Add to dictionary; uppercase names are rejected
err := dict.AddStandardAttributes(
    []*goradius.AttributeDefinition{attr},
)
if err != nil {
    log.Fatal(err)
}

req := goradius.NewPacketWithDictionary(
    goradius.CodeAccessRequest, 1, dict,
)

// Use enumerated value by name
req.AddAttributeByName(
    "service-type", "login-user",
) // Converts to 1

// Decoding maps the number back to its name
req.GetAttribute("service-type")[0].String() // "login-user"
```

A fresh `NewDictionary()` has no attributes, so the
definition does not collide with the built-in
`service-type`. Adding a definition whose ID or name is
already present is a duplicate error. The attribute has
no usage mask, so it is allowed in every packet code.

The built-in dictionary names the values IANA has
assigned, including newer ones such as `nas-port-type`
`"xpon-passive-optical-network"` and `service-type`
`"additional-authorization"`.

## Vendor-Specific Attributes

### Defining Vendor Attributes

```go
// An empty dictionary: the built-in ERX vendor (4874)
// is already present in NewDefault()
dict := goradius.NewDictionary()

// Define vendor with attributes
vendor := &goradius.VendorDefinition{
    ID:          4874,
    Name:        "erx",
    Attributes: []*goradius.AttributeDefinition{
        {
            ID:       1,
            Name:     "erx-service-activate",
            DataType: goradius.DataTypeString,
            HasTag:   true,
        },
        {
            ID:       4,
            Name:     "erx-primary-dns",
            DataType: goradius.DataTypeIPAddr,
        },
    },
}

// Add vendor to dictionary
if err := dict.AddVendor(vendor); err != nil {
    log.Fatal(err)
}
```

### Vendor Header Format

`TypeOctets` and `LengthOctets` on a
`VendorDefinition` describe the width of the
Vendor-Type and Vendor-Length fields inside the VSA,
matching the FreeRADIUS `format=t,l` dictionary flag.
Both zero means the RFC 2865 layout of a 1-octet type
and a 1-octet length. Supported widths are 1, 2, or 4
for the type and 0, 1, or 2 for the length; a length
width of 0 means the vendor carries no length field.
Alcatel-ESAM, for example, uses a 2-octet type:

```go
vendor := &goradius.VendorDefinition{
    ID:           637,
    Name:         "alcatel-esam",
    TypeOctets:   2,
    LengthOctets: 1,
    Attributes:   attrs,
}
```

The packet API encodes and decodes VSAs for the
vendor with these widths automatically.

### Using VSAs in Packets

The recommended approach is to use the dictionary API
which handles VSA encoding automatically:

```go
// The ERX attributes below are allowed in an Access-Accept
resp := goradius.NewPacketWithDictionary(
    goradius.CodeAccessAccept, 1, dict,
)

// Add vendor attribute by name
resp.AddAttributeByName(
    "erx-primary-dns", "8.8.8.8",
)
resp.AddAttributeByName(
    "erx-secondary-dns", "8.8.4.4",
)

// Add tagged vendor attribute using colon notation
resp.AddAttributeByName(
    "erx-service-activate:1", "ipoe-parking",
)
resp.AddAttributeByName(
    "erx-service-activate:3",
    "svc-ipoe-policer(52428800, 52428800)",
)
```

The library looks up the vendor ID from the dictionary,
encodes the VSA with the proper structure, and handles
tagging if the attribute supports it.

### Retrieving VSAs from Packets

Use the high-level dictionary API for retrieving
vendor attributes:

```go
// Get vendor attribute by name
dnsValues := resp.GetAttribute("erx-primary-dns")
if len(dnsValues) > 0 {
    fmt.Printf(
        "Primary DNS: %s\n",
        dnsValues[0].String(),
    )
}

// Get all vendor attributes (including tagged ones)
services := resp.GetAttribute(
    "erx-service-activate",
)
for _, svc := range services {
    if svc.Tag > 0 {
        fmt.Printf(
            "Service (Tag %d): %s\n",
            svc.Tag, svc.String(),
        )
    }
}
```

## Multiline Attributes

Attributes marked `Multiline: true` (for example the Juniper
authorization attributes) carry values longer than one
attribute allows by splitting them across multiple instances
of the same attribute. Every instance except the last ends
with the literal continuation marker `<contd>`, matching the
on-wire behavior of Junos devices. Vendor attributes split at
247 octets, standard attributes at 253.

`AddAttributeByName` splits long string values automatically,
and `GetAttributeString` joins the instances back together in
packet order, stripping the markers:

```go
resp := goradius.NewPacketWithDictionary(
    goradius.CodeAccessAccept, 1, dict,
)
resp.AddAttributeByName("juniper-user-permissions", longPermissions)
// produces as many instances as needed

permissions := resp.GetAttributeString("juniper-user-permissions")
// returns the joined value
```

`SplitMultilineAttribute` and `JoinMultilineAttribute`
expose the same split and join for values handled outside
the packet API, and `ContinuationMarker` holds the
`<contd>` suffix:

```go
chunks := goradius.SplitMultilineAttribute(
    longValue, goradius.MaxVSAValueLength,
)
joined := goradius.JoinMultilineAttribute(chunks)
```

## Complex Attribute Types

Beyond scalar types, the dictionary supports the
container and extended attribute formats defined by
RFC 6929. These use the `Children` field to describe
sub-attributes.

### TLV Attributes

A TLV (Type-Length-Value) attribute carries a sequence
of sub-attributes, each encoded as
`child_type(1) + child_length(1) + child_value`.
Define the children on the parent attribute and pass a
`map[string]any` keyed by child name:

```go
err := dict.AddVendor(&goradius.VendorDefinition{
    ID:   9,
    Name: "cisco",
    Attributes: []*goradius.AttributeDefinition{
        {
            ID:       220,
            Name:     "cisco-example-tlv",
            DataType: goradius.DataTypeTLV,
            Children: []*goradius.AttributeDefinition{
                {ID: 1, Name: "tlv-name", DataType: goradius.DataTypeString},
                {ID: 2, Name: "tlv-count", DataType: goradius.DataTypeInteger},
            },
        },
    },
})
if err != nil {
    return err
}

// Add a TLV value (encoded inside a VSA for Cisco)
err = req.AddAttributeByName("cisco-example-tlv", map[string]any{
    "tlv-name":  "svc",
    "tlv-count": uint32(5),
})
if err != nil {
    return err
}

// Read it back and decode the children
for _, v := range req.GetAttribute("cisco-example-tlv") {
    children, err := v.Children()
    if err == nil {
        fmt.Println(children["tlv-name"], children["tlv-count"])
    }
}
```

Child sub-attributes are emitted in ascending child-ID
order. Unknown child IDs encountered during decoding are
preserved as raw bytes keyed by their decimal child ID,
or as a `[]any` of raw bytes when the ID repeats.
`EncodeTLV` accepts the same keys. So a decoded map,
unknown children included, can be sent again:

```go
children, err := req.GetAttribute("cisco-example-tlv")[0].Children()
// children["99"] == []byte{0xaa, 0xbb}
err = resp.AddAttributeByName("cisco-example-tlv", children)
```

#### Repeated and nested children

A child with `Array: true` holds several values in one
container instance. You write and read it as a `[]any`,
in order. A child of type `tlv` nests another level and
takes a `map[string]any`, recursively. Child names are
globally unique, so each child is named after its full
parent name, for example
`softwire46-configuration-softwire46-map-e-softwire46-br`.

`softwire46-configuration` (RFC 8658) is a real nested
example. Its MAP-E child holds a Basic Mapping Rule and
an Array of Border Relay addresses:

```go
const (
    mapE = "softwire46-configuration-softwire46-map-e"
    bmr  = mapE + "-softwire46-rule-bmr"
)

err := resp.AddAttributeByName("softwire46-configuration", map[string]any{
    mapE: map[string]any{
        bmr: map[string]any{
            bmr + "-rule-ipv6-prefix": "2001:db8::/32",
            bmr + "-rule-ipv4-prefix": "192.0.2.0/24",
            bmr + "-ea-length":        uint32(8),
        },
        mapE + "-softwire46-br": []any{
            "2001:db8:1::1", "2001:db8:1::2",
        },
    },
})
```

#### Flat-key form

`SetAttributes` addresses a child at any depth by its
flat name, with no nesting. The same attribute as above:

```go
err := resp.SetAttributes(map[string][]any{
    bmr + "-rule-ipv6-prefix":  {"2001:db8::/32"},
    bmr + "-rule-ipv4-prefix":  {"192.0.2.0/24"},
    bmr + "-ea-length":         {uint32(8)},
    mapE + "-softwire46-br":    {"2001:db8:1::1", "2001:db8:1::2"},
})
```

The flat form follows these rules:

- Any depth is addressed by the child's flat name.
- A TLV child with several values splits them by
  position at its nearest `Array` container ancestor.
  With no such ancestor, it splits them at the top level,
  where N values make N attribute instances. A child
  with fewer values is absent from the later instances.
  This applies to TLV parents only. A struct or EVS child
  takes exactly one value.
- An `Array` scalar takes all its values into its single
  enclosing instance, as `softwire46-br` does above.
- Passing a key together with one of its own descendant
  keys is an error.

`softwire46-priority` is a TLV whose only child is an
Array, so one instance carries every value:

```go
err := resp.SetAttributes(map[string][]any{
    "softwire46-priority-softwire46-option-code": {"map-e", "map-t"},
})
```

`GetAttributes` expands containers down to the leaves,
keyed by the flat child names. It returns one value per
Array element and per instance, in wire order.

Leaves regroup by position in `SetAttributes`, so some
shapes cannot be carried as leaves. Examples are instances
that omit a child a later instance has, sparse
Array-container instances, more than one instance with an
Array descendant, and more than one struct or EVS
instance. `GetAttributes` returns such an attribute whole,
under its own name. Its `Decoded()` value is the raw bytes,
and its `String()` value is the same bytes as hex.
`SetAttributes` and `SetAttributesFromStrings` accept both
forms for a container's own name. So copying a flat map
into another packet always produces the same attributes:

```go
flat := req.GetAttributes()
copied := make(map[string][]any, len(flat))
for name, values := range flat {
    for _, v := range values {
        copied[name] = append(copied[name], v.Decoded())
    }
}
err := resp.SetAttributes(copied)
// two ip-port-forwarding-map instances, one with an IPv4
// and one with an IPv6 internal address, arrive under
// "ip-port-forwarding-map" and are copied unchanged
```

#### Several instances of one container

Several values for each child of one top-level TLV make
several instances of it. `ip-port-range` (RFC 8045) with
two TCP port allocations (an allocation carries
`IP-Port-Alloc`, `IP-Port-Range-Start` and
`IP-Port-Range-End`):

```go
err := resp.SetAttributes(map[string][]any{
    "ip-port-range-ip-port-type":        {uint32(6), uint32(6)},
    "ip-port-range-ip-port-alloc":       {"allocation", "allocation"},
    "ip-port-range-ip-port-range-start": {uint32(1024), uint32(2048)},
    "ip-port-range-ip-port-range-end":   {uint32(2047), uint32(3071)},
})
// len(resp.GetAttribute("ip-port-range")) == 2
```

#### Mandatory children

When an IANA TLV attribute is missing a sub-TLV its RFC
makes mandatory, sending it fails. The check runs on what
would go on the wire, after empty values are dropped. The
rules apply to TLVs that have something to send: a TLV
whose children are all empty is omitted without error.
The rules are not checked on decode. They are:

- `ip-port-limit-info`: IP-Port-Limit (RFC 8045 Section
  3.1.1).
- `ip-port-range`: IP-Port-Alloc. An allocation also
  needs IP-Port-Range-Start and IP-Port-Range-End (RFC
  8045 Section 3.1.2).
- `ip-port-forwarding-map`: IP-Port-Int-Port and
  IP-Port-Ext-Port, plus IP-Port-Int-IPv4-Addr or
  IP-Port-Int-IPv6-Addr (RFC 8045 Section 3.1.3).
- `softwire46-configuration`: at least one of MAP-E,
  MAP-T, and Lightweight 4over6 (RFC 8658 Section 3.1).
  MAP-E needs a BMR and a BR. MAP-T needs a BMR and the
  DMR. Lightweight 4over6 needs a BR and the V4V6Bind.
  Every BMR and FMR needs its Rule-IPv6-Prefix.
- `softwire46-priority`: at least one option code (RFC
  8658 Section 3.2).
- `softwire46-multicast`: ASM-Prefix64 or SSM-Prefix64.
  SSM-Prefix64 also needs U-Prefix64 (RFC 8658 Section
  3.3).

```go
err := resp.AddAttributeByName("ip-port-range", map[string]any{
    "ip-port-range-ip-port-alloc":       "allocation",
    "ip-port-range-ip-port-range-start": uint32(1024),
})
// ... TLV "ip-port-range": missing required child
// "ip-port-range-ip-port-range-end"
```

Raw bytes given for a whole attribute, as a flat copy
does, are sent unchanged and are not checked against
these rules, so a received attribute still copies
exactly.

### Struct Attributes

A struct attribute is a fixed-layout binary record whose
members are written sequentially with no per-member
header. Fixed-width scalar types (byte, short, integer,
signed, time_delta, date, ipaddr, integer64, ifid,
ipv6addr) determine their own width. A string or octets
member needs an explicit `Size`, except as the final
member, where it may omit `Size` and takes the remaining
bytes (RFC 5580 location-information):

```go
{
    ID:       221,
    Name:     "cisco-example-struct",
    DataType: goradius.DataTypeStruct,
    Children: []*goradius.AttributeDefinition{
        {ID: 1, Name: "s-count", DataType: goradius.DataTypeInteger},
        {ID: 2, Name: "s-addr", DataType: goradius.DataTypeIPAddr},
        {ID: 3, Name: "s-label", DataType: goradius.DataTypeString, Size: 4},
    },
}

req.AddAttributeByName("cisco-example-struct", map[string]any{
    "s-count": uint32(1),
    "s-addr":  "10.0.0.1",
    "s-label": "ab",
})
```

All members must be supplied. Decoding rejects a stream
with trailing bytes or one too short for the layout.

#### Bit Fields and Unions

A `bits` member is a sub-octet unsigned integer whose
width is given by `Bits` (FreeRADIUS `bit[N]`).
Consecutive bit members are packed MSB-first and must
together fill a whole number of octets. A `union`
member is the final member of its struct; `UnionKey`
names the sibling whose value selects the layout.
Each variant in `Children` is a nested struct whose
ID is the matching key value, and the union value is
the map of that variant's members:

```go
{
    ID:       222,
    Name:     "cisco-example-flags",
    DataType: goradius.DataTypeStruct,
    Children: []*goradius.AttributeDefinition{
        {ID: 1, Name: "f-version", DataType: goradius.DataTypeBits, Bits: 4},
        {ID: 2, Name: "f-kind", DataType: goradius.DataTypeBits, Bits: 4},
        {
            ID:       3,
            Name:     "f-body",
            DataType: goradius.DataTypeUnion,
            UnionKey: "f-kind",
            Children: []*goradius.AttributeDefinition{
                {
                    ID:       1,
                    Name:     "f-v4",
                    DataType: goradius.DataTypeStruct,
                    Children: []*goradius.AttributeDefinition{
                        {ID: 1, Name: "f-addr", DataType: goradius.DataTypeIPAddr},
                    },
                },
                {
                    ID:       2,
                    Name:     "f-named",
                    DataType: goradius.DataTypeStruct,
                    Children: []*goradius.AttributeDefinition{
                        {ID: 1, Name: "f-label", DataType: goradius.DataTypeString, Size: 4},
                    },
                },
            },
        },
    },
}

req.AddAttributeByName("cisco-example-flags", map[string]any{
    "f-version": uint32(1),
    "f-kind":    uint32(1),
    "f-body":    map[string]any{"f-addr": "10.0.0.1"},
})
```

The built-in 3GPP dictionary uses this layout for
`3gpp-user-location-info`.

#### Container Codecs

`EncodeTLV`, `DecodeTLV`, `EncodeStruct`, and
`DecodeStruct` expose the container encoders for use
outside the packet API. Each takes the parent
definition and works on a `map[string]any` keyed by
child name:

```go
raw, err := goradius.EncodeTLV(def, map[string]any{
    "tlv-name":  "svc",
    "tlv-count": uint32(5),
})
values, err := goradius.DecodeTLV(def, raw)
```

### Extended Attributes (RFC 6929)

Extended attributes use standard types 241-246. Set
`Extended: true` and encode the attribute ID as
`baseType*ExtendedIDShift + extendedType`:

```go
dict.AddStandardAttributes([]*goradius.AttributeDefinition{
    {
        // base type 241, extended type 200; the default
        // dictionary already uses the lower extended types
        ID:       241*goradius.ExtendedIDShift + 200,
        Name:     "ext-example",
        DataType: goradius.DataTypeString,
        Extended: true,
    },
})

req.AddAttributeByName("ext-example", "hello")
```

Short extended types (241-244) carry a single value.
Long extended types (245-246) carry a Flags byte with a
More (M) bit and are automatically fragmented across
multiple attribute instances when the value exceeds a
single attribute, then reassembled on read.

### Extended-Vendor-Specific (EVS) Attributes

EVS attributes (RFC 6929 Section 2.5) let a vendor define
attributes beyond the standard 255-type VSA limit. Set
`DataType: evs`, `Extended: true`, and provide `VendorID`
and `VendorType`. The inner value is raw octets, or a TLV
when `Children` are defined:

```go
dict.AddStandardAttributes([]*goradius.AttributeDefinition{
    {
        ID:         241*goradius.ExtendedIDShift + goradius.EVSExtendedType,
        Name:       "evs-example",
        DataType:   goradius.DataTypeEVS,
        Extended:   true,
        VendorID:   9,
        VendorType: 1,
        Children: []*goradius.AttributeDefinition{
            {ID: 1, Name: "evs-name", DataType: goradius.DataTypeString},
        },
    },
})

req.AddAttributeByName("evs-example", map[string]any{
    "evs-name": "svc",
})
```

EVS is supported for the short extended base types
(241-244) and for the long extended base types
(245-246).

Several vendors can define EVS attributes on the same
base type. The dictionary keys each definition by base
type, Vendor-Id, and Vendor-Type, so two definitions on
`241*ExtendedIDShift + EVSExtendedType` with different `VendorID` or
`VendorType` values do not collide.

Build a long EVS attribute with `NewLongEVSAttributes`.
It fragments the value across consecutive attributes.
Only the first fragment carries the Vendor-Id and
Vendor-Type header:

```go
// Long-Extended-Type-1
attrs, err := goradius.NewLongEVSAttributes(
    goradius.LongExtendedTypeMin, 9, 1, make([]byte, 600),
)
// len(attrs) == 3 for a 600 octet value
for _, a := range attrs {
    req.AddAttribute(a)
}
```

The dictionary also defines `extended-vendor-specific-1`
through `extended-vendor-specific-6` (extended type 26 on
base types 241-246, `VendorID` 0). These are catch-alls:
they list EVS attributes from vendors that have no
definition. A catch-all value is the raw EVS payload,
with the 4-octet Vendor-Id and the 1-octet Vendor-Type
first. `VendorID` and `VendorType` are also set on the
value. Sending by a catch-all name takes the same
payload, so an unknown vendor's EVS copies through the
flat views unchanged:

```go
// Vendor-Id 311, Vendor-Type 7, value 0xBB
err := req.AddAttributeByName("extended-vendor-specific-1",
    []byte{0, 0, 0x01, 0x37, 7, 0xBB})
```

A non-empty payload shorter than the header plus one
value octet fails (an empty one is omitted, like any
empty value):

```go
err := req.AddAttributeByName("extended-vendor-specific-1",
    []byte{0, 0, 0x01, 0x37})
// EVS attribute "extended-vendor-specific-1" is a
// catch-all: its value must start with the 4-octet
// Vendor-Id and 1-octet Vendor-Type
```

## Built-in Dictionaries

The library provides pre-defined dictionaries for
common RADIUS implementations.

### Using the Default Dictionary

The simplest way to get started is using the default
dictionary with all standard attributes and common
vendors:

```go
import "go.vitalvas.com/goradius"

// Create dictionary with standard RFC attributes
// and common vendors
dict, err := goradius.NewDefault()
if err != nil {
    log.Fatal(err)
}

// Ready to use!
pkt := goradius.NewPacketWithDictionary(
    goradius.CodeAccessRequest, 1, dict,
)
```

### Building Custom Dictionaries

For more control, you can build a dictionary
manually:

```go
import "go.vitalvas.com/goradius"

// Create empty dictionary
dict := goradius.NewDictionary()

// Add standard RFC attributes
dict.AddStandardAttributes(
    goradius.StandardRFCAttributes,
)

// Add specific vendors as needed
dict.AddVendor(goradius.ERXVendorDefinition)
dict.AddVendor(goradius.AscendVendorDefinition)
```

## Complete Example

```go
package main

import (
    "fmt"
    "log"

    "go.vitalvas.com/goradius"
)

func main() {
    // Create dictionary with all standard
    // attributes and common vendors
    dict, err := goradius.NewDefault()
    if err != nil {
        log.Fatal(err)
    }

    // Create packet with dictionary
    req := goradius.NewPacketWithDictionary(
        goradius.CodeAccessRequest, 1, dict,
    )

    // Add attributes by name
    req.AddAttributeByName(
        "user-name", "john.doe",
    )
    req.AddAttributeByName(
        "framed-ip-address", "192.0.2.11",
    )

    // ERX attributes are allowed in an Access-Accept
    resp := goradius.NewPacketWithDictionary(
        goradius.CodeAccessAccept, 1, dict,
    )
    resp.AddAttributeByName(
        "erx-primary-dns", "8.8.8.8",
    )
    resp.AddAttributeByName(
        "erx-service-activate:1", "ipoe-parking",
    )
    fmt.Println(req.ListAttributes(), resp.ListAttributes())

    // Lookup attribute information
    attr, exists := dict.LookupStandardByName(
        "user-name",
    )
    if exists {
        fmt.Printf(
            "Attribute: %s (ID: %d, Type: %s)\n",
            attr.Name, attr.ID, attr.DataType,
        )
    }

    // Get vendor information
    vendor, exists := dict.LookupVendorByID(
        goradius.ERXVendorDefinition.ID,
    )
    if exists {
        fmt.Printf("Vendor: %s\n", vendor.Name)
    }
}
```
