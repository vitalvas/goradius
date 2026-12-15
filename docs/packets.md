# RADIUS Packet Handling

This guide covers how to work with RADIUS packets,
attributes, and encoding/decoding in the GoRADIUS
library.

## Packet Structure

RADIUS packets follow the structure defined in
RFC 2865:

```mermaid
graph LR
    A[Code - 1 byte] --> B[Identifier - 1 byte]
    B --> C[Length - 2 bytes]
    C --> D[Authenticator - 16 bytes]
    D --> E[Attributes - Variable]
```

### Packet Fields

- **Code**: Identifies the packet type
  (Access-Request, Access-Accept, etc.)
- **Identifier**: Unique identifier for matching
  requests and responses
- **Length**: Total length of the packet in bytes
- **Authenticator**: 16-byte field for authentication
  and integrity
- **Attributes**: Variable-length attribute-value
  pairs

## Creating Packets

### Basic Packet Creation

```go
import "go.vitalvas.com/goradius"

// Create a new Access-Request packet
req := goradius.NewPacket(
    goradius.CodeAccessRequest, 1,
)

// Create a response packet
resp := goradius.NewPacket(
    goradius.CodeAccessAccept, req.Identifier,
)
```

### Packet Codes

```go
// Authentication packets
goradius.CodeAccessRequest   // 1
goradius.CodeAccessAccept    // 2
goradius.CodeAccessReject    // 3
goradius.CodeAccessChallenge // 11

// Accounting packets
goradius.CodeAccountingRequest  // 4
goradius.CodeAccountingResponse // 5

// Status packets
goradius.CodeStatusServer // 12
goradius.CodeStatusClient // 13

// Dynamic Authorization (CoA/Disconnect)
goradius.CodeDisconnectRequest // 40
goradius.CodeDisconnectACK     // 41
goradius.CodeDisconnectNAK     // 42
goradius.CodeCoARequest        // 43
goradius.CodeCoAACK            // 44
goradius.CodeCoANAK            // 45

// Protocol-Error (RFC 7930)
goradius.CodeProtocolError // 52

// RFC 3575 codes, neither requests nor replies
goradius.CodeAccountingStatus                // 6
goradius.CodePasswordRequest                 // 7
goradius.CodePasswordAck                     // 8
goradius.CodePasswordReject                  // 9
goradius.CodeAccountingMessage               // 10
goradius.CodeResourceFreeRequest             // 21
goradius.CodeResourceFreeResponse            // 22
goradius.CodeResourceQueryRequest            // 23
goradius.CodeResourceQueryResponse           // 24
goradius.CodeAlternateResourceReclaimRequest // 25
goradius.CodeNASRebootRequest                // 26
goradius.CodeNASRebootResponse               // 27
goradius.CodeNextPasscode                    // 29
goradius.CodeNewPin                          // 30
goradius.CodeTerminateSession                // 31
goradius.CodePasswordExpired                 // 32
goradius.CodeEventRequest                    // 33
goradius.CodeEventResponse                   // 34
goradius.CodeIPAddressAllocate               // 50
goradius.CodeIPAddressRelease                // 51
```

`goradius.CodeByName` maps every code name to its
`Code`, for example `"protocol-error"` and
`"ip-address-allocate"`.

`CodeProtocolError` is a reply. Build one with the
`original-packet-code` and `error-cause` attributes:

```go
pe := goradius.NewPacketWithDictionary(
    goradius.CodeProtocolError, 1, dict,
)
pe.AddAttributeByName(
    "original-packet-code",
    goradius.CodeAccessRequest.String(),
)
pe.AddAttributeByName("error-cause", "response-too-big")
```

The RFC 3575 codes (6-10, 21-27, 29-34, 50, and 51) are
valid and have names, so `IsValid` is true and `String`
returns the name. They are neither requests nor replies:
`IsRequest` and `IsReply` are both false, and the server
drops them.

```go
code := goradius.CodeByName["ip-address-allocate"]
code.IsValid()   // true
code.IsRequest() // false
code.IsReply()   // false
```

## Working with Attributes

### Adding Attributes with Dictionary

The recommended way to work with attributes is using
the dictionary-based API:

```go
import "go.vitalvas.com/goradius"

// Create packet with dictionary
dict, err := goradius.NewDefault()
if err != nil {
    log.Fatal(err)
}
req := goradius.NewPacketWithDictionary(
    goradius.CodeAccessRequest, 1, dict,
)

// Add attributes by name
req.AddAttributeByName(
    "user-name", "john.doe",
)
req.AddAttributeByName(
    "nas-ip-address", "192.168.1.1",
)
req.AddAttributeByName("nas-port", 123)
req.AddAttributeByName(
    "framed-ip-address", "10.0.0.100",
)

// Tagged attributes use colon notation
req.AddAttributeByName(
    "tunnel-type:1", "vlan",
)
req.AddAttributeByName(
    "tunnel-medium-type:1", "ieee-802",
)
```

An empty string or []byte value (or a container left
with no children) adds no attribute and returns no
error. An empty "" for integer, ipaddr and similar types
is an encode error.
RFC 2865 Section 5 forbids sending a zero-length text or
string ("omit the entire attribute instead"), and RFC
6929 requires at least one value octet in extended and
EVS attributes and in every TLV. Inside a TLV the rule
applies at any depth. An empty child is omitted, and
so is a container or Array element left with no
children. An attribute left with no children is not
sent. The same applies to `SetAttributes`,
`SetAttributesFromStrings` and `EncodeTLV`. Encrypted
and tagged attributes are still sent, because the
padding or the tag octet keeps them non-empty on the
wire:

```go
req.AddAttributeByName("nas-identifier", "") // nothing added

// an RFC 8045 allocation: the empty optional Local-Id is
// omitted, Alloc, Range-Start and Range-End go on the wire
req.SetAttributes(map[string][]any{
    "ip-port-range-ip-port-alloc":       {"allocation"},
    "ip-port-range-ip-port-range-start": {uint32(1024)},
    "ip-port-range-ip-port-range-end":   {uint32(2047)},
    "ip-port-range-ip-port-local-id":    {[]byte{}},
})
```

### Retrieving Attributes

```go
// Get attribute by name
usernames := req.GetAttribute("user-name")
if len(usernames) > 0 {
    fmt.Printf(
        "Username: %s\n",
        usernames[0].String(),
    )
}

// Get multiple values
replyMessages := req.GetAttribute(
    "reply-message",
)
for _, msg := range replyMessages {
    fmt.Printf("Reply: %s\n", msg.String())
}

// Get vendor attribute by name
dnsServers := resp.GetAttribute(
    "erx-primary-dns",
)
if len(dnsServers) > 0 {
    fmt.Printf(
        "Primary DNS: %s\n",
        dnsServers[0].String(),
    )
}

// Get tagged attributes
tunnelTypes := req.GetAttribute("tunnel-type")
for _, tunnelType := range tunnelTypes {
    if tunnelType.Tag > 0 {
        fmt.Printf(
            "Tunnel Type (Tag %d): %s\n",
            tunnelType.Tag,
            tunnelType.String(),
        )
    }
}

// List all attribute names in the packet
attrNames := req.ListAttributes()
for _, name := range attrNames {
    fmt.Printf("Attribute: %s\n", name)
}

// Every attribute name mapped to its String() values,
// ready for JSON logging
logged := req.GetAttributeStrings()
```

### Working with Attribute Values

The dictionary API automatically handles encoding
and decoding based on attribute type:

```go
// AttributeValue provides type-safe access
attrs := req.GetAttribute("user-name")
if len(attrs) > 0 {
    // String() works for all attribute types
    fmt.Printf(
        "Username: %s\n", attrs[0].String(),
    )

    // Access metadata
    fmt.Printf(
        "Attribute type ID: %d\n",
        attrs[0].Type,
    )
    fmt.Printf(
        "Data type: %s\n", attrs[0].DataType,
    )
    fmt.Printf("Is VSA: %t\n", attrs[0].IsVSA)
}
```

`Decoded` returns the value as its native Go type
(`string`, `uint8`, `uint16`, `uint32`, `uint64`,
`int32`, `net.IP`, `*net.IPNet`, `time.Time`,
`time.Duration`, `[]byte`) according to the data type. `Children` decodes a TLV, struct, or
EVS container into a map keyed by child name:

```go
for _, v := range req.GetAttribute("framed-ip-address") {
    ip := v.Decoded().(net.IP)
    fmt.Println(ip)
}

// cisco-example-tlv is the custom TLV defined in
// dictionary.md, not a built-in attribute
for _, v := range req.GetAttribute("cisco-example-tlv") {
    children, err := v.Children()
    if err == nil {
        fmt.Println(children["tlv-name"])
    }
}
```

### Flat Attribute Maps

`GetAttributes` returns the whole packet as a flat
map from attribute name to values. Tagged attributes
are keyed `name:tag`, and container attributes are
expanded so each child appears under its own name.
A container whose leaves would not rebuild the same
attribute appears whole under its own name instead.
`SetAttributes` is the mirror image and accepts the
same shape, so a flat map copies into another packet
unchanged:

```go
flat := req.GetAttributes()
for name, values := range flat {
    for _, v := range values {
        fmt.Printf("%s = %s\n", name, v.String())
    }
}

err := resp.SetAttributes(map[string][]any{
    "reply-message":          {"line one", "line two"},
    "erx-service-activate:1": {"ipoe-parking"},
    "tlv-name":               {"svc"}, // child of the custom TLV from dictionary.md
})
if err != nil {
    log.Fatal(err)
}
```

TLV children at any depth use their flat names, and
`Array` children take several values. See "Complex
Attribute Types" in [dictionary.md](dictionary.md) for
the grouping rules and for sending several instances of
one container.

`SetAttributesFromStrings` takes the same map with
string values, for input read from configuration or
a policy engine. Enumerated names, decimal integers,
hex octets (with or without `0x`), and the canonical
`ifid` form are converted according to the
dictionary data type. A hex string is also accepted for
a `tlv`, `struct` or `evs` attribute given whole under
its own name (an EVS catch-all with Vendor-Id and
Vendor-Type first) and for `concat`. An `ipv4prefix`
passes through as text:

```go
err := resp.SetAttributesFromStrings(map[string][]string{
    "service-type":      {"framed-user"},
    "session-timeout":   {"3600"},
    "class":             {"0xdeadbeef"},
    "framed-ip-address": {"192.0.2.10"},
})
if err != nil {
    log.Fatal(err)
}
```

### Removing Attributes

```go
// All instances by name
removed := pkt.RemoveAttributeByName("reply-message")
fmt.Printf("removed %d instances\n", removed)

// Only the instances carrying tag 1
pkt.RemoveAttributeByName("erx-service-activate:1")
```

## Standard Attributes

Standard attributes are addressed by their lowercase
dictionary name (`user-name`, `framed-ip-address`,
`acct-status-type`). The library does not export a
constant per attribute type; look the numeric type up
in the dictionary when needed:

```go
def, ok := dict.LookupStandardByName("user-name")
if ok {
    fmt.Println(def.ID) // 1
}
```

Only the two types the packet layer handles itself
are exported as constants:

```go
goradius.AttributeTypeVendorSpecific       // 26
goradius.AttributeTypeMessageAuthenticator // 80
```

### Length Constants

```go
goradius.PacketHeaderLength         // 20
goradius.MinPacketLength            // 20
goradius.MaxPacketLength            // 4096
goradius.AuthenticatorLength        // 16
goradius.AttributeHeaderLength      // 2
goradius.VendorSpecificHeaderLength // 6
goradius.MaxAttributeValueLength    // 253
goradius.MaxVSAValueLength          // 247
goradius.MaxUserPasswordLength      // 128
goradius.MaxAttributeTag            // 0x1F
```

### Example Usage with Dictionary

```go
// Create packet with dictionary
dict, err := goradius.NewDefault()
if err != nil {
    log.Fatal(err)
}
req := goradius.NewPacketWithDictionary(
    goradius.CodeAccessRequest, 1, dict,
)

// User credentials
req.AddAttributeByName(
    "user-name", "john.doe",
)
req.AddAttributeByName(
    "user-password", "secret123",
) // Will be encrypted automatically

// NAS information
req.AddAttributeByName(
    "nas-ip-address", "192.168.1.1",
)
req.AddAttributeByName("nas-port", 123)
req.AddAttributeByName(
    "nas-identifier", "nas-gateway-01",
)

// Session information
req.AddAttributeByName(
    "framed-ip-address", "10.0.0.100",
)

// Accounting attributes belong to an Accounting-Request
acct := goradius.NewPacketWithDictionary(
    goradius.CodeAccountingRequest, 2, dict,
)
acct.AddAttributeByName(
    "acct-status-type", "start",
) // Uses enumerated value
acct.AddAttributeByName(
    "acct-input-octets", 1024000,
)
acct.AddAttributeByName(
    "acct-output-octets", 2048000,
)
acct.AddAttributeByName("session-timeout", 3600)
```

Attributes carry a usage mask. `AddAttributeByName`
silently adds nothing when the attribute is not allowed
in the packet code, so `session-timeout` is accepted on
an Access-Accept, Access-Challenge, Accounting-Request
or CoA-Request, but not on an Access-Request. See
"Usage Masks" in [dictionary.md](dictionary.md).

## Vendor-Specific Attributes

### Adding VSAs with Dictionary

The recommended way to work with vendor-specific
attributes is using the dictionary API:

These attributes are only allowed in an Access-Accept
(`erx-service-activate` also in a CoA-Request), so they
go on the reply packet:

```go
resp := goradius.NewPacketWithDictionary(
    goradius.CodeAccessAccept, 1, dict,
)

// Add vendor attributes by name
resp.AddAttributeByName(
    "erx-primary-dns", "8.8.8.8",
)
resp.AddAttributeByName(
    "erx-secondary-dns", "8.8.4.4",
)

// Tagged vendor attributes use colon notation
resp.AddAttributeByName(
    "erx-service-activate:1", "ipoe-parking",
)
resp.AddAttributeByName(
    "erx-service-activate:2",
    "svc-ipoe-policer(52428800, 52428800)",
)

// The library automatically:
// The library looks up the vendor ID (4874 for ERX),
// encodes the VSA with the proper structure, and
// handles tagging if the attribute supports it
```

### Retrieving VSAs

Use the high-level dictionary API to retrieve vendor
attributes by name:

```go
// Get vendor attribute by name
dnsServers := resp.GetAttribute(
    "erx-primary-dns",
)
if len(dnsServers) > 0 {
    fmt.Printf(
        "Primary DNS: %s\n",
        dnsServers[0].String(),
    )

    // Access VSA metadata if needed
    fmt.Printf(
        "Vendor ID: %d\n",
        dnsServers[0].VendorID,
    )
    fmt.Printf(
        "Vendor Type: %d\n",
        dnsServers[0].VendorType,
    )
}

// Get all vendor attributes
services := resp.GetAttribute(
    "erx-service-activate",
)
for _, svc := range services {
    if svc.Tag > 0 {
        fmt.Printf(
            "Service (Tag %d): %s\n",
            svc.Tag, svc.String(),
        )
    } else {
        fmt.Printf(
            "Service: %s\n", svc.String(),
        )
    }
}

// List all attributes including VSAs
attrNames := resp.ListAttributes()
for _, name := range attrNames {
    fmt.Printf("Attribute: %s\n", name)
}
```

## Low-Level Attribute API

The raw API works on wire bytes and needs no
dictionary. Prefer the dictionary API above; use these
when a definition is missing or when building test
fixtures.

### Raw Attributes

```go
// Resolve the type of Reply-Message from the dictionary
def, ok := dict.LookupStandardByName("reply-message")
if !ok {
    log.Fatal("reply-message is not defined")
}
attr := goradius.NewAttribute(uint8(def.ID), []byte("hello"))
req.AddAttribute(attr)

// Tagged attribute (RFC 2868): the tag becomes the
// first value octet, followed by a 3-octet integer
tagged := goradius.NewTaggedAttribute(
    64, 1, []byte{0, 0, 13},
)
req.AddAttribute(tagged)

value := tagged.GetValue() // without the tag octet
```

### Raw Vendor Attributes

```go
erx := goradius.ERXVendorDefinition.ID
va := goradius.NewVendorAttribute(
    erx, 4, net.ParseIP("8.8.8.8").To4(),
)
taggedVA := goradius.NewTaggedVendorAttribute(
    erx, 1, 1, []byte("ipoe-parking"),
)

// Append as a Vendor-Specific attribute
// (goradius.AttributeTypeVendorSpecific).
// The packet dictionary supplies the vendor header
// widths when it knows the vendor.
req.AddVendorAttribute(va)
req.AddVendorAttribute(taggedVA)

// Or build the Vendor-Specific attribute yourself
attr := va.ToVSA()               // 1-octet type and length
wideAttr := va.ToVSAFormat(2, 1) // 2-octet vendor type

// Read back by vendor ID and vendor type
if first, ok := req.GetVendorAttribute(erx, 4); ok {
    fmt.Println(net.IP(first.Value))
}
fmt.Println(len(req.GetVendorAttributes(erx, 4)))

// Parse a Vendor-Specific attribute
parsed, err := goradius.ParseVSA(attr)
if err != nil {
    return err
}
fmt.Println(parsed.VendorID, parsed.VendorType)

parsed, err = goradius.ParseVSAFormat(wideAttr, 2, 1)
if err != nil {
    return err
}
```

`ParseVSA` and `ParseVSAFormat` return the first
sub-attribute when a VSA carries several; the packet
accessors return all of them. Tag detection needs the
dictionary, so the parsed `Tag` is always zero.

### Raw Extended Attributes (RFC 6929)

```go
// Short extended attribute: Extended-Type-1, extended
// type 1
attr, err := goradius.NewExtendedAttribute(
    goradius.ExtendedTypeMin, 1, []byte("hello"),
)
extType, value, err := goradius.ParseExtendedAttribute(attr)

// Long extended attribute: Long-Extended-Type-1,
// fragmented with the More bit set on all but the last
attrs, err := goradius.NewLongExtendedAttributes(
    goradius.LongExtendedTypeMin, 1, longValue,
)
for _, a := range attrs {
    req.AddAttribute(a)
}

// Extended-Vendor-Specific on Extended-Type-1:
// vendor 9, vendor type 1
evs, err := goradius.NewEVSAttribute(
    goradius.ExtendedTypeMin, 9, 1, []byte("svc"),
)
vendorID, vendorType, value, err := goradius.ParseEVS(evs)
```

`IsExtendedBaseType` and `IsLongExtendedBaseType`
classify a standard type. The wire-format constants
are `ExtendedTypeMin` and `ExtendedTypeMax` (241 to
246), `LongExtendedTypeMin` and `LongExtendedTypeMax`
(245 to 246), `ExtendedIDShift` (256),
`EVSExtendedType` (26), `EVSVendorHeaderLength` (5),
`ExtendedHeaderLength`, `LongExtendedHeaderLength`,
`MaxShortExtendedValueLength`,
`MaxLongExtendedValueLength`, and
`LongExtendedMoreBit`. A dictionary
`AttributeDefinition` for an extended attribute splits
its ID with the `ExtendedBaseType()` and
`ExtendedType()` methods.

## Packet Encoding and Decoding

### Encoding Packets

**Note: When using the server, encoding is handled
automatically. This section describes low-level
packet operations for advanced use cases.**

```go
// Create packet with dictionary
dict, err := goradius.NewDefault()
if err != nil {
    log.Fatal(err)
}
req := goradius.NewPacketWithDictionary(
    goradius.CodeAccessRequest, 1, dict,
)

// Add attributes using dictionary API
req.AddAttributeByName(
    "user-name", "john.doe",
)
req.AddAttributeByName(
    "nas-ip-address", "192.168.1.1",
)

// Generate random authenticator
rand.Read(req.Authenticator[:])

// Encode packet to bytes
data, err := req.Encode()
if err != nil {
    log.Fatal("Failed to encode:", err)
}

fmt.Printf("Encoded packet: %x\n", data)
```

### Decoding Packets

**Note: When using the server, decoding is handled
automatically and packets are provided with a
dictionary already attached.**

```go
// Decode packet from bytes
pkt, err := goradius.Decode(data)
if err != nil {
    log.Fatal("Failed to decode:", err)
}

// Attach dictionary for attribute access
dict, err := goradius.NewDefault()
if err != nil {
    log.Fatal(err)
}
pkt.Dict = dict

// Now you can use dictionary API
usernames := pkt.GetAttribute("user-name")
if len(usernames) > 0 {
    fmt.Printf(
        "Username: %s\n",
        usernames[0].String(),
    )
}
```

### Value Codecs

`EncodeValue` and `DecodeValue` convert between Go
values and wire bytes for any scalar data type. The
dictionary API calls them for you; they are exposed
for raw attributes:

```go
raw, err := goradius.EncodeValue(3600, goradius.DataTypeInteger)
v, err := goradius.DecodeValue(raw, goradius.DataTypeInteger)
timeout := v.(uint32)
```

Per-type functions are available as well:
`EncodeString`/`DecodeString`,
`EncodeInteger`/`DecodeInteger`,
`EncodeByte`/`DecodeByte`, `EncodeShort`/`DecodeShort`,
`EncodeInteger64`/`DecodeInteger64`,
`EncodeSigned`/`DecodeSigned`,
`EncodeIPAddr`/`DecodeIPAddr`,
`EncodeIPv6Addr`/`DecodeIPv6Addr`,
`EncodeIPv6Prefix`/`DecodeIPv6Prefix`,
`EncodeIPv4Prefix`/`DecodeIPv4Prefix`,
`EncodeComboIP`/`DecodeComboIP`, `EncodeIfID`/`DecodeIfID`,
`EncodeDate`/`DecodeDate`,
`EncodeTimeDelta`/`DecodeTimeDelta`, and
`EncodeOctets`/`DecodeOctets`.

### Packet Validation

```go
// Validate packet structure
if err := req.IsValid(); err != nil {
    log.Printf("Invalid packet: %v", err)
}

// Check packet code
if !req.Code.IsValid() {
    log.Printf("Invalid packet code")
}

// Classify the code
req.Code.IsRequest() // Access-Request, Accounting-Request, ...
req.Code.IsReply()   // Access-Accept, CoA-ACK, ...

// Convert between a code and its lowercase name
req.Code.String()                                  // "access-request"
code, ok := goradius.CodeByName["access-request"] // CodeAccessRequest, true

// Validate packet length
if req.Length < goradius.MinPacketLength ||
    req.Length > goradius.MaxPacketLength {
    log.Printf(
        "Invalid packet length: %d",
        req.Length,
    )
}
```

### Authenticator Calculation

These are public low-level methods for packets built
outside the server and client, which call them for you:

- `CalculateRequestAuthenticator(secret)` - the
  Request Authenticator of Accounting, CoA and
  Disconnect requests
- `CalculateResponseAuthenticator(secret, requestAuth)`
  - the Response Authenticator of a reply
- `SetAuthenticator(auth)` - stores the authenticator
  in the packet

A hand-built Access-Request needs `SetAuthenticator`
before `Encode` so encrypted attributes can be
finalized.

### Request/Response Matching

When using the server, responses are automatically
created with matching identifiers:

```go
// In your handler
func (h *myHandler) ServeRADIUS(
    req *goradius.Request,
) (goradius.Response, error) {
    // NewResponse automatically matches
    // the request identifier
    resp := goradius.NewResponse(req)

    // Set response code and attributes
    resp.SetCode(goradius.CodeAccessAccept)
    resp.SetAttribute(
        "reply-message", "Access granted",
    )

    // Authenticators are calculated automatically
    return resp, nil
}
```

### Packet Information

```go
// Get packet size
fmt.Printf(
    "Packet size: %d bytes\n", req.Length,
)

// Count attributes
fmt.Printf(
    "Number of attributes: %d\n",
    len(req.Attributes),
)

// Print packet info
fmt.Println(req.String())
// Output: Code=access-request(1), ID=1,
// Length=36, Attributes=2
```

## Packet Security

### Transparent Encryption and Decryption

Attribute encryption and decryption are fully
transparent. The dictionary declares the encryption
type (User-Password per RFC 2865, Tunnel-Password
per RFC 2868, or Ascend-Secret) on the attribute
definition, and the packet derives the correct
keying authenticator from its own type: its random
Request Authenticator for Access-Request, sixteen
zero octets for Accounting/CoA/Disconnect requests,
and the authenticator of the request being answered
for responses. No encryption or decryption call ever
appears in application code.

Encryption happens automatically when the packet is
serialized (`Encode`, Message-Authenticator, and
authenticator calculations):

```go
pkt := goradius.NewPacketWithDictionary(
    goradius.CodeAccessRequest, 1, dict,
)
pkt.Secret = []byte("testing123")
pkt.AddAttributeByName("user-password", "secret123")
pkt.SetAuthenticator(authenticator)

data, err := pkt.Encode() // encrypted on the wire
```

Decryption happens automatically when reading
attributes, as long as the packet `Secret` is set:

```go
pkt.Secret = secret
values := pkt.GetAttribute("user-password")
password := values[0].String() // plaintext
```

This also covers responses. The server pipeline and
`NewResponse` bind the request authenticator to the
reply, so handler code just sets attributes (for
example MPPE keys) and they are encrypted on send.
The `Client` binds it to received responses, so
`resp.GetAttribute("ms-mppe-send-key")` returns the
plaintext key.

`Encode` refuses to serialize a packet whose
encrypted attributes cannot be finalized (for
example when no `Secret` is set), so plaintext
passwords cannot leak onto the wire.

**Note:** `EncryptAttributes()`,
`EncryptAttributeValue()`, and
`DecryptAttributeValue()` remain available as
low-level escape hatches for raw values handled
outside the packet API; application code does not
need them.

### Message-Authenticator

The server and client add and verify the
Message-Authenticator attribute (RFC 2869 Section
5.14) automatically. For packets built outside them:

```go
// Response: keyed by the request authenticator
resp.AddMessageAuthenticator(secret, req.Authenticator)
ok := resp.VerifyMessageAuthenticator(secret, req.Authenticator)

// Request: the second argument is ignored
pkt.AddMessageAuthenticator(secret, pkt.Authenticator)
ok = pkt.VerifyMessageAuthenticator(secret, pkt.Authenticator)

// Accounting, CoA and Disconnect requests: set the
// Request Authenticator after the Message-Authenticator
pkt.SetAuthenticator(pkt.CalculateRequestAuthenticator(secret))
```

For requests the second argument is ignored.
Access-Request and Status-Server use the packet's own
authenticator, and Accounting, CoA and Disconnect
requests use 16 zero octets (RFC 5176 Section 3.4).

`AddMessageAuthenticator` replaces any existing
instance, so the packet never carries a stale
duplicate. `VerifyMessageAuthenticator` returns false
when the attribute is absent.

### CHAP

Helpers for CHAP authentication (RFC 2865 Section
2.2). The CHAP-Password value is one identifier octet
followed by the 16-octet MD5 response:

```go
// Client side: build the CHAP-Password
challenge, err := goradius.GenerateCHAPChallenge(
    goradius.CHAPChallengeLength,
)
chapPassword := goradius.GenerateCHAPResponse(
    identifier, []byte("secret123"), challenge,
)
req.AddAttributeByName("chap-password", chapPassword)
req.AddAttributeByName("chap-challenge", challenge)

// Server side: verify against the stored password
chap := req.GetAttribute("chap-password")
chal := req.GetAttribute("chap-challenge")
if len(chap) > 0 && len(chal) > 0 {
    ok := goradius.CheckCHAPPassword(
        chap[0].Value, storedPassword, chal[0].Value,
    )
    fmt.Println("CHAP valid:", ok)
}
```

When the request carries no CHAP-Challenge attribute,
the Request Authenticator is the challenge (RFC 2865
Section 5.3).
