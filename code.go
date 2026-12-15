package goradius

// Code represents a RADIUS packet code as defined in RFC 2865
type Code uint8

// RADIUS packet codes as defined in RFC 2865 and related RFCs
const (
	// Access-Request packets (RFC 2865)
	CodeAccessRequest Code = 1
	// Access-Accept packets (RFC 2865)
	CodeAccessAccept Code = 2
	// Access-Reject packets (RFC 2865)
	CodeAccessReject Code = 3
	// Accounting-Request packets (RFC 2866)
	CodeAccountingRequest Code = 4
	// Accounting-Response packets (RFC 2866)
	CodeAccountingResponse Code = 5
	// Accounting-Status packets (RFC 3575)
	CodeAccountingStatus Code = 6
	// Password-Request packets (RFC 3575)
	CodePasswordRequest Code = 7
	// Password-Ack packets (RFC 3575)
	CodePasswordAck Code = 8
	// Password-Reject packets (RFC 3575)
	CodePasswordReject Code = 9
	// Accounting-Message packets (RFC 3575)
	CodeAccountingMessage Code = 10
	// Access-Challenge packets (RFC 2865)
	CodeAccessChallenge Code = 11
	// Status-Server packets (RFC 2865)
	CodeStatusServer Code = 12
	// Status-Client packets (RFC 2865)
	CodeStatusClient Code = 13
	// Resource-Free-Request packets (RFC 3575)
	CodeResourceFreeRequest Code = 21
	// Resource-Free-Response packets (RFC 3575)
	CodeResourceFreeResponse Code = 22
	// Resource-Query-Request packets (RFC 3575)
	CodeResourceQueryRequest Code = 23
	// Resource-Query-Response packets (RFC 3575)
	CodeResourceQueryResponse Code = 24
	// Alternate-Resource-Reclaim-Request packets (RFC 3575)
	CodeAlternateResourceReclaimRequest Code = 25
	// NAS-Reboot-Request packets (RFC 3575)
	CodeNASRebootRequest Code = 26
	// NAS-Reboot-Response packets (RFC 3575)
	CodeNASRebootResponse Code = 27
	// Next-Passcode packets (RFC 3575)
	CodeNextPasscode Code = 29
	// New-Pin packets (RFC 3575)
	CodeNewPin Code = 30
	// Terminate-Session packets (RFC 3575)
	CodeTerminateSession Code = 31
	// Password-Expired packets (RFC 3575)
	CodePasswordExpired Code = 32
	// Event-Request packets (RFC 3575)
	CodeEventRequest Code = 33
	// Event-Response packets (RFC 3575)
	CodeEventResponse Code = 34
	// Disconnect-Request packets (RFC 3576 - CoA)
	CodeDisconnectRequest Code = 40
	// Disconnect-ACK packets (RFC 3576 - CoA)
	CodeDisconnectACK Code = 41
	// Disconnect-NAK packets (RFC 3576 - CoA)
	CodeDisconnectNAK Code = 42
	// Change-of-Authorization-Request packets (RFC 3576 - CoA)
	CodeCoARequest Code = 43
	// Change-of-Authorization-ACK packets (RFC 3576 - CoA)
	CodeCoAACK Code = 44
	// Change-of-Authorization-NAK packets (RFC 3576 - CoA)
	CodeCoANAK Code = 45
	// IP-Address-Allocate packets (RFC 3575)
	CodeIPAddressAllocate Code = 50
	// IP-Address-Release packets (RFC 3575)
	CodeIPAddressRelease Code = 51
	// Protocol-Error packets (RFC 7930)
	CodeProtocolError Code = 52
)

var CodeByName = map[string]Code{
	"access-request":                     CodeAccessRequest,
	"access-accept":                      CodeAccessAccept,
	"access-reject":                      CodeAccessReject,
	"accounting-request":                 CodeAccountingRequest,
	"accounting-response":                CodeAccountingResponse,
	"access-challenge":                   CodeAccessChallenge,
	"status-server":                      CodeStatusServer,
	"status-client":                      CodeStatusClient,
	"disconnect-request":                 CodeDisconnectRequest,
	"disconnect-ack":                     CodeDisconnectACK,
	"disconnect-nak":                     CodeDisconnectNAK,
	"coa-request":                        CodeCoARequest,
	"coa-ack":                            CodeCoAACK,
	"coa-nak":                            CodeCoANAK,
	"protocol-error":                     CodeProtocolError,
	"accounting-status":                  CodeAccountingStatus,
	"password-request":                   CodePasswordRequest,
	"password-ack":                       CodePasswordAck,
	"password-reject":                    CodePasswordReject,
	"accounting-message":                 CodeAccountingMessage,
	"resource-free-request":              CodeResourceFreeRequest,
	"resource-free-response":             CodeResourceFreeResponse,
	"resource-query-request":             CodeResourceQueryRequest,
	"resource-query-response":            CodeResourceQueryResponse,
	"alternate-resource-reclaim-request": CodeAlternateResourceReclaimRequest,
	"nas-reboot-request":                 CodeNASRebootRequest,
	"nas-reboot-response":                CodeNASRebootResponse,
	"next-passcode":                      CodeNextPasscode,
	"new-pin":                            CodeNewPin,
	"terminate-session":                  CodeTerminateSession,
	"password-expired":                   CodePasswordExpired,
	"event-request":                      CodeEventRequest,
	"event-response":                     CodeEventResponse,
	"ip-address-allocate":                CodeIPAddressAllocate,
	"ip-address-release":                 CodeIPAddressRelease,
}

var codeNames = map[Code]string{
	CodeAccessRequest:                   "access-request",
	CodeAccessAccept:                    "access-accept",
	CodeAccessReject:                    "access-reject",
	CodeAccountingRequest:               "accounting-request",
	CodeAccountingResponse:              "accounting-response",
	CodeAccountingStatus:                "accounting-status",
	CodePasswordRequest:                 "password-request",
	CodePasswordAck:                     "password-ack",
	CodePasswordReject:                  "password-reject",
	CodeAccountingMessage:               "accounting-message",
	CodeAccessChallenge:                 "access-challenge",
	CodeStatusServer:                    "status-server",
	CodeStatusClient:                    "status-client",
	CodeResourceFreeRequest:             "resource-free-request",
	CodeResourceFreeResponse:            "resource-free-response",
	CodeResourceQueryRequest:            "resource-query-request",
	CodeResourceQueryResponse:           "resource-query-response",
	CodeAlternateResourceReclaimRequest: "alternate-resource-reclaim-request",
	CodeNASRebootRequest:                "nas-reboot-request",
	CodeNASRebootResponse:               "nas-reboot-response",
	CodeNextPasscode:                    "next-passcode",
	CodeNewPin:                          "new-pin",
	CodeTerminateSession:                "terminate-session",
	CodePasswordExpired:                 "password-expired",
	CodeEventRequest:                    "event-request",
	CodeEventResponse:                   "event-response",
	CodeDisconnectRequest:               "disconnect-request",
	CodeDisconnectACK:                   "disconnect-ack",
	CodeDisconnectNAK:                   "disconnect-nak",
	CodeCoARequest:                      "coa-request",
	CodeCoAACK:                          "coa-ack",
	CodeCoANAK:                          "coa-nak",
	CodeIPAddressAllocate:               "ip-address-allocate",
	CodeIPAddressRelease:                "ip-address-release",
	CodeProtocolError:                   "protocol-error",
}

// String returns the lowercase packet code name, matching the lowercase
// convention of dictionary attribute and value names
func (c Code) String() string {
	if name, ok := codeNames[c]; ok {
		return name
	}
	return "unknown"
}

// IsValid returns true if the code is a valid RADIUS packet code
func (c Code) IsValid() bool {
	_, ok := codeNames[c]
	return ok
}

// IsRequest returns true if the code represents a request packet
func (c Code) IsRequest() bool {
	switch c {
	case CodeAccessRequest, CodeAccountingRequest, CodeStatusServer,
		CodeDisconnectRequest, CodeCoARequest:
		return true
	default:
		return false
	}
}

// IsReply returns true if the code represents a reply packet
func (c Code) IsReply() bool {
	switch c {
	case CodeAccessAccept, CodeAccessReject, CodeAccessChallenge,
		CodeAccountingResponse, CodeStatusClient,
		CodeDisconnectACK, CodeDisconnectNAK,
		CodeCoAACK, CodeCoANAK, CodeProtocolError:
		return true
	default:
		return false
	}
}
