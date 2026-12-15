package goradius

// StandardRFCAttributes contains all RFC standard attributes
var StandardRFCAttributes = []*AttributeDefinition{
	{ // RFC2865
		ID:       1,
		Name:     "user-name",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:         2,
		Name:       "user-password",
		DataType:   DataTypeString,
		Encryption: EncryptionUserPassword,
		Usage:      UsageAccessRequest,
	},
	{ // RFC2865
		ID:       3,
		Name:     "chap-password",
		DataType: DataTypeOctets,
		Usage:    UsageAccessRequest,
	},
	{ // RFC2865
		ID:       4,
		Name:     "nas-ip-address",
		DataType: DataTypeIPAddr,
		Usage:    UsageAccessRequest | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:       5,
		Name:     "nas-port",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:       6,
		Name:     "service-type",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest | UsageCoANAK,
		Values: map[string]uint32{
			"login-user":               1,  // RFC2865
			"framed-user":              2,  // RFC2865
			"callback-login-user":      3,  // RFC2865
			"callback-framed-user":     4,  // RFC2865
			"outbound-user":            5,  // RFC2865
			"administrative-user":      6,  // RFC2865
			"nas-prompt-user":          7,  // RFC2865
			"authenticate-only":        8,  // RFC2865
			"callback-nas-prompt":      9,  // RFC2865
			"call-check":               10, // RFC2865
			"callback-administrative":  11, // RFC2865
			"authorize-only":           17, // RFC2865
			"framed-management":        18, // RFC2865
			"voice":                    12, // IANA
			"fax":                      13, // IANA
			"modem-relay":              14, // IANA
			"iapp-register":            15, // IANA
			"iapp-ap-check":            16, // IANA
			"additional-authorization": 19, // RFC7499
		},
	},
	{ // RFC2865
		ID:       7,
		Name:     "framed-protocol",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		Values: map[string]uint32{
			"ppp":               1, // RFC2865
			"slip":              2, // RFC2865
			"arap":              3, // RFC2865
			"gandalf-slml":      4, // RFC2865
			"xylogics-ipx-slip": 5, // RFC2865
			"x.75-synchronous":  6, // RFC2865
			"gprs-pdp-context":  7, // IANA
		},
	},
	{ // RFC2865
		ID:       8,
		Name:     "framed-ip-address",
		DataType: DataTypeIPAddr,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       9,
		Name:     "framed-ip-netmask",
		DataType: DataTypeIPAddr,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       10,
		Name:     "framed-routing",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		Values: map[string]uint32{
			"none":             0, // RFC2865
			"broadcast":        1, // RFC2865
			"listen":           2, // RFC2865
			"broadcast-listen": 3, // RFC2865
		},
	},
	{ // RFC2865
		ID:       11,
		Name:     "filter-id",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       12,
		Name:     "framed-mtu",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       13,
		Name:     "framed-compression",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		Values: map[string]uint32{
			"none":                   0, // RFC2865
			"van-jacobson-tcp-ip":    1, // RFC2865
			"ipx-header-compression": 2, // RFC2865
			"stac-lzs":               3, // RFC2865
		},
	},
	{ // RFC2865
		ID:       14,
		Name:     "login-ip-host",
		DataType: DataTypeIPAddr,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       15,
		Name:     "login-service",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		Values: map[string]uint32{
			"telnet":          0, // RFC2865
			"rlogin":          1, // RFC2865
			"tcp-clear":       2, // RFC2865
			"portmaster":      3, // RFC2865
			"lat":             4, // RFC2865
			"x25-pad":         5, // RFC2865
			"x25-t3pos":       6, // RFC2865
			"tcp-clear-quiet": 8, // RFC2865
		},
	},
	{ // RFC2865
		ID:       16,
		Name:     "login-tcp-port",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		Values: map[string]uint32{
			"telnet": 23,  // RFC2865
			"rlogin": 513, // RFC2865
			"rsh":    514, // RFC2865
		},
	},
	{ // RFC2865
		ID:       18,
		Name:     "reply-message",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageAccessReject | UsageAccessChallenge | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:       19,
		Name:     "callback-number",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       20,
		Name:     "callback-id",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       22,
		Name:     "framed-route",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       23,
		Name:     "framed-ipx-network",
		DataType: DataTypeIPAddr,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       24,
		Name:     "state",
		DataType: DataTypeOctets,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccessChallenge | UsageCoARequest | UsageCoAACK | UsageCoANAK,
	},
	{ // RFC2865
		ID:       25,
		Name:     "class",
		DataType: DataTypeOctets,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:       26,
		Name:     "vendor-specific",
		DataType: DataTypeOctets,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccessChallenge | UsageAccountingRequest | UsageAccountingResponse | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:       27,
		Name:     "session-timeout",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageAccessChallenge | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       28,
		Name:     "idle-timeout",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageAccessChallenge | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       29,
		Name:     "termination-action",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		Values: map[string]uint32{
			"default":        0, // RFC2865
			"radius-request": 1, // RFC2865
		},
	},
	{ // RFC2865
		ID:       30,
		Name:     "called-station-id",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:       31,
		Name:     "calling-station-id",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:       32,
		Name:     "nas-identifier",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2865
		ID:       33,
		Name:     "proxy-state",
		DataType: DataTypeOctets,
		Usage:    UsageAll,
	},
	{ // RFC2865
		ID:       34,
		Name:     "login-lat-service",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       35,
		Name:     "login-lat-node",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       36,
		Name:     "login-lat-group",
		DataType: DataTypeOctets,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       37,
		Name:     "framed-appletalk-link",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       38,
		Name:     "framed-appletalk-network",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2865
		ID:       39,
		Name:     "framed-appletalk-zone",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2866
		ID:       40,
		Name:     "acct-status-type",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
		Values: map[string]uint32{
			"start":              1,  // RFC2866
			"stop":               2,  // RFC2866
			"alive":              3,  // RFC2866
			"interim-update":     3,  // RFC2866
			"accounting-on":      7,  // RFC2866
			"accounting-off":     8,  // RFC2866
			"tunnel-start":       9,  // RFC2866
			"tunnel-stop":        10, // RFC2866
			"tunnel-reject":      11, // RFC2866
			"tunnel-link-start":  12, // RFC2866
			"tunnel-link-stop":   13, // RFC2866
			"tunnel-link-reject": 14, // RFC2866
			"failed":             15, // RFC2866
			"subsystem-on":       18, // IANA
			"subsystem-off":      19, // IANA
		},
	},
	{ // RFC2866
		ID:       41,
		Name:     "acct-delay-time",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2866
		ID:       42,
		Name:     "acct-input-octets",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2866
		ID:       43,
		Name:     "acct-output-octets",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2866
		ID:       44,
		Name:     "acct-session-id",
		DataType: DataTypeString,
		Usage:    UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2866
		ID:       45,
		Name:     "acct-authentic",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
		Values: map[string]uint32{
			"radius":   1, // RFC2866
			"local":    2, // RFC2866
			"remote":   3, // RFC2866
			"diameter": 4, // RFC2866
		},
	},
	{ // RFC2866
		ID:       46,
		Name:     "acct-session-time",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2866
		ID:       47,
		Name:     "acct-input-packets",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2866
		ID:       48,
		Name:     "acct-output-packets",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2866
		ID:       49,
		Name:     "acct-terminate-cause",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest | UsageDisconnectRequest | UsageDisconnectACK,
		Values: map[string]uint32{
			"user-request":             1,  // RFC2866
			"lost-carrier":             2,  // RFC2866
			"lost-service":             3,  // RFC2866
			"idle-timeout":             4,  // RFC2866
			"session-timeout":          5,  // RFC2866
			"admin-reset":              6,  // RFC2866
			"admin-reboot":             7,  // RFC2866
			"port-error":               8,  // RFC2866
			"nas-error":                9,  // RFC2866
			"nas-request":              10, // RFC2866
			"nas-reboot":               11, // RFC2866
			"port-unneeded":            12, // RFC2866
			"port-preempted":           13, // RFC2866
			"port-suspended":           14, // RFC2866
			"service-unavailable":      15, // RFC2866
			"callback":                 16, // RFC2866
			"user-error":               17, // RFC2866
			"host-request":             18, // RFC2866
			"supplicant-restart":       19, // RFC2866
			"reauthentication-failure": 20, // RFC2866
			"port-reinit":              21, // RFC2866
			"port-disabled":            22, // RFC2866
			"lost-power":               23, // IANA
		},
	},
	{ // RFC2866
		ID:       50,
		Name:     "acct-multi-session-id",
		DataType: DataTypeString,
		Usage:    UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2866
		ID:       51,
		Name:     "acct-link-count",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2869
		ID:       52,
		Name:     "acct-input-gigawords",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2869
		ID:       53,
		Name:     "acct-output-gigawords",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2869
		ID:       55,
		Name:     "event-timestamp",
		DataType: DataTypeDate,
		Usage:    UsageAccountingRequest | UsageCoARequest | UsageCoAACK | UsageCoANAK | UsageDisconnectRequest | UsageDisconnectACK | UsageDisconnectNAK,
	},
	{ // RFC4675
		ID:       56,
		Name:     "egress-vlanid",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC4675
		ID:       57,
		Name:     "ingress-filters",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		Values: map[string]uint32{
			"enabled":  1, // RFC4675
			"disabled": 2, // RFC4675
		},
	},
	{ // RFC4675
		ID:       58,
		Name:     "egress-vlan-name",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC4675
		ID:       59,
		Name:     "user-priority-table",
		DataType: DataTypeOctets,
		Usage:    UsageAccessAccept | UsageCoARequest,
	},
	{ // RFC2865
		ID:       60,
		Name:     "chap-challenge",
		DataType: DataTypeOctets,
		Usage:    UsageAccessRequest,
	},
	{ // RFC2865
		ID:       61,
		Name:     "nas-port-type",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccountingRequest | UsageCoARequest,
		Values: map[string]uint32{
			"async":                            0,  // RFC2865
			"sync":                             1,  // RFC2865
			"isdn":                             2,  // RFC2865
			"isdn-v120":                        3,  // RFC2865
			"isdn-v110":                        4,  // RFC2865
			"virtual":                          5,  // RFC2865
			"piafs":                            6,  // RFC2865
			"hdlc-clear-channel":               7,  // RFC2865
			"x.25":                             8,  // RFC2865
			"x.75":                             9,  // RFC2865
			"g.3-fax":                          10, // RFC2865
			"sdsl":                             11, // RFC2865
			"adsl-cap":                         12, // RFC2865
			"adsl-dmt":                         13, // RFC2865
			"idsl":                             14, // RFC2865
			"ethernet":                         15, // RFC2865
			"xdsl":                             16, // RFC2865
			"cable":                            17, // RFC2865
			"wireless-other":                   18, // RFC2865
			"wireless-802.11":                  19, // RFC2865
			"token-ring":                       20, // RFC2865
			"fddi":                             21, // RFC2865
			"pppoa":                            30, // RFC2865
			"pppoeoa":                          31, // RFC2865
			"pppoeoe":                          32, // RFC2865
			"pppoeovlan":                       33, // RFC2865
			"pppoeoqinq":                       34, // RFC2865
			"wireless-cdma2000":                22, // IANA
			"wireless-umts":                    23, // IANA
			"wireless-1x-ev":                   24, // IANA
			"iapp":                             25, // IANA
			"fttp-fiber-to-the-premises":       26, // IANA
			"wireless-ieee-802.16":             27, // IANA
			"wireless-ieee-802.20":             28, // IANA
			"wireless-ieee-802.22":             29, // IANA
			"xpon-passive-optical-network":     35, // IANA
			"wireless-xgp":                     36, // IANA
			"wimax-pre-release-8-iwk-function": 37, // IANA
			"wimax-wifi-iwk":                   38, // IANA
			"wimax-sff":                        39, // IANA
			"wimax-ha-lma":                     40, // IANA
			"wimax-dhcp":                       41, // IANA
			"wimax-lbs":                        42, // IANA
			"wimax-wvs":                        43, // IANA
		},
	},
	{ // RFC2865
		ID:       62,
		Name:     "port-limit",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageCoARequest,
	},
	{ // RFC2865
		ID:       63,
		Name:     "login-lat-port",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageCoARequest,
	},
	{ // RFC2868
		ID:       64,
		Name:     "tunnel-type",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		HasTag:   true,
		Values: map[string]uint32{
			"pptp":     1,  // RFC2868
			"l2f":      2,  // RFC2868
			"l2tp":     3,  // RFC2868
			"atmp":     4,  // RFC2868
			"vtp":      5,  // RFC2868
			"ah":       6,  // RFC2868
			"ip":       7,  // RFC2868
			"min-ip":   8,  // RFC2868
			"esp":      9,  // RFC2868
			"gre":      10, // RFC2868
			"dvs":      11, // RFC2868
			"ip-in-ip": 12, // RFC2868
			"vlan":     13, // RFC2868
		},
	},
	{ // RFC2868
		ID:       65,
		Name:     "tunnel-medium-type",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
		HasTag:   true,
		Values: map[string]uint32{
			"ip":           1,  // RFC2868
			"ipv4":         1,  // RFC2868
			"ipv6":         2,  // RFC2868
			"nsap":         3,  // RFC2868
			"hdlc":         4,  // RFC2868
			"bbn-1822":     5,  // RFC2868
			"ieee-802":     6,  // RFC2868
			"e.163":        7,  // RFC2868
			"e.164":        8,  // RFC2868
			"f.69":         9,  // RFC2868
			"x.121":        10, // RFC2868
			"ipx":          11, // RFC2868
			"appletalk":    12, // RFC2868
			"decnet-iv":    13, // RFC2868
			"banyan-vines": 14, // RFC2868
			"e.164-nsap":   15, // RFC2868
		},
	},
	{ // RFC2868
		ID:       66,
		Name:     "tunnel-client-endpoint",
		DataType: DataTypeString,
		HasTag:   true,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2868
		ID:       67,
		Name:     "tunnel-server-endpoint",
		DataType: DataTypeString,
		HasTag:   true,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2867
		ID:       68,
		Name:     "acct-tunnel-connection",
		DataType: DataTypeString,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2868
		ID:         69,
		Name:       "tunnel-password",
		DataType:   DataTypeString,
		HasTag:     true,
		Encryption: EncryptionTunnelPassword,
		Usage:      UsageAccessAccept | UsageCoARequest,
	},
	{ // RFC2869
		ID:       70,
		Name:     "arap-password",
		DataType: DataTypeOctets,
		Usage:    UsageAccessRequest,
	},
	{ // RFC2869
		ID:       71,
		Name:     "arap-features",
		DataType: DataTypeOctets,
		Usage:    UsageAccessAccept | UsageAccessChallenge | UsageCoARequest,
	},
	{ // RFC2869
		ID:       72,
		Name:     "arap-zone-access",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageCoARequest,
		Values: map[string]uint32{
			"default-zone":          1, // RFC2869
			"zone-filter-inclusive": 2, // RFC2869
			"zone-filter-exclusive": 4, // RFC2869
		},
	},
	{ // RFC2869
		ID:       73,
		Name:     "arap-security",
		DataType: DataTypeInteger,
		Usage:    UsageAccessRequest | UsageAccessChallenge,
	},
	{ // RFC2869
		ID:       74,
		Name:     "arap-security-data",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccessChallenge,
	},
	{ // RFC2869
		ID:       75,
		Name:     "password-retry",
		DataType: DataTypeInteger,
		Usage:    UsageAccessReject,
	},
	{ // RFC2869
		ID:       76,
		Name:     "prompt",
		DataType: DataTypeInteger,
		Usage:    UsageAccessChallenge,
		Values: map[string]uint32{
			"no-echo": 0, // RFC2869
			"echo":    1, // RFC2869
		},
	},
	{ // RFC2869
		ID:       77,
		Name:     "connect-info",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccountingRequest,
	},
	{ // RFC2869
		ID:       78,
		Name:     "configuration-token",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageCoARequest,
	},
	{ // RFC2869
		ID:       79,
		Name:     "eap-message",
		DataType: DataTypeConcat,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccessReject | UsageAccessChallenge | UsageCoARequest | UsageCoAACK | UsageDisconnectRequest | UsageDisconnectACK,
	},
	{ // RFC2869
		ID:       80,
		Name:     "message-authenticator",
		DataType: DataTypeOctets,
		Usage:    UsageAll,
	},
	{ // RFC2868
		ID:       81,
		Name:     "tunnel-private-group-id",
		DataType: DataTypeString,
		HasTag:   true,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2868
		ID:       82,
		Name:     "tunnel-assignment-id",
		DataType: DataTypeString,
		HasTag:   true,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2868
		ID:       83,
		Name:     "tunnel-preference",
		DataType: DataTypeInteger,
		HasTag:   true,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageCoARequest,
	},
	{ // RFC2869
		ID:       84,
		Name:     "arap-challenge-response",
		DataType: DataTypeOctets,
		Usage:    UsageAccessAccept | UsageAccessChallenge,
	},
	{ // RFC2869
		ID:       85,
		Name:     "acct-interim-interval",
		DataType: DataTypeInteger,
		Usage:    UsageAccessAccept | UsageCoARequest,
	},
	{ // RFC2867
		ID:       86,
		Name:     "acct-tunnel-packets-lost",
		DataType: DataTypeInteger,
		Usage:    UsageAccountingRequest,
	},
	{ // RFC2869
		ID:       87,
		Name:     "nas-port-id",
		DataType: DataTypeString,
		Usage:    UsageAccessRequest | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2869
		ID:       88,
		Name:     "framed-pool",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageCoARequest,
	},
	{ // RFC4372
		ID:       89,
		Name:     "chargeable-user-identity",
		DataType: DataTypeOctets,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC2868
		ID:       90,
		Name:     "tunnel-client-auth-id",
		DataType: DataTypeString,
		HasTag:   true,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC2868
		ID:       91,
		Name:     "tunnel-server-auth-id",
		DataType: DataTypeString,
		HasTag:   true,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC4849
		ID:       92,
		Name:     "nas-filter-rule",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC7155
		ID:       94,
		Name:     "originating-line-info",
		DataType: DataTypeOctets,
		Usage:    UsageAccessRequest,
	},
	{ // RFC3162
		ID:       95,
		Name:     "nas-ipv6-address",
		DataType: DataTypeIPv6Addr,
		Usage:    UsageAccessRequest | UsageAccountingRequest | UsageCoARequest | UsageDisconnectRequest,
	},
	{ // RFC3162
		ID:       96,
		Name:     "framed-interface-id",
		DataType: DataTypeIfID,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC3162
		ID:       97,
		Name:     "framed-ipv6-prefix",
		DataType: DataTypeIPv6Prefix,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC3162
		ID:       98,
		Name:     "login-ipv6-host",
		DataType: DataTypeIPv6Addr,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC3162
		ID:       99,
		Name:     "framed-ipv6-route",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC3162
		ID:       100,
		Name:     "framed-ipv6-pool",
		DataType: DataTypeString,
		Usage:    UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ // RFC3576
		ID:       101,
		Name:     "error-cause",
		DataType: DataTypeInteger,
		Usage:    UsageCoANAK | UsageDisconnectNAK,
		Values: map[string]uint32{
			"residual-context-removed":               201, // RFC3576
			"invalid-eap-packet":                     202, // RFC3576
			"unsupported-attribute":                  401, // RFC3576
			"missing-attribute":                      402, // RFC3576
			"nas-identification-mismatch":            403, // RFC3576
			"invalid-request":                        404, // RFC3576
			"unsupported-service":                    405, // RFC3576
			"unsupported-extension":                  406, // RFC3576
			"invalid-attribute-value":                407, // RFC3576
			"administratively-prohibited":            501, // RFC3576
			"proxy-request-not-routable":             502, // RFC3576
			"session-context-not-found":              503, // RFC3576
			"session-context-not-removable":          504, // RFC3576
			"proxy-processing-error":                 505, // RFC3576
			"resources-unavailable":                  506, // RFC3576
			"request-initiated":                      507, // RFC3576
			"multiple-session-selection-unsupported": 508, // RFC3576
			"location-info-required":                 509, // RFC5580
			"response-too-big":                       601, // RFC7930
		},
	},
	{ID: 102, Name: "eap-key-name", DataType: DataTypeOctets},            // RFC4072
	{ID: 103, Name: "digest-response", DataType: DataTypeString},         // RFC5090
	{ID: 104, Name: "digest-realm", DataType: DataTypeString},            // RFC5090
	{ID: 105, Name: "digest-nonce", DataType: DataTypeString},            // RFC5090
	{ID: 106, Name: "digest-response-auth", DataType: DataTypeString},    // RFC5090
	{ID: 107, Name: "digest-nextnonce", DataType: DataTypeString},        // RFC5090
	{ID: 108, Name: "digest-method", DataType: DataTypeString},           // RFC5090
	{ID: 109, Name: "digest-uri", DataType: DataTypeString},              // RFC5090
	{ID: 110, Name: "digest-qop", DataType: DataTypeString},              // RFC5090
	{ID: 111, Name: "digest-algorithm", DataType: DataTypeString},        // RFC5090
	{ID: 112, Name: "digest-entity-body-hash", DataType: DataTypeString}, // RFC5090
	{ID: 113, Name: "digest-cnonce", DataType: DataTypeString},           // RFC5090
	{ID: 114, Name: "digest-nonce-count", DataType: DataTypeString},      // RFC5090
	{ID: 115, Name: "digest-username", DataType: DataTypeString},         // RFC5090
	{ID: 116, Name: "digest-opaque", DataType: DataTypeString},           // RFC5090
	{ID: 117, Name: "digest-auth-param", DataType: DataTypeString},       // RFC5090
	{ID: 118, Name: "digest-aka-auts", DataType: DataTypeString},         // RFC5090
	{ID: 119, Name: "digest-domain", DataType: DataTypeString},           // RFC5090
	{ID: 120, Name: "digest-stale", DataType: DataTypeString},            // RFC5090
	{ID: 121, Name: "digest-ha1", DataType: DataTypeString},              // RFC5090
	{ID: 122, Name: "sip-aor", DataType: DataTypeString},                 // RFC5090
	{ // RFC4818
		ID:       123,
		Name:     "delegated-ipv6-prefix",
		DataType: DataTypeIPv6Prefix,
		Usage:    UsageAccessRequest | UsageAccessAccept | UsageAccountingRequest | UsageCoARequest,
	},
	{ID: 124, Name: "mip6-feature-vector", DataType: DataTypeInteger64}, // RFC5447 (64-bit feature vector)
	{ID: 125, Name: "mip6-home-link-prefix", DataType: DataTypeOctets},  // RFC5447
	{ID: 126, Name: "operator-name", DataType: DataTypeString},          // RFC5580
	{ // RFC5580 Section 4.1: index, code, entity, sighting-time, ttl, and a trailing method string
		ID:       127,
		Name:     "location-information",
		DataType: DataTypeStruct,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "location-information-index", DataType: DataTypeShort},
			{
				ID:       2,
				Name:     "location-information-code",
				DataType: DataTypeByte,
				Values: map[string]uint32{
					"civic-location":      0,
					"geospatial-location": 1,
				},
			},
			{
				ID:       3,
				Name:     "location-information-entity",
				DataType: DataTypeByte,
				Values: map[string]uint32{
					"location-of-the-users-client-device": 0, // RFC5580
					"location-of-the-radius-client":       1, // RFC5580
				},
			},
			{ID: 4, Name: "location-information-sighting-time", DataType: DataTypeInteger64},
			{ID: 5, Name: "location-information-ttl", DataType: DataTypeInteger64},
			{ID: 6, Name: "location-information-method", DataType: DataTypeString},
		},
	},
	{ // RFC5580 Section 4.2: index plus an opaque location blob keyed by the code above
		ID:       128,
		Name:     "location-data",
		DataType: DataTypeStruct,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "location-data-index", DataType: DataTypeShort},
			{ID: 2, Name: "location-data-location", DataType: DataTypeOctets},
		},
	},
	{ // RFC5580 Section 4.4: flags, retention-expires, and a trailing note-well URI
		ID:       129,
		Name:     "basic-location-policy-rules",
		DataType: DataTypeStruct,
		Children: []*AttributeDefinition{
			{
				ID:       1,
				Name:     "basic-location-policy-rules-flags",
				DataType: DataTypeShort,
				Values: map[string]uint32{
					"retransmission-allowed": 32768, // RFC5580
				},
			},
			{ID: 2, Name: "basic-location-policy-rules-retention-expires", DataType: DataTypeInteger64},
			{ID: 3, Name: "basic-location-policy-rules-note-well", DataType: DataTypeString},
		},
	},
	{ID: 130, Name: "extended-location-policy-rules", DataType: DataTypeString}, // RFC5580
	{ // RFC5580
		ID:       131,
		Name:     "location-capable",
		DataType: DataTypeInteger,
		Values: map[string]uint32{
			"civic-location": 1, // RFC5580
			"geo-location":   2, // RFC5580
			"users-location": 4, // RFC5580
			"nas-location":   8, // RFC5580
		},
	},
	{ // RFC5580
		ID:       132,
		Name:     "requested-location-info",
		DataType: DataTypeInteger,
		Values: map[string]uint32{
			"civic-location":  1,  // RFC5580
			"geo-location":    2,  // RFC5580
			"users-location":  4,  // RFC5580
			"nas-location":    8,  // RFC5580
			"future-requests": 16, // RFC5580
			"none":            32, // RFC5580
		},
	},
	{ // RFC5607
		ID:       133,
		Name:     "framed-management-protocol",
		DataType: DataTypeInteger,
		Values: map[string]uint32{
			"snmp":      1, // RFC5607
			"web-based": 2, // RFC5607
			"netconf":   3, // RFC5607
			"ftp":       4, // RFC5607
			"tftp":      5, // RFC5607
			"sftp":      6, // RFC5607
			"rcp":       7, // RFC5607
			"scp":       8, // RFC5607
		},
	},
	{ // RFC5607
		ID:       134,
		Name:     "management-transport-protection",
		DataType: DataTypeInteger,
		Values: map[string]uint32{
			"no-protection":                        1, // RFC5607
			"integrity-protection":                 2, // RFC5607
			"integrity-confidentiality-protection": 3, // RFC5607
		},
	},
	{ID: 135, Name: "management-policy-id", DataType: DataTypeString},                 // RFC5607
	{ID: 136, Name: "management-privilege-level", DataType: DataTypeInteger},          // RFC5607
	{ID: 137, Name: "pkm-ss-cert", DataType: DataTypeConcat},                          // RFC5904
	{ID: 138, Name: "pkm-ca-cert", DataType: DataTypeConcat},                          // RFC5904
	{ID: 139, Name: "pkm-config-settings", DataType: DataTypeOctets},                  // RFC5904
	{ID: 140, Name: "pkm-cryptosuite-list", DataType: DataTypeOctets},                 // RFC5904
	{ID: 141, Name: "pkm-said", DataType: DataTypeShort},                              // RFC5904 (16-bit SAID)
	{ID: 142, Name: "pkm-sa-descriptor", DataType: DataTypeOctets},                    // RFC5904
	{ID: 143, Name: "pkm-auth-key", DataType: DataTypeOctets},                         // RFC5904
	{ID: 144, Name: "ds-lite-tunnel-name", DataType: DataTypeOctets},                  // RFC6519
	{ID: 145, Name: "mobile-node-identifier", DataType: DataTypeOctets},               // RFC6572
	{ID: 146, Name: "service-selection", DataType: DataTypeString},                    // RFC6572
	{ID: 147, Name: "pmip6-home-lma-ipv6-address", DataType: DataTypeIPv6Addr},        // RFC6572
	{ID: 148, Name: "pmip6-visited-lma-ipv6-address", DataType: DataTypeIPv6Addr},     // RFC6572
	{ID: 149, Name: "pmip6-home-lma-ipv4-address", DataType: DataTypeIPAddr},          // RFC6572
	{ID: 150, Name: "pmip6-visited-lma-ipv4-address", DataType: DataTypeIPAddr},       // RFC6572
	{ID: 151, Name: "pmip6-home-hn-prefix", DataType: DataTypeIPv6Prefix},             // RFC6572
	{ID: 152, Name: "pmip6-visited-hn-prefix", DataType: DataTypeIPv6Prefix},          // RFC6572
	{ID: 153, Name: "pmip6-home-interface-id", DataType: DataTypeIfID},                // RFC6572
	{ID: 154, Name: "pmip6-visited-interface-id", DataType: DataTypeIfID},             // RFC6572
	{ID: 155, Name: "pmip6-home-ipv4-hoa", DataType: DataTypeIPv4Prefix},              // RFC6572
	{ID: 156, Name: "pmip6-visited-ipv4-hoa", DataType: DataTypeIPv4Prefix},           // RFC6572
	{ID: 157, Name: "pmip6-home-dhcp4-server-address", DataType: DataTypeIPAddr},      // RFC6572
	{ID: 158, Name: "pmip6-visited-dhcp4-server-address", DataType: DataTypeIPAddr},   // RFC6572
	{ID: 159, Name: "pmip6-home-dhcp6-server-address", DataType: DataTypeIPv6Addr},    // RFC6572
	{ID: 160, Name: "pmip6-visited-dhcp6-server-address", DataType: DataTypeIPv6Addr}, // RFC6572
	{ID: 161, Name: "pmip6-home-ipv4-gateway", DataType: DataTypeIPAddr},              // RFC6572
	{ID: 162, Name: "pmip6-visited-ipv4-gateway", DataType: DataTypeIPAddr},           // RFC6572
	{ // RFC6677
		ID:       163,
		Name:     "eap-lower-layer",
		DataType: DataTypeInteger,
		Values: map[string]uint32{
			"wired-ieee-802.1x":      1, // RFC6677
			"ieee-802.1x-no-preauth": 2, // RFC6677
			"ieee-802.1x-preauth":    3, // RFC6677
			"ieee-802.16e":           4, // RFC6677
			"ikev2":                  5, // RFC6677
			"ppp":                    6, // RFC6677
			"pana-no-preauth":        7, // RFC6677
			"gss-api":                8, // RFC6677
			"pana-preauth":           9, // RFC6677
		},
	},
	{ID: 164, Name: "gss-acceptor-service-name", DataType: DataTypeString},      // RFC7055
	{ID: 165, Name: "gss-acceptor-host-name", DataType: DataTypeString},         // RFC7055
	{ID: 166, Name: "gss-acceptor-service-specifics", DataType: DataTypeString}, // RFC7055
	{ID: 167, Name: "gss-acceptor-realm-name", DataType: DataTypeString},        // RFC7055
	{ID: 168, Name: "framed-ipv6-address", DataType: DataTypeIPv6Addr},          // RFC6911
	{ID: 169, Name: "dns-server-ipv6-address", DataType: DataTypeIPv6Addr},      // RFC6911
	{ID: 170, Name: "route-ipv6-information", DataType: DataTypeIPv6Prefix},     // RFC6911
	{ID: 171, Name: "delegated-ipv6-prefix-pool", DataType: DataTypeString},     // RFC6911
	{ID: 172, Name: "stateful-ipv6-address-pool", DataType: DataTypeString},     // RFC6911
	{ // RFC6930: 6rd configuration carried as nested TLVs
		ID:       173,
		Name:     "ipv6-6rd-configuration",
		DataType: DataTypeTLV,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "ipv6-6rd-ipv4masklen", DataType: DataTypeInteger},
			{ID: 2, Name: "ipv6-6rd-prefix", DataType: DataTypeIPv6Prefix},
			{ID: 3, Name: "ipv6-6rd-br-ipv4-address", DataType: DataTypeIPAddr},
		},
	},
	{ID: 174, Name: "allowed-called-station-id", DataType: DataTypeString}, // RFC7268
	{ID: 175, Name: "eap-peer-id", DataType: DataTypeOctets},               // RFC7268
	{ID: 176, Name: "eap-server-id", DataType: DataTypeOctets},             // RFC7268
	{ID: 177, Name: "mobility-domain-id", DataType: DataTypeInteger},       // RFC7268
	{ID: 178, Name: "preauth-timeout", DataType: DataTypeInteger},          // RFC7268
	{ID: 179, Name: "network-id-name", DataType: DataTypeOctets},           // RFC7268
	{ID: 180, Name: "eapol-announcement", DataType: DataTypeConcat},        // RFC7268
	{ID: 181, Name: "wlan-hessid", DataType: DataTypeString},               // RFC7268
	{ID: 182, Name: "wlan-venue-info", DataType: DataTypeInteger},          // RFC7268
	{ID: 183, Name: "wlan-venue-language", DataType: DataTypeOctets},       // RFC7268
	{ID: 184, Name: "wlan-venue-name", DataType: DataTypeString},           // RFC7268
	{ID: 185, Name: "wlan-reason-code", DataType: DataTypeInteger},         // RFC7268
	{ID: 186, Name: "wlan-pairwise-cipher", DataType: DataTypeInteger},     // RFC7268
	{ID: 187, Name: "wlan-group-cipher", DataType: DataTypeInteger},        // RFC7268
	{ID: 188, Name: "wlan-akm-suite", DataType: DataTypeInteger},           // RFC7268
	{ID: 189, Name: "wlan-group-mgmt-cipher", DataType: DataTypeInteger},   // RFC7268
	{ID: 190, Name: "wlan-rf-band", DataType: DataTypeInteger},             // RFC7268
	{ID: 241, Name: "extended-attribute-1", DataType: DataTypeOctets},      // RFC6929
	{ID: 242, Name: "extended-attribute-2", DataType: DataTypeOctets},      // RFC6929
	{ID: 243, Name: "extended-attribute-3", DataType: DataTypeOctets},      // RFC6929
	{ID: 244, Name: "extended-attribute-4", DataType: DataTypeOctets},      // RFC6929
	{ID: 245, Name: "extended-attribute-5", DataType: DataTypeOctets},      // RFC6929
	{ID: 246, Name: "extended-attribute-6", DataType: DataTypeOctets},      // RFC6929

	// RFC 7499 and RFC 7930 extended attributes in the 241.x space. The registered
	// ID packs the base type (241) and the extended type: 241*ExtendedIDShift + ext.
	{ // RFC7499
		ID:       241*ExtendedIDShift + 1,
		Name:     "frag-status",
		DataType: DataTypeInteger,
		Extended: true,
		Values: map[string]uint32{
			"fragmentation-supported": 1, // RFC7499
			"more-data-pending":       2, // RFC7499
			"more-data-request":       3, // RFC7499
		},
	},
	{ // RFC7499
		ID:       241*ExtendedIDShift + 2,
		Name:     "proxy-state-length",
		DataType: DataTypeInteger,
		Extended: true,
	},
	{ // RFC7930
		ID:       241*ExtendedIDShift + 3,
		Name:     "response-length",
		DataType: DataTypeInteger,
		Extended: true,
	},
	{ // RFC7930
		ID:       241*ExtendedIDShift + 4,
		Name:     "original-packet-code",
		DataType: DataTypeInteger,
		Extended: true,
		Values: map[string]uint32{
			"access-request":                     1,
			"access-accept":                      2,
			"access-reject":                      3,
			"accounting-request":                 4,
			"accounting-response":                5,
			"accounting-status":                  6,
			"password-request":                   7,
			"password-accept":                    8,
			"password-ack":                       8, // RFC3575
			"password-reject":                    9,
			"accounting-message":                 10,
			"access-challenge":                   11,
			"status-server":                      12,
			"status-client":                      13,
			"resource-free-request":              21,
			"resource-free-response":             22,
			"resource-query-request":             23,
			"resource-query-response":            24,
			"alternate-resource-reclaim-request": 25,
			"nas-reboot-request":                 26,
			"nas-reboot-response":                27,
			"next-passcode":                      29,
			"new-pin":                            30,
			"terminate-session":                  31,
			"password-expired":                   32,
			"event-request":                      33,
			"event-response":                     34,
			"disconnect-request":                 40,
			"disconnect-ack":                     41,
			"disconnect-nak":                     42,
			"coa-request":                        43,
			"coa-ack":                            44,
			"coa-nak":                            45,
			"ip-address-allocate":                50,
			"ip-address-release":                 51,
			"protocol-error":                     52,
		},
	},
	{ // RFC8045
		ID:       241*ExtendedIDShift + 5,
		Name:     "ip-port-limit-info",
		DataType: DataTypeTLV,
		Extended: true,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "ip-port-limit-info-ip-port-type", DataType: DataTypeInteger},         // RFC8045
			{ID: 2, Name: "ip-port-limit-info-ip-port-limit", DataType: DataTypeInteger},        // RFC8045
			{ID: 3, Name: "ip-port-limit-info-ip-port-ext-ipv4-addr", DataType: DataTypeIPAddr}, // RFC8045
		},
	},
	{ // RFC8045
		ID:       241*ExtendedIDShift + 6,
		Name:     "ip-port-range",
		DataType: DataTypeTLV,
		Extended: true,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "ip-port-range-ip-port-type", DataType: DataTypeInteger},                                                                 // RFC8045
			{ID: 3, Name: "ip-port-range-ip-port-ext-ipv4-addr", DataType: DataTypeIPAddr},                                                         // RFC8045
			{ID: 8, Name: "ip-port-range-ip-port-alloc", DataType: DataTypeInteger, Values: map[string]uint32{"allocation": 1, "deallocation": 2}}, // RFC8045
			{ID: 9, Name: "ip-port-range-ip-port-range-start", DataType: DataTypeInteger},                                                          // RFC8045
			{ID: 10, Name: "ip-port-range-ip-port-range-end", DataType: DataTypeInteger},                                                           // RFC8045
			{ID: 11, Name: "ip-port-range-ip-port-local-id", DataType: DataTypeOctets},                                                             // RFC8045
		},
	},
	{ // RFC8045
		ID:       241*ExtendedIDShift + 7,
		Name:     "ip-port-forwarding-map",
		DataType: DataTypeTLV,
		Extended: true,
		Children: []*AttributeDefinition{
			{ID: 1, Name: "ip-port-forwarding-map-ip-port-type", DataType: DataTypeInteger},           // RFC8045
			{ID: 3, Name: "ip-port-forwarding-map-ip-port-ext-ipv4-addr", DataType: DataTypeIPAddr},   // RFC8045
			{ID: 4, Name: "ip-port-forwarding-map-ip-port-int-ipv4-addr", DataType: DataTypeIPAddr},   // RFC8045
			{ID: 5, Name: "ip-port-forwarding-map-ip-port-int-ipv6-addr", DataType: DataTypeIPv6Addr}, // RFC8045
			{ID: 6, Name: "ip-port-forwarding-map-ip-port-int-port", DataType: DataTypeInteger},       // RFC8045
			{ID: 7, Name: "ip-port-forwarding-map-ip-port-ext-port", DataType: DataTypeInteger},       // RFC8045
			{ID: 11, Name: "ip-port-forwarding-map-ip-port-local-id", DataType: DataTypeOctets},       // RFC8045
		},
	},
	{ // RFC8559
		ID:       241*ExtendedIDShift + 8,
		Name:     "operator-nas-identifier",
		DataType: DataTypeOctets,
		Extended: true,
	},
	{ // RFC8658
		ID:       241*ExtendedIDShift + 9,
		Name:     "softwire46-configuration",
		DataType: DataTypeTLV,
		Extended: true,
		Children: []*AttributeDefinition{
			{ // RFC8658
				ID:       1,
				Name:     "softwire46-configuration-softwire46-map-e",
				DataType: DataTypeTLV,
				Children: []*AttributeDefinition{
					{ // RFC8658
						ID:       4,
						Name:     "softwire46-configuration-softwire46-map-e-softwire46-rule-bmr",
						DataType: DataTypeTLV,
						Children: []*AttributeDefinition{
							{ID: 10, Name: "softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-rule-ipv6-prefix", DataType: DataTypeIPv6Prefix}, // RFC8658
							{ID: 11, Name: "softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-rule-ipv4-prefix", DataType: DataTypeIPv4Prefix}, // RFC8658
							{ID: 12, Name: "softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-ea-length", DataType: DataTypeInteger},           // RFC8658
						},
					},
					{ // RFC8658
						ID:       5,
						Name:     "softwire46-configuration-softwire46-map-e-softwire46-rule-fmr",
						DataType: DataTypeTLV,
						Array:    true,
						Children: []*AttributeDefinition{
							{ID: 10, Name: "softwire46-configuration-softwire46-map-e-softwire46-rule-fmr-rule-ipv6-prefix", DataType: DataTypeIPv6Prefix}, // RFC8658
							{ID: 11, Name: "softwire46-configuration-softwire46-map-e-softwire46-rule-fmr-rule-ipv4-prefix", DataType: DataTypeIPv4Prefix}, // RFC8658
							{ID: 12, Name: "softwire46-configuration-softwire46-map-e-softwire46-rule-fmr-ea-length", DataType: DataTypeInteger},           // RFC8658
						},
					},
					{ID: 6, Name: "softwire46-configuration-softwire46-map-e-softwire46-br", DataType: DataTypeIPv6Addr, Array: true}, // RFC8658
					{ // RFC8658
						ID:       9,
						Name:     "softwire46-configuration-softwire46-map-e-softwire46-portparams",
						DataType: DataTypeTLV,
						Children: []*AttributeDefinition{
							{ID: 15, Name: "softwire46-configuration-softwire46-map-e-softwire46-portparams-psid-offset", DataType: DataTypeInteger}, // RFC8658
							{ID: 16, Name: "softwire46-configuration-softwire46-map-e-softwire46-portparams-psid-len", DataType: DataTypeInteger},    // RFC8658
							{ID: 17, Name: "softwire46-configuration-softwire46-map-e-softwire46-portparams-psid", DataType: DataTypeInteger},        // RFC8658
						},
					},
				},
			},
			{ // RFC8658
				ID:       2,
				Name:     "softwire46-configuration-softwire46-map-t",
				DataType: DataTypeTLV,
				Children: []*AttributeDefinition{
					{ // RFC8658
						ID:       4,
						Name:     "softwire46-configuration-softwire46-map-t-softwire46-rule-bmr",
						DataType: DataTypeTLV,
						Children: []*AttributeDefinition{
							{ID: 10, Name: "softwire46-configuration-softwire46-map-t-softwire46-rule-bmr-rule-ipv6-prefix", DataType: DataTypeIPv6Prefix}, // RFC8658
							{ID: 11, Name: "softwire46-configuration-softwire46-map-t-softwire46-rule-bmr-rule-ipv4-prefix", DataType: DataTypeIPv4Prefix}, // RFC8658
							{ID: 12, Name: "softwire46-configuration-softwire46-map-t-softwire46-rule-bmr-ea-length", DataType: DataTypeInteger},           // RFC8658
						},
					},
					{ // RFC8658
						ID:       5,
						Name:     "softwire46-configuration-softwire46-map-t-softwire46-rule-fmr",
						DataType: DataTypeTLV,
						Array:    true,
						Children: []*AttributeDefinition{
							{ID: 10, Name: "softwire46-configuration-softwire46-map-t-softwire46-rule-fmr-rule-ipv6-prefix", DataType: DataTypeIPv6Prefix}, // RFC8658
							{ID: 11, Name: "softwire46-configuration-softwire46-map-t-softwire46-rule-fmr-rule-ipv4-prefix", DataType: DataTypeIPv4Prefix}, // RFC8658
							{ID: 12, Name: "softwire46-configuration-softwire46-map-t-softwire46-rule-fmr-ea-length", DataType: DataTypeInteger},           // RFC8658
						},
					},
					{ID: 7, Name: "softwire46-configuration-softwire46-map-t-softwire46-dmr", DataType: DataTypeIPv6Prefix}, // RFC8658
					{ // RFC8658
						ID:       9,
						Name:     "softwire46-configuration-softwire46-map-t-softwire46-portparams",
						DataType: DataTypeTLV,
						Children: []*AttributeDefinition{
							{ID: 15, Name: "softwire46-configuration-softwire46-map-t-softwire46-portparams-psid-offset", DataType: DataTypeInteger}, // RFC8658
							{ID: 16, Name: "softwire46-configuration-softwire46-map-t-softwire46-portparams-psid-len", DataType: DataTypeInteger},    // RFC8658
							{ID: 17, Name: "softwire46-configuration-softwire46-map-t-softwire46-portparams-psid", DataType: DataTypeInteger},        // RFC8658
						},
					},
				},
			},
			{ // RFC8658
				ID:       3,
				Name:     "softwire46-configuration-softwire46-lightweight-4over6",
				DataType: DataTypeTLV,
				Children: []*AttributeDefinition{
					{ID: 6, Name: "softwire46-configuration-softwire46-lightweight-4over6-softwire46-br", DataType: DataTypeIPv6Addr, Array: true}, // RFC8658
					{ // RFC8658
						ID:       8,
						Name:     "softwire46-configuration-softwire46-lightweight-4over6-softwire46-v4v6bind",
						DataType: DataTypeTLV,
						Children: []*AttributeDefinition{
							{ID: 13, Name: "softwire46-configuration-softwire46-lightweight-4over6-softwire46-v4v6bind-ipv4-address", DataType: DataTypeIPAddr},         // RFC8658
							{ID: 14, Name: "softwire46-configuration-softwire46-lightweight-4over6-softwire46-v4v6bind-bind-ipv6-prefix", DataType: DataTypeIPv6Prefix}, // RFC8658
						},
					},
					{ // RFC8658
						ID:       9,
						Name:     "softwire46-configuration-softwire46-lightweight-4over6-softwire46-portparams",
						DataType: DataTypeTLV,
						Children: []*AttributeDefinition{
							{ID: 15, Name: "softwire46-configuration-softwire46-lightweight-4over6-softwire46-portparams-psid-offset", DataType: DataTypeInteger}, // RFC8658
							{ID: 16, Name: "softwire46-configuration-softwire46-lightweight-4over6-softwire46-portparams-psid-len", DataType: DataTypeInteger},    // RFC8658
							{ID: 17, Name: "softwire46-configuration-softwire46-lightweight-4over6-softwire46-portparams-psid", DataType: DataTypeInteger},        // RFC8658
						},
					},
				},
			},
		},
	},
	{ // RFC8658
		ID:       241*ExtendedIDShift + 10,
		Name:     "softwire46-priority",
		DataType: DataTypeTLV,
		Extended: true,
		Children: []*AttributeDefinition{
			{ // RFC8658
				ID:       18,
				Name:     "softwire46-priority-softwire46-option-code",
				DataType: DataTypeInteger,
				Array:    true,
				Values: map[string]uint32{
					"map-e":              1,   // RFC8658
					"map-t":              2,   // RFC8658
					"lightweight-4over6": 3,   // RFC8658
					"ds-lite":            144, // RFC8658
				},
			},
		},
	},
	{ // RFC8658
		ID:       241*ExtendedIDShift + 11,
		Name:     "softwire46-multicast",
		DataType: DataTypeTLV,
		Extended: true,
		Children: []*AttributeDefinition{
			{ID: 19, Name: "softwire46-multicast-asm-prefix64", DataType: DataTypeIPv6Prefix}, // RFC8658
			{ID: 20, Name: "softwire46-multicast-ssm-prefix64", DataType: DataTypeIPv6Prefix}, // RFC8658
			{ID: 21, Name: "softwire46-multicast-u-prefix64", DataType: DataTypeIPv6Prefix},   // RFC8658
		},
	},
	{ // RFC10065
		ID:       241*ExtendedIDShift + 12,
		Name:     "user-access-group-id",
		DataType: DataTypeOctets,
		Extended: true,
	},
	{ // RFC7833
		ID:       245*ExtendedIDShift + 1,
		Name:     "saml-assertion",
		DataType: DataTypeString,
		Extended: true,
	},
	{ // RFC7833
		ID:       245*ExtendedIDShift + 2,
		Name:     "saml-protocol",
		DataType: DataTypeString,
		Extended: true,
	},
	{ // RFC9445
		ID:       245*ExtendedIDShift + 3,
		Name:     "dhcpv6-options",
		DataType: DataTypeOctets,
		Extended: true,
	},
	{ // RFC9445
		ID:       245*ExtendedIDShift + 4,
		Name:     "dhcpv4-options",
		DataType: DataTypeOctets,
		Extended: true,
	},

	// Vendor-Id 0 is Reserved (IANA enterprise numbers), so these VendorID 0
	// definitions are the catch-all for EVS that no vendor definition matches.
	{ // RFC6929
		ID:         241*ExtendedIDShift + 26,
		Name:       "extended-vendor-specific-1",
		DataType:   DataTypeEVS,
		Extended:   true,
		VendorID:   0,
		VendorType: 0,
	},
	{ // RFC6929
		ID:         242*ExtendedIDShift + 26,
		Name:       "extended-vendor-specific-2",
		DataType:   DataTypeEVS,
		Extended:   true,
		VendorID:   0,
		VendorType: 0,
	},
	{ // RFC6929
		ID:         243*ExtendedIDShift + 26,
		Name:       "extended-vendor-specific-3",
		DataType:   DataTypeEVS,
		Extended:   true,
		VendorID:   0,
		VendorType: 0,
	},
	{ // RFC6929
		ID:         244*ExtendedIDShift + 26,
		Name:       "extended-vendor-specific-4",
		DataType:   DataTypeEVS,
		Extended:   true,
		VendorID:   0,
		VendorType: 0,
	},
	{ // RFC6929
		ID:         245*ExtendedIDShift + 26,
		Name:       "extended-vendor-specific-5",
		DataType:   DataTypeEVS,
		Extended:   true,
		VendorID:   0,
		VendorType: 0,
	},
	{ // RFC6929
		ID:         246*ExtendedIDShift + 26,
		Name:       "extended-vendor-specific-6",
		DataType:   DataTypeEVS,
		Extended:   true,
		VendorID:   0,
		VendorType: 0,
	},
}

// tlvRules holds the mandatory sub-TLVs of TLV attributes and TLV children,
// keyed by name. EncodeTLV checks the rule of its parent on what it sends.
var tlvRules = map[string]func(children map[string]any) error{
	// RFC 8045 Section 3.1.1
	"ip-port-limit-info": requireTLVChildren("ip-port-limit-info-ip-port-limit"),
	// RFC 8045 Section 3.1.2: an allocation also carries the range
	"ip-port-range": allTLVRules(
		requireTLVChildren("ip-port-range-ip-port-alloc"),
		func(children map[string]any) error {
			if children["ip-port-range-ip-port-alloc"] != uint32(1) {
				return nil
			}
			return requireTLVChildren("ip-port-range-ip-port-range-start", "ip-port-range-ip-port-range-end")(children)
		},
	),
	// RFC 8045 Section 3.1.3
	"ip-port-forwarding-map": allTLVRules(
		requireTLVChildren("ip-port-forwarding-map-ip-port-int-port", "ip-port-forwarding-map-ip-port-ext-port"),
		requireOneTLVChild("ip-port-forwarding-map-ip-port-int-ipv4-addr", "ip-port-forwarding-map-ip-port-int-ipv6-addr"),
	),
	// RFC 8658 Section 3.1
	"softwire46-configuration": requireOneTLVChild(
		"softwire46-configuration-softwire46-map-e",
		"softwire46-configuration-softwire46-map-t",
		"softwire46-configuration-softwire46-lightweight-4over6",
	),
	// RFC 8658 Section 3.1.2 Table 2
	"softwire46-configuration-softwire46-map-e": requireTLVChildren(
		"softwire46-configuration-softwire46-map-e-softwire46-rule-bmr",
		"softwire46-configuration-softwire46-map-e-softwire46-br",
	),
	"softwire46-configuration-softwire46-map-t": requireTLVChildren(
		"softwire46-configuration-softwire46-map-t-softwire46-rule-bmr",
		"softwire46-configuration-softwire46-map-t-softwire46-dmr",
	),
	"softwire46-configuration-softwire46-lightweight-4over6": requireTLVChildren(
		"softwire46-configuration-softwire46-lightweight-4over6-softwire46-br",
		"softwire46-configuration-softwire46-lightweight-4over6-softwire46-v4v6bind",
	),
	// RFC 8658 Section 3.1.4.1
	"softwire46-configuration-softwire46-map-e-softwire46-rule-bmr": requireTLVChildren("softwire46-configuration-softwire46-map-e-softwire46-rule-bmr-rule-ipv6-prefix"),
	"softwire46-configuration-softwire46-map-e-softwire46-rule-fmr": requireTLVChildren("softwire46-configuration-softwire46-map-e-softwire46-rule-fmr-rule-ipv6-prefix"),
	"softwire46-configuration-softwire46-map-t-softwire46-rule-bmr": requireTLVChildren("softwire46-configuration-softwire46-map-t-softwire46-rule-bmr-rule-ipv6-prefix"),
	"softwire46-configuration-softwire46-map-t-softwire46-rule-fmr": requireTLVChildren("softwire46-configuration-softwire46-map-t-softwire46-rule-fmr-rule-ipv6-prefix"),
	// RFC 8658 Section 3.2
	"softwire46-priority": requireTLVChildren("softwire46-priority-softwire46-option-code"),
	// RFC 8658 Section 3.3: SSM also needs the unicast prefix
	"softwire46-multicast": allTLVRules(
		requireOneTLVChild("softwire46-multicast-asm-prefix64", "softwire46-multicast-ssm-prefix64"),
		func(children map[string]any) error {
			if _, ok := children["softwire46-multicast-ssm-prefix64"]; !ok {
				return nil
			}
			return requireTLVChildren("softwire46-multicast-u-prefix64")(children)
		},
	),
}
