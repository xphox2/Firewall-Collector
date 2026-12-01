package snmp

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"firewall-collector/internal/relay"

	"github.com/gosnmp/gosnmp"
)

// ipv4FromTableIndex extracts the 4-octet IPv4 address from an ipAddrTable OID
// index. Per RFC 1213 the ipAdEntAddr index is the bare 4-octet address, but
// some agents (certain FortiOS builds) append an extra sub-identifier — e.g.
// "192.168.125.254.1" instead of "192.168.125.254". Keeping the whole suffix
// yields an unparseable address (net.ParseIP rejects 5 octets), so take the
// first four octets and validate. Returns "" if not a valid IPv4 address.
func ipv4FromTableIndex(suffix string) string {
	parts := strings.Split(suffix, ".")
	if len(parts) < 4 {
		return ""
	}
	ip := strings.Join(parts[:4], ".")
	if net.ParseIP(ip).To4() == nil {
		return ""
	}
	return ip
}

// Standard MIB OIDs (vendor-neutral)
var (
	// IP-MIB ipAddrTable (standard, works on all vendors)
	OIDIpAddrTable    = ".1.3.6.1.2.1.4.20.1"
	OIDIpAdEntIfIndex = ".1.3.6.1.2.1.4.20.1.2"
	OIDIpAdEntNetMask = ".1.3.6.1.2.1.4.20.1.3"

	BaseOIDInterface  = ".1.3.6.1.2.1.2.2.1"
	OIDIfDescr        = ".1.3.6.1.2.1.2.2.1.2"
	OIDIfType         = ".1.3.6.1.2.1.2.2.1.3"
	OIDIfMtu          = ".1.3.6.1.2.1.2.2.1.4"
	OIDIfSpeed        = ".1.3.6.1.2.1.2.2.1.5"
	OIDIfPhysAddress  = ".1.3.6.1.2.1.2.2.1.6"
	OIDIfAdminStatus  = ".1.3.6.1.2.1.2.2.1.7"
	OIDIfOperStatus   = ".1.3.6.1.2.1.2.2.1.8"
	OIDIfInOctets     = ".1.3.6.1.2.1.2.2.1.10"
	OIDIfInUcastPkts  = ".1.3.6.1.2.1.2.2.1.11"
	OIDIfInDiscards   = ".1.3.6.1.2.1.2.2.1.13"
	OIDIfInErrors     = ".1.3.6.1.2.1.2.2.1.14"
	OIDIfOutOctets    = ".1.3.6.1.2.1.2.2.1.16"
	OIDIfOutUcastPkts = ".1.3.6.1.2.1.2.2.1.17"
	OIDIfOutDiscards  = ".1.3.6.1.2.1.2.2.1.19"
	OIDIfOutErrors    = ".1.3.6.1.2.1.2.2.1.20"

	// ifXTable (RFC 2863)
	BaseOIDIfXTable     = ".1.3.6.1.2.1.31.1.1.1"
	OIDIfName           = ".1.3.6.1.2.1.31.1.1.1.1"
	OIDIfHCInUcastPkts  = ".1.3.6.1.2.1.31.1.1.1.7"
	OIDIfHCInOctets     = ".1.3.6.1.2.1.31.1.1.1.6"
	OIDIfHCOutOctets    = ".1.3.6.1.2.1.31.1.1.1.10"
	OIDIfHCOutUcastPkts = ".1.3.6.1.2.1.31.1.1.1.11"
	OIDIfHighSpeed      = ".1.3.6.1.2.1.31.1.1.1.15"
	OIDIfAlias          = ".1.3.6.1.2.1.31.1.1.1.18"

	// Q-BRIDGE-MIB (native VLAN)
	OIDdot1qPvid = ".1.3.6.1.2.1.17.7.1.4.5.1.1"
	// BRIDGE-MIB dot1dBasePortIfIndex maps a dot1dBasePort (the index used by
	// dot1qPvid) to an ifIndex (AUDIT-295).
	OIDdot1dBasePortIfIndex = ".1.3.6.1.2.1.17.1.4.1.2"
)

// IfTypeNames maps IANA ifType values to human-readable names
var IfTypeNames = map[int]string{
	1:   "other",
	6:   "ethernet",
	24:  "loopback",
	47:  "gre",
	53:  "propVirtual",
	131: "tunnel",
	135: "l2vlan",
	136: "l3ipvlan",
	150: "mplsTunnel",
	161: "lag",
	209: "bridge",
	351: "vxlan",
}

// SNMPv3Config holds per-device v3 credentials
type SNMPv3Config struct {
	Username string
	AuthType string // MD5, SHA, SHA224, SHA256, SHA384, SHA512
	AuthPass string
	PrivType string // DES, AES, AES192, AES256
	PrivPass string
}

// safeString is the one funnel every device-supplied SNMP text value
// (sysName, sysDescr, ifDescr/ifName/ifAlias, tunnel and sensor names …) goes
// through, so it is where those values are made safe to relay, store, log and
// render (server finding D-31). The device — or anyone who can set its
// sysName/ifAlias — controls these bytes; a CR/LF would forge log lines and an
// ESC would drive the terminal of whoever tails them.
func safeString(v interface{}) string {
	if s, ok := v.([]byte); ok {
		return cleanDeviceString(string(s))
	}
	if s, ok := v.(string); ok {
		return cleanDeviceString(s)
	}
	return ""
}

// cleanDeviceString makes a device-supplied string valid UTF-8 (invalid bytes —
// typically a Latin-1 ifAlias — become U+FFFD rather than vanishing) and
// neutralises C0/C1 control characters and DEL. NUL is dropped (agents pad
// fixed-width OctetStrings with it); every other control becomes a space, so a
// multi-line sysDescr stays readable and the strings.Fields-based version
// parsers still see the same words. Clean input is returned unchanged.
func cleanDeviceString(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == 0:
			return -1
		case r < 0x20, r >= 0x7f && r <= 0x9f:
			return ' '
		}
		return r
	}, s)
}

// safeFloat coerces an SNMP PDU value to a float64. Some vendors return
// numeric sensor readings as a DisplayString (gosnmp delivers OctetString as
// []byte) — FortiGate's fgHwSensorEntValue is "52.500000", not an integer.
// gosnmp.ToBigInt returns 0 for a []byte and also for any non-integer numeric
// string (strconv.ParseInt rejects the decimal point), which silently zeroed
// every temperature/voltage reading. Parse text values as floats; numeric PDU
// types (Integer/Gauge/Counter) fall through to the integer path.
func safeFloat(v interface{}) float64 {
	switch x := v.(type) {
	case []byte:
		f, _ := strconv.ParseFloat(strings.TrimSpace(string(x)), 64)
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	case float32:
		return float64(x)
	case float64:
		return x
	default:
		return float64(gosnmp.ToBigInt(v).Int64())
	}
}

type SNMPClient struct {
	client *gosnmp.GoSNMP
}

func NewSNMPClient(host string, port int, community string, version string, v3 *SNMPv3Config) (*SNMPClient, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid SNMP port: %d", port)
	}

	snmpVersion := gosnmp.Version2c
	if version == "3" {
		snmpVersion = gosnmp.Version3
	} else if version == "1" {
		snmpVersion = gosnmp.Version1
	}

	client := &gosnmp.GoSNMP{
		Target:    host,
		Port:      uint16(port),
		Community: community,
		Version:   snmpVersion,
		Timeout:   10 * time.Second,
		Retries:   1,
	}

	if snmpVersion == gosnmp.Version3 && v3 != nil {
		client.SecurityModel = gosnmp.UserSecurityModel
		client.MsgFlags = v3MsgFlags(v3)
		client.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 v3.Username,
			AuthenticationProtocol:   v3AuthProto(v3.AuthType),
			AuthenticationPassphrase: v3.AuthPass,
			PrivacyProtocol:          v3PrivProto(v3.PrivType),
			PrivacyPassphrase:        v3.PrivPass,
		}
	}

	if err := client.Connect(); err != nil {
		return nil, fmt.Errorf("failed to connect to SNMP %s:%d: %w", host, port, err)
	}

	return &SNMPClient{client: client}, nil
}

func v3MsgFlags(v3 *SNMPv3Config) gosnmp.SnmpV3MsgFlags {
	if v3.PrivPass != "" {
		return gosnmp.AuthPriv
	}
	if v3.AuthPass != "" {
		return gosnmp.AuthNoPriv
	}
	return gosnmp.NoAuthNoPriv
}

func v3AuthProto(authType string) gosnmp.SnmpV3AuthProtocol {
	switch strings.ToUpper(authType) {
	case "MD5":
		return gosnmp.MD5
	case "SHA":
		return gosnmp.SHA
	case "SHA224":
		return gosnmp.SHA224
	case "SHA256":
		return gosnmp.SHA256
	case "SHA384":
		return gosnmp.SHA384
	case "SHA512":
		return gosnmp.SHA512
	default:
		return gosnmp.SHA
	}
}

func v3PrivProto(privType string) gosnmp.SnmpV3PrivProtocol {
	switch strings.ToUpper(privType) {
	case "DES":
		return gosnmp.DES
	case "AES":
		return gosnmp.AES
	case "AES192":
		return gosnmp.AES192
	case "AES256":
		return gosnmp.AES256
	default:
		return gosnmp.AES
	}
}

func (s *SNMPClient) Close() error {
	if s.client != nil && s.client.Conn != nil {
		return s.client.Conn.Close()
	}
	return nil
}

// GetRaw performs a raw SNMP GET and returns the first value as a string for diagnostics.
func (s *SNMPClient) GetRaw(oids []string) (string, error) {
	result, err := s.client.Get(oids)
	if err != nil {
		return "", err
	}
	if len(result.Variables) == 0 {
		return "(no variables returned)", nil
	}
	pdu := result.Variables[0]
	switch pdu.Type {
	case gosnmp.OctetString:
		return string(pdu.Value.([]byte)), nil
	case gosnmp.ObjectIdentifier:
		return pdu.Value.(string), nil
	default:
		return fmt.Sprintf("%v (type=%d)", pdu.Value, pdu.Type), nil
	}
}

// resolveVendor maps a device's vendor string to its registered profile. An
// empty or unknown vendor resolves to the standards-only generic profile (since
// 1.3.49, matching the server's 0.11.290 default) rather than polling FortiGate
// enterprise OIDs against a box that may not be one. Empty is no longer a
// FortiGate alias: the server backfilled every empty vendor to its real value
// before this build (migration v71), so a device that still reports "" has
// never been classified and is polled as what it is known to be — a generic
// SNMP agent.
func (s *SNMPClient) resolveVendor(vendor string) VendorProfile {
	if vendor == "" {
		vendor = "generic"
	}
	profile := GetVendorProfile(vendor)
	if profile == nil {
		profile = DefaultVendor()
	}
	return profile
}

func (s *SNMPClient) GetSystemStatus(vendor ...string) (*relay.SystemStatus, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, fmt.Errorf("no vendor profile available")
	}

	oids := profile.SystemOIDs()
	if len(oids) == 0 {
		return nil, fmt.Errorf("vendor %s does not support system status polling", v)
	}

	result, err := s.client.Get(oids)
	if err != nil {
		return nil, fmt.Errorf("failed to get system status: %w", err)
	}

	return profile.ParseSystemStatus(result.Variables), nil
}

func (s *SNMPClient) GetInterfaceStats() ([]relay.InterfaceStats, error) {
	pdus, err := s.client.WalkAll(BaseOIDInterface)
	if err != nil {
		return nil, fmt.Errorf("failed to walk interface stats: %w", err)
	}

	interfaces := make(map[int]relay.InterfaceStats)

	for _, pdu := range pdus {
		name := pdu.Name

		if strings.HasPrefix(name, OIDIfDescr+".") {
			idx := getIndexFromOID(name, OIDIfDescr)
			iface := getOrCreateInterface(interfaces, idx)
			iface.Name = safeString(pdu.Value)
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfType+".") {
			idx := getIndexFromOID(name, OIDIfType)
			iface := getOrCreateInterface(interfaces, idx)
			iface.Type = int(gosnmp.ToBigInt(pdu.Value).Int64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfMtu+".") {
			idx := getIndexFromOID(name, OIDIfMtu)
			iface := getOrCreateInterface(interfaces, idx)
			iface.MTU = int(gosnmp.ToBigInt(pdu.Value).Int64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfSpeed+".") {
			idx := getIndexFromOID(name, OIDIfSpeed)
			iface := getOrCreateInterface(interfaces, idx)
			iface.Speed = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfPhysAddress+".") {
			idx := getIndexFromOID(name, OIDIfPhysAddress)
			iface := getOrCreateInterface(interfaces, idx)
			iface.MACAddress = formatMAC(pdu.Value)
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfOperStatus+".") {
			idx := getIndexFromOID(name, OIDIfOperStatus)
			iface := getOrCreateInterface(interfaces, idx)
			status := gosnmp.ToBigInt(pdu.Value).Int64()
			if status == 1 {
				iface.Status = "up"
			} else if status == 2 {
				iface.Status = "down"
			} else {
				iface.Status = "unknown"
			}
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfAdminStatus+".") {
			idx := getIndexFromOID(name, OIDIfAdminStatus)
			iface := getOrCreateInterface(interfaces, idx)
			status := gosnmp.ToBigInt(pdu.Value).Int64()
			if status == 1 {
				iface.AdminStatus = "up"
			} else {
				iface.AdminStatus = "down"
			}
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfInOctets+".") {
			idx := getIndexFromOID(name, OIDIfInOctets)
			iface := getOrCreateInterface(interfaces, idx)
			iface.InBytes = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfInUcastPkts+".") {
			idx := getIndexFromOID(name, OIDIfInUcastPkts)
			iface := getOrCreateInterface(interfaces, idx)
			iface.InPackets = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfInErrors+".") {
			idx := getIndexFromOID(name, OIDIfInErrors)
			iface := getOrCreateInterface(interfaces, idx)
			iface.InErrors = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfInDiscards+".") {
			idx := getIndexFromOID(name, OIDIfInDiscards)
			iface := getOrCreateInterface(interfaces, idx)
			iface.InDiscards = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfOutOctets+".") {
			idx := getIndexFromOID(name, OIDIfOutOctets)
			iface := getOrCreateInterface(interfaces, idx)
			iface.OutBytes = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfOutUcastPkts+".") {
			idx := getIndexFromOID(name, OIDIfOutUcastPkts)
			iface := getOrCreateInterface(interfaces, idx)
			iface.OutPackets = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfOutErrors+".") {
			idx := getIndexFromOID(name, OIDIfOutErrors)
			iface := getOrCreateInterface(interfaces, idx)
			iface.OutErrors = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		} else if strings.HasPrefix(name, OIDIfOutDiscards+".") {
			idx := getIndexFromOID(name, OIDIfOutDiscards)
			iface := getOrCreateInterface(interfaces, idx)
			iface.OutDiscards = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
			interfaces[idx] = iface
		}
	}

	// Walk ifXTable for extended counters and metadata
	if xPdus, err := s.client.WalkAll(BaseOIDIfXTable); err == nil {
		applyIfXTablePDUs(interfaces, xPdus)
	}

	// Walk Q-BRIDGE-MIB for VLAN IDs (not all devices support this). The PVID
	// index must be resolved through dot1dBasePortIfIndex (AUDIT-295) — see
	// applyPVIDs.
	if vlanPdus, err := s.client.WalkAll(OIDdot1qPvid); err == nil {
		var bpPdus []gosnmp.SnmpPDU
		if p, bpErr := s.client.WalkAll(OIDdot1dBasePortIfIndex); bpErr == nil {
			bpPdus = p
		}
		applyPVIDs(interfaces, vlanPdus, bpPdus)
	}

	// Resolve type names
	now := time.Now()
	result := make([]relay.InterfaceStats, 0, len(interfaces))
	for idx, iface := range interfaces {
		if idx < 0 {
			continue
		}
		if typeName, ok := IfTypeNames[iface.Type]; ok {
			iface.TypeName = typeName
		}
		iface.Timestamp = now
		result = append(result, iface)
	}

	return result, nil
}

// applyIfXTablePDUs folds ifXTable (RFC 2863) PDUs into the interface map keyed
// by ifIndex. The 64-bit HC octet AND ucast-packet counters overwrite the
// 32-bit ifTable values set from the base walk (AUDIT-294), so busy links don't
// report counters wrapped at 4 Gi. Only interfaces already present from the base
// walk are updated. Extracted from GetInterfaceStats so it is unit-testable
// without a live SNMP agent.
func applyIfXTablePDUs(interfaces map[int]relay.InterfaceStats, xPdus []gosnmp.SnmpPDU) {
	for _, pdu := range xPdus {
		name := pdu.Name
		if strings.HasPrefix(name, OIDIfName+".") {
			idx := getIndexFromOID(name, OIDIfName)
			if iface, ok := interfaces[idx]; ok {
				ifName := safeString(pdu.Value)
				if ifName != "" {
					iface.Name = ifName
				}
				interfaces[idx] = iface
			}
		} else if strings.HasPrefix(name, OIDIfAlias+".") {
			idx := getIndexFromOID(name, OIDIfAlias)
			if iface, ok := interfaces[idx]; ok {
				iface.Alias = safeString(pdu.Value)
				interfaces[idx] = iface
			}
		} else if strings.HasPrefix(name, OIDIfHighSpeed+".") {
			idx := getIndexFromOID(name, OIDIfHighSpeed)
			if iface, ok := interfaces[idx]; ok {
				iface.HighSpeed = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
				interfaces[idx] = iface
			}
		} else if strings.HasPrefix(name, OIDIfHCInOctets+".") {
			idx := getIndexFromOID(name, OIDIfHCInOctets)
			if iface, ok := interfaces[idx]; ok {
				iface.InBytes = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
				interfaces[idx] = iface
			}
		} else if strings.HasPrefix(name, OIDIfHCOutOctets+".") {
			idx := getIndexFromOID(name, OIDIfHCOutOctets)
			if iface, ok := interfaces[idx]; ok {
				iface.OutBytes = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
				interfaces[idx] = iface
			}
		} else if strings.HasPrefix(name, OIDIfHCInUcastPkts+".") {
			// AUDIT-294: 64-bit HC ucast packet counter overwrites the 32-bit
			// ifTable value set above, which wraps at 4 Gpkt on busy links.
			idx := getIndexFromOID(name, OIDIfHCInUcastPkts)
			if iface, ok := interfaces[idx]; ok {
				iface.InPackets = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
				interfaces[idx] = iface
			}
		} else if strings.HasPrefix(name, OIDIfHCOutUcastPkts+".") {
			idx := getIndexFromOID(name, OIDIfHCOutUcastPkts)
			if iface, ok := interfaces[idx]; ok {
				iface.OutPackets = uint64(gosnmp.ToBigInt(pdu.Value).Uint64())
				interfaces[idx] = iface
			}
		}
	}
}

// applyPVIDs attaches native-VLAN (dot1qPvid) values to interfaces. AUDIT-295:
// dot1qPvid is indexed by dot1dBasePort, NOT ifIndex, so each base port is first
// resolved to its ifIndex via the dot1dBasePortIfIndex PDUs. When the mapping
// table is present but a specific base port is absent, the PVID is skipped
// rather than mis-attributed. When the device exposes no mapping table at all,
// it falls back to treating the PVID index as the ifIndex (the pre-fix behavior,
// correct on agents where the two numbering spaces coincide). Extracted from
// GetInterfaceStats for unit testing.
func applyPVIDs(interfaces map[int]relay.InterfaceStats, vlanPdus, basePortPdus []gosnmp.SnmpPDU) {
	basePortToIfIndex := make(map[int]int)
	for _, pdu := range basePortPdus {
		basePort := getIndexFromOID(pdu.Name, OIDdot1dBasePortIfIndex)
		if basePort < 0 {
			continue
		}
		basePortToIfIndex[basePort] = int(gosnmp.ToBigInt(pdu.Value).Int64())
	}
	haveMapping := len(basePortToIfIndex) > 0
	for _, pdu := range vlanPdus {
		basePort := getIndexFromOID(pdu.Name, OIDdot1qPvid)
		ifIdx := basePort
		if haveMapping {
			resolved, ok := basePortToIfIndex[basePort]
			if !ok {
				continue
			}
			ifIdx = resolved
		}
		if iface, ok := interfaces[ifIdx]; ok {
			iface.VLANID = int(gosnmp.ToBigInt(pdu.Value).Int64())
			interfaces[ifIdx] = iface
		}
	}
}

func formatMAC(v interface{}) string {
	var b []byte
	switch val := v.(type) {
	case []byte:
		b = val
	case string:
		b = []byte(val)
	default:
		return ""
	}
	if len(b) != 6 {
		return ""
	}
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

func (s *SNMPClient) GetVPNStatus(vendor ...string) ([]relay.VPNStatus, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, fmt.Errorf("no vendor profile available")
	}
	return vpnStatusFromWalks(profile, s.client.WalkAll)
}

// vpnStatusFromWalks walks and parses the vendor's VPN tables through walk —
// split from GetVPNStatus so the walk outcomes (a failed dial-up walk in
// particular) can be tested without an SNMP agent.
func vpnStatusFromWalks(profile VendorProfile, walk func(string) ([]gosnmp.SnmpPDU, error)) ([]relay.VPNStatus, error) {
	var statuses []relay.VPNStatus

	// Walk site-to-site (non-dial-up) tunnel table
	baseOID := profile.VPNBaseOID()
	if baseOID != "" {
		pdus, err := walk(baseOID)
		if err != nil {
			return nil, fmt.Errorf("failed to walk VPN tunnel table: %w", err)
		}
		// AUDIT-221: profiles that derive VPN status from the interface table
		// (Palo Alto, pfSense/OPNsense, Firewalla) also read 64-bit HC octet
		// counters from ifXTable — but those OIDs live in a different subtree
		// that the base walk never covers, so the HC branches never matched and
		// byte counters wrapped at 4 GiB. Append the ifXTable walk AFTER the base
		// walk so, for a given ifIndex, the HC assignment overwrites the 32-bit
		// one during parsing.
		if baseOID == BaseOIDInterface {
			if xPdus, xErr := walk(BaseOIDIfXTable); xErr == nil {
				pdus = append(pdus, xPdus...)
			}
		}
		statuses = profile.ParseVPNStatus(pdus)
	}

	// Walk dial-up tunnel table if vendor supports it (e.g. FortiGate hub-side IPSec)
	var partial error
	if dialupProvider, ok := profile.(DialupVPNProvider); ok {
		dialupOID := dialupProvider.DialupVPNBaseOID()
		if dialupOID != "" {
			pdus, err := walk(dialupOID)
			if err != nil {
				// The base rows are still good and still returned, but this
				// poll cannot vouch for its dial-up sessions — see
				// PartialVPNWalkError.
				partial = &PartialVPNWalkError{Table: "dial-up", Err: err}
			} else if len(pdus) > 0 {
				statuses = append(statuses, dialupProvider.ParseDialupVPNStatus(pdus)...)
			}
		}
	}

	// Walk SSL-VPN tunnel table if vendor supports it
	if sslProvider, ok := profile.(SSLVPNProvider); ok {
		sslOID := sslProvider.SSLVPNBaseOID()
		if sslOID != "" {
			pdus, err := walk(sslOID)
			if err == nil && len(pdus) > 0 {
				statuses = append(statuses, sslProvider.ParseSSLVPNTunnels(pdus)...)
			}
		}
	}

	return statuses, partial
}

// PartialVPNWalkError is returned by GetVPNStatus WITH the rows when the base
// tunnel table walked fine but the dial-up table walk failed. The rows are
// complete for the base table and must still be sent; what the poll cannot do
// is vouch for its dial-up sessions.
//
// That matters because the server ends a dial-up session (a peer that
// disconnected) when the device's last two SNMP inventories were both taken
// after the session's row: a connected peer's row always carries the poll's
// own timestamp. Before this, a failed dial-up walk was swallowed, the
// inventory still went out, and the poll read on the server as "every dial-up
// peer was absent" — two such polls ended every live session on the device.
// The caller therefore skips the inventory for a partial poll.
type PartialVPNWalkError struct {
	Table string
	Err   error
}

func (e *PartialVPNWalkError) Error() string {
	return fmt.Sprintf("VPN %s table walk failed (base table rows still valid): %v", e.Table, e.Err)
}

func (e *PartialVPNWalkError) Unwrap() error { return e.Err }

// getOrCreateVPN returns the row for key k, creating it on first use. It is
// generic over the key so the int-indexed vendor parsers and the FortiGate
// VPN parsers (keyed by the full index suffix, see oidIndexSuffix) share it.
func getOrCreateVPN[K comparable](m map[K]*relay.VPNStatus, k K) *relay.VPNStatus {
	if v, exists := m[k]; exists {
		return v
	}
	v := &relay.VPNStatus{}
	m[k] = v
	return v
}

// oidIndexSuffix returns the full row index of oid under the column OID base:
// everything after base+".", e.g. "5.1" for base+".5.1". It reports false
// unless that suffix has at least one arc and every arc is a non-negative
// decimal integer — so the bare base, a trailing dot, an empty arc, a
// non-numeric or negative arc, and a base that matches only as a string
// prefix (".1.2" against ".1.21.5") are all rejected.
//
// Use it where a table's index can have more than one arc. FortiOS 7.6 indexes
// fgVpnTunTable by two arcs (e.g. 5.1 and 6.1); getIndexFromOID keeps only
// the last one, so distinct tunnels sharing it collapsed into one row.
func oidIndexSuffix(oid, base string) (string, bool) {
	suffix, ok := strings.CutPrefix(oid, base+".")
	if !ok || suffix == "" {
		return "", false
	}
	for _, arc := range strings.Split(suffix, ".") {
		if arc == "" {
			return "", false
		}
		for i := 0; i < len(arc); i++ {
			if arc[i] < '0' || arc[i] > '9' {
				return "", false
			}
		}
	}
	return suffix, true
}

func getIndexFromOID(oid, base string) int {
	partial := strings.TrimPrefix(oid, base+".")
	parts := strings.Split(partial, ".")
	if len(parts) >= 1 {
		// Handle OIDs like .1.2.3.4.1.3.1.1 where index is the LAST element
		var index int
		if n, _ := fmt.Sscanf(parts[len(parts)-1], "%d", &index); n == 1 {
			return index
		}
		// Fallback to first element for simpler OIDs
		if n, _ := fmt.Sscanf(parts[0], "%d", &index); n == 1 {
			return index
		}
	}
	return -1
}

func getOrCreateInterface(interfaces map[int]relay.InterfaceStats, index int) relay.InterfaceStats {
	if iface, exists := interfaces[index]; exists {
		return iface
	}
	return relay.InterfaceStats{Index: index}
}

func (s *SNMPClient) GetProcessorStats(vendor ...string) ([]relay.ProcessorStats, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, fmt.Errorf("no vendor profile available")
	}

	baseOID := profile.ProcessorBaseOID()
	if baseOID == "" {
		return nil, nil
	}

	pdus, err := s.client.WalkAll(baseOID)
	if err != nil {
		return nil, fmt.Errorf("failed to walk processor table: %w", err)
	}

	return profile.ParseProcessorStats(pdus), nil
}

func (s *SNMPClient) GetHardwareSensors(vendor ...string) ([]relay.HardwareSensor, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, fmt.Errorf("no vendor profile available")
	}

	baseOID := profile.HWSensorBaseOID()
	if baseOID == "" {
		return nil, nil
	}

	pdus, err := s.client.WalkAll(baseOID)
	if err != nil {
		return nil, fmt.Errorf("failed to walk hardware sensor table: %w", err)
	}

	return profile.ParseHardwareSensors(pdus), nil
}

// GetInterfaceAddresses walks the standard IP-MIB ipAddrTable to collect
// every IP address assigned to every interface on the device.
func (s *SNMPClient) GetInterfaceAddresses() ([]relay.InterfaceAddress, error) {
	pdus, err := s.client.WalkAll(OIDIpAddrTable)
	if err != nil {
		return nil, fmt.Errorf("failed to walk ipAddrTable: %w", err)
	}

	addrs := make(map[string]*relay.InterfaceAddress)
	now := time.Now()

	for _, pdu := range pdus {
		name := pdu.Name

		if strings.HasPrefix(name, OIDIpAdEntIfIndex+".") {
			ip := ipv4FromTableIndex(strings.TrimPrefix(name, OIDIpAdEntIfIndex+"."))
			if ip == "" || strings.HasPrefix(ip, "127.") || ip == "0.0.0.0" {
				continue
			}
			addr, ok := addrs[ip]
			if !ok {
				addr = &relay.InterfaceAddress{IPAddress: ip, Timestamp: now}
				addrs[ip] = addr
			}
			if pdu.Type == gosnmp.Integer || pdu.Type == gosnmp.Gauge32 || pdu.Type == gosnmp.Counter32 {
				addr.IfIndex = int(gosnmp.ToBigInt(pdu.Value).Int64())
			}
		} else if strings.HasPrefix(name, OIDIpAdEntNetMask+".") {
			ip := ipv4FromTableIndex(strings.TrimPrefix(name, OIDIpAdEntNetMask+"."))
			if ip == "" || strings.HasPrefix(ip, "127.") || ip == "0.0.0.0" {
				continue
			}
			addr, ok := addrs[ip]
			if !ok {
				addr = &relay.InterfaceAddress{IPAddress: ip, Timestamp: now}
				addrs[ip] = addr
			}
			switch v := pdu.Value.(type) {
			case string:
				addr.NetMask = v
			case []byte:
				if len(v) == 4 {
					addr.NetMask = fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])
				} else {
					addr.NetMask = string(v)
				}
			}
		}
	}

	result := make([]relay.InterfaceAddress, 0, len(addrs))
	for _, addr := range addrs {
		result = append(result, *addr)
	}
	return result, nil
}

func getOrCreateSensor(sensors map[int]*relay.HardwareSensor, index int) *relay.HardwareSensor {
	if s, exists := sensors[index]; exists {
		return s
	}
	s := &relay.HardwareSensor{}
	sensors[index] = s
	return s
}

func (s *SNMPClient) GetHAStatus(vendor ...string) ([]relay.HAStatus, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, nil
	}
	haProvider, ok := profile.(HAProvider)
	if !ok {
		return nil, nil
	}

	scalarOIDs := haProvider.HAScalarOIDs()
	if len(scalarOIDs) == 0 {
		return nil, nil
	}

	scalarResult, err := s.client.Get(scalarOIDs)
	if err != nil {
		return nil, fmt.Errorf("failed to get HA scalars: %w", err)
	}

	memberPDUs, err := s.client.WalkAll(haProvider.HAStatsBaseOID())
	if err != nil {
		// HA table may not exist on standalone units
		memberPDUs = nil
	}

	return haProvider.ParseHAStatus(scalarResult.Variables, memberPDUs), nil
}

func (s *SNMPClient) GetSecurityStats(vendor ...string) (*relay.SecurityStats, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, nil
	}
	secProvider, ok := profile.(SecurityStatsProvider)
	if !ok {
		return nil, nil
	}

	oids := secProvider.SecurityStatsOIDs()
	if len(oids) == 0 {
		return nil, nil
	}

	result, err := s.client.Get(oids)
	if err != nil {
		return nil, fmt.Errorf("failed to get security stats: %w", err)
	}

	return secProvider.ParseSecurityStats(result.Variables), nil
}

func (s *SNMPClient) GetSDWANHealth(vendor ...string) ([]relay.SDWANHealth, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, nil
	}
	sdwanProvider, ok := profile.(SDWANProvider)
	if !ok {
		return nil, nil
	}

	baseOID := sdwanProvider.SDWANHealthBaseOID()
	if baseOID == "" {
		return nil, nil
	}

	pdus, err := s.client.WalkAll(baseOID)
	if err != nil {
		return nil, fmt.Errorf("failed to walk SD-WAN health table: %w", err)
	}

	return sdwanProvider.ParseSDWANHealth(pdus), nil
}

func (s *SNMPClient) GetLicenseInfo(vendor ...string) ([]relay.LicenseInfo, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, nil
	}
	licProvider, ok := profile.(LicenseProvider)
	if !ok {
		return nil, nil
	}

	baseOID := licProvider.LicenseBaseOID()
	if baseOID == "" {
		return nil, nil
	}

	pdus, err := s.client.WalkAll(baseOID)
	if err != nil {
		return nil, fmt.Errorf("failed to walk license table: %w", err)
	}

	return licProvider.ParseLicenseInfo(pdus), nil
}

func (s *SNMPClient) GetDiskUsage(vendor ...string) ([]relay.DiskUsage, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, nil
	}
	p, ok := profile.(StorageProvider)
	if !ok {
		return nil, nil
	}
	baseOID := p.StorageBaseOID()
	if baseOID == "" {
		return nil, nil
	}
	pdus, err := s.client.WalkAll(baseOID)
	if err != nil {
		return nil, fmt.Errorf("failed to walk storage table: %w", err)
	}
	return p.ParseDiskUsage(pdus), nil
}

func (s *SNMPClient) GetLoadAverage(vendor ...string) ([]relay.LoadAverage, error) {
	v := ""
	if len(vendor) > 0 {
		v = vendor[0]
	}
	profile := s.resolveVendor(v)
	if profile == nil {
		return nil, nil
	}
	p, ok := profile.(LoadProvider)
	if !ok {
		return nil, nil
	}
	baseOID := p.LoadBaseOID()
	if baseOID == "" {
		return nil, nil
	}
	pdus, err := s.client.WalkAll(baseOID)
	if err != nil {
		return nil, fmt.Errorf("failed to walk load table: %w", err)
	}
	return p.ParseLoadAverage(pdus), nil
}
