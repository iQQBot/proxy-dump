package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type Config struct {
	ListenPort  int
	ProxyURL    string
	TargetHost  string
	DumpEnabled bool
	PcapFile    string
}

type PcapWriter struct {
	file *os.File
	mu   sync.Mutex
}

func NewPcapWriter(filename string) (*PcapWriter, error) {
	file, err := os.Create(filename)
	if err != nil {
		return nil, err
	}

	pw := &PcapWriter{file: file}
	if err := pw.writeGlobalHeader(); err != nil {
		file.Close()
		return nil, err
	}

	return pw, nil
}

func (pw *PcapWriter) writeGlobalHeader() error {
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xa1b2c3d4)   // Magic number
	binary.LittleEndian.PutUint16(header[4:6], 2)            // Major version
	binary.LittleEndian.PutUint16(header[6:8], 4)            // Minor version
	binary.LittleEndian.PutUint32(header[8:12], 0)           // Timezone offset
	binary.LittleEndian.PutUint32(header[12:16], 0)          // Timestamp accuracy
	binary.LittleEndian.PutUint32(header[16:20], 65535)      // Snapshot length
	binary.LittleEndian.PutUint32(header[20:24], 1)          // Link-layer type (Ethernet)

	_, err := pw.file.Write(header)
	return err
}

func (pw *PcapWriter) WritePacket(data []byte, srcIP, dstIP net.IP, srcPort, dstPort uint16) error {
	pw.mu.Lock()
	defer pw.mu.Unlock()

	now := time.Now()
	
	// Build Ethernet frame
	ethHeader := make([]byte, 14)
	// Destination MAC (dummy)
	copy(ethHeader[0:6], []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	// Source MAC (dummy)
	copy(ethHeader[6:12], []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	// EtherType (IPv4)
	binary.BigEndian.PutUint16(ethHeader[12:14], 0x0800)

	// Build IP header
	ipHeader := make([]byte, 20)
	ipHeader[0] = 0x45                                           // Version 4, Header length 5
	ipHeader[1] = 0x00                                           // DSCP/ECN
	totalLen := 20 + 20 + len(data)                              // IP + TCP + Data
	binary.BigEndian.PutUint16(ipHeader[2:4], uint16(totalLen)) // Total length
	binary.BigEndian.PutUint16(ipHeader[4:6], 0)                // Identification
	binary.BigEndian.PutUint16(ipHeader[6:8], 0x4000)           // Flags + Fragment offset
	ipHeader[8] = 64                                             // TTL
	ipHeader[9] = 6                                              // Protocol (TCP)
	binary.BigEndian.PutUint16(ipHeader[10:12], 0)              // Checksum (0 for now)
	copy(ipHeader[12:16], srcIP.To4())                           // Source IP
	copy(ipHeader[16:20], dstIP.To4())                           // Destination IP

	// Calculate IP checksum
	ipHeader[10] = 0
	ipHeader[11] = 0
	checksum := calculateChecksum(ipHeader)
	binary.BigEndian.PutUint16(ipHeader[10:12], checksum)

	// Build TCP header
	tcpHeader := make([]byte, 20)
	binary.BigEndian.PutUint16(tcpHeader[0:2], srcPort)         // Source port
	binary.BigEndian.PutUint16(tcpHeader[2:4], dstPort)         // Destination port
	binary.BigEndian.PutUint32(tcpHeader[4:8], 0)               // Sequence number
	binary.BigEndian.PutUint32(tcpHeader[8:12], 0)              // Acknowledgment number
	tcpHeader[12] = 0x50                                         // Data offset (5 * 4 bytes)
	tcpHeader[13] = 0x18                                         // Flags (PSH, ACK)
	binary.BigEndian.PutUint16(tcpHeader[14:16], 65535)         // Window size
	binary.BigEndian.PutUint16(tcpHeader[16:18], 0)             // Checksum
	binary.BigEndian.PutUint16(tcpHeader[18:20], 0)             // Urgent pointer

	// Combine all parts
	packet := append(ethHeader, ipHeader...)
	packet = append(packet, tcpHeader...)
	packet = append(packet, data...)

	// Write pcap packet header
	packetHeader := make([]byte, 16)
	binary.LittleEndian.PutUint32(packetHeader[0:4], uint32(now.Unix()))           // Timestamp seconds
	binary.LittleEndian.PutUint32(packetHeader[4:8], uint32(now.Nanosecond()/1000)) // Timestamp microseconds
	binary.LittleEndian.PutUint32(packetHeader[8:12], uint32(len(packet)))         // Captured length
	binary.LittleEndian.PutUint32(packetHeader[12:16], uint32(len(packet)))        // Original length

	if _, err := pw.file.Write(packetHeader); err != nil {
		return err
	}
	if _, err := pw.file.Write(packet); err != nil {
		return err
	}

	return nil
}

func calculateChecksum(data []byte) uint16 {
	sum := uint32(0)
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (pw *PcapWriter) Close() error {
	return pw.file.Close()
}

// TLS constants
const (
	TLSContentTypeHandshake = 0x16
	TLSHandshakeClientHello = 0x01
	TLSHandshakeServerHello = 0x02
	TLSHandshakeCertificate = 0x0b
)

// TLS cipher suites map
var tlsCipherSuites = map[uint16]string{
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256",
	0x1305: "TLS_AES_128_CCM_8_SHA256",
	0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x003d: "TLS_RSA_WITH_AES_256_CBC_SHA256",
	0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0xc007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
	0xc009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	0xc00a: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	0xc011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xc023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
	0xc024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
	0xc027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	0xc028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
	0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xccaa: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}

// TLS extension types
var tlsExtensions = map[uint16]string{
	0:     "server_name",
	1:     "max_fragment_length",
	5:     "status_request",
	10:    "supported_groups",
	11:    "ec_point_formats",
	13:    "signature_algorithms",
	16:    "application_layer_protocol_negotiation",
	18:    "signed_certificate_timestamp",
	21:    "padding",
	23:    "extended_master_secret",
	27:    "compress_certificate",
	28:    "record_size_limit",
	35:    "session_ticket",
	41:    "pre_shared_key",
	42:    "early_data",
	43:    "supported_versions",
	44:    "cookie",
	45:    "psk_key_exchange_modes",
	47:    "certificate_authorities",
	48:    "oid_filters",
	49:    "post_handshake_auth",
	50:    "signature_algorithms_cert",
	51:    "key_share",
	65281: "renegotiation_info",
}

// TLS supported groups
var tlsSupportedGroups = map[uint16]string{
	23: "secp256r1",
	24: "secp384r1",
	25: "secp521r1",
	29: "x25519",
	30: "x448",
	256: "ffdhe2048",
	257: "ffdhe3072",
	258: "ffdhe4096",
	259: "ffdhe6144",
	260: "ffdhe8192",
}

// TLS signature algorithms
var tlsSignatureAlgorithms = map[uint16]string{
	0x0201: "rsa_pkcs1_sha1",
	0x0203: "ecdsa_sha1",
	0x0401: "rsa_pkcs1_sha256",
	0x0403: "ecdsa_secp256r1_sha256",
	0x0501: "rsa_pkcs1_sha384",
	0x0503: "ecdsa_secp384r1_sha384",
	0x0601: "rsa_pkcs1_sha512",
	0x0603: "ecdsa_secp521r1_sha512",
	0x0804: "rsa_pss_rsae_sha256",
	0x0805: "rsa_pss_rsae_sha384",
	0x0806: "rsa_pss_rsae_sha512",
	0x0807: "ed25519",
	0x0808: "ed448",
	0x0809: "rsa_pss_pss_sha256",
	0x080a: "rsa_pss_pss_sha384",
	0x080b: "rsa_pss_pss_sha512",
}

// TLS versions
var tlsVersions = map[uint16]string{
	0x0301: "TLS 1.0",
	0x0302: "TLS 1.1",
	0x0303: "TLS 1.2",
	0x0304: "TLS 1.3",
}

type ExtensionDetail struct {
	Type uint16
	Name string
	Data string
}

type CertificateInfo struct {
	// Parse status
	ParseError string
	RawDER     []byte
	
	// Subject fields
	Subject       string
	CommonName    string
	Organization  []string
	Country       []string
	Province      []string
	Locality      []string
	
	// Issuer fields
	Issuer              string
	IssuerCommonName    string
	IssuerOrganization  []string
	
	// Validity
	NotBefore string
	NotAfter  string
	
	// Key information
	PublicKeyAlgorithm string
	PublicKeySize      int
	SignatureAlgorithm string
	
	// Identifiers
	SerialNumber string
	Version      int
	
	// Extensions
	SANs                []string
	KeyUsage            []string
	ExtKeyUsage         []string
	IsCA                bool
	BasicConstraints    string
	
	// Other
	PEM string
}

type TLSInfo struct {
	IsClientHello      bool
	IsServerHello      bool
	IsCertificate      bool
	RecordVersion      string
	RecordLength       uint16
	HandshakeType      string
	HandshakeLength    uint32
	HandshakeVersion   string
	Random             []byte
	SessionID          []byte
	CipherSuites       []string
	CompressionMethods []byte
	Extensions         []ExtensionDetail
	Certificates       []CertificateInfo
}

func parseAllTLSRecords(data []byte) {
	pos := 0
	recordNum := 0
	
	for pos < len(data) {
		// Need at least 5 bytes for TLS record header
		if pos+5 > len(data) {
			break
		}
		
		// Check if this looks like a TLS record
		contentType := data[pos]
		if contentType != TLSContentTypeHandshake {
			// Not a handshake record, skip
			break
		}
		
		recordLength := binary.BigEndian.Uint16(data[pos+3 : pos+5])
		recordEnd := pos + 5 + int(recordLength)
		
		if recordEnd > len(data) {
			// Incomplete record
			log.Printf("Incomplete TLS record at pos %d: need %d bytes, have %d", pos, recordEnd, len(data))
			break
		}
		
		// Parse this TLS record
		recordData := data[pos:recordEnd]
		log.Printf("Parsing TLS record #%d at pos %d, length %d bytes", recordNum+1, pos, recordEnd-pos)
		tlsInfo := parseTLSRecord(recordData)
		if tlsInfo != nil {
			printTLSInfo(tlsInfo)
			recordNum++
		}
		
		// Move to next record
		pos = recordEnd
		log.Printf("Moving to next record at pos %d (total data length: %d)", pos, len(data))
	}
	
	if recordNum > 0 {
		log.Printf("Parsed %d TLS record(s)", recordNum)
	}
}

func parseTLSRecord(data []byte) *TLSInfo {
	if len(data) < 6 {
		return nil
	}

	// Layer 1: TLS Record Layer
	// Check if it's a TLS handshake record
	if data[0] != TLSContentTypeHandshake {
		return nil
	}

	// TLS version in record header (record layer version)
	recordVersion := binary.BigEndian.Uint16(data[1:3])
	recordLength := binary.BigEndian.Uint16(data[3:5])

	if len(data) < int(5+recordLength) {
		return nil
	}

	info := &TLSInfo{}
	
	// Set record layer information
	if name, ok := tlsVersions[recordVersion]; ok {
		info.RecordVersion = fmt.Sprintf("%s (0x%04x)", name, recordVersion)
	} else {
		info.RecordVersion = fmt.Sprintf("0x%04x", recordVersion)
	}
	info.RecordLength = recordLength

	// Layer 2: Handshake Protocol Layer
	if len(data) < 9 {
		return nil
	}
	
	handshakeType := data[5]
	handshakeLength := uint32(data[6])<<16 | uint32(data[7])<<8 | uint32(data[8])
	
	// Set handshake type
	switch handshakeType {
	case TLSHandshakeClientHello:
		info.IsClientHello = true
		info.HandshakeType = "Client Hello (0x01)"
	case TLSHandshakeServerHello:
		info.IsServerHello = true
		info.HandshakeType = "Server Hello (0x02)"
	case TLSHandshakeCertificate:
		info.IsCertificate = true
		info.HandshakeType = "Certificate (0x0b)"
	default:
		// Unknown handshake type, skip
		log.Printf("Unknown handshake type: 0x%02x", handshakeType)
		return nil
	}
	info.HandshakeLength = handshakeLength

	// Layer 3: ClientHello/ServerHello/Certificate Message
	switch handshakeType {
	case TLSHandshakeClientHello:
		parseClientHello(data[5:], info)
	case TLSHandshakeServerHello:
		parseServerHello(data[5:], info)
	case TLSHandshakeCertificate:
		parseCertificateMessage(data[5:], info)
	}

	return info
}

func getPublicKeySize(cert *x509.Certificate) int {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return pub.N.BitLen()
	case *ecdsa.PublicKey:
		return pub.Curve.Params().BitSize
	case *ed25519.PublicKey:
		return 256
	default:
		return 0
	}
}

func parseKeyUsage(usage x509.KeyUsage) []string {
	var usages []string
	
	if usage&x509.KeyUsageDigitalSignature != 0 {
		usages = append(usages, "Digital Signature")
	}
	if usage&x509.KeyUsageContentCommitment != 0 {
		usages = append(usages, "Content Commitment")
	}
	if usage&x509.KeyUsageKeyEncipherment != 0 {
		usages = append(usages, "Key Encipherment")
	}
	if usage&x509.KeyUsageDataEncipherment != 0 {
		usages = append(usages, "Data Encipherment")
	}
	if usage&x509.KeyUsageKeyAgreement != 0 {
		usages = append(usages, "Key Agreement")
	}
	if usage&x509.KeyUsageCertSign != 0 {
		usages = append(usages, "Certificate Sign")
	}
	if usage&x509.KeyUsageCRLSign != 0 {
		usages = append(usages, "CRL Sign")
	}
	if usage&x509.KeyUsageEncipherOnly != 0 {
		usages = append(usages, "Encipher Only")
	}
	if usage&x509.KeyUsageDecipherOnly != 0 {
		usages = append(usages, "Decipher Only")
	}
	
	return usages
}

func parseExtKeyUsage(extUsage []x509.ExtKeyUsage) []string {
	var usages []string
	
	for _, usage := range extUsage {
		switch usage {
		case x509.ExtKeyUsageAny:
			usages = append(usages, "Any")
		case x509.ExtKeyUsageServerAuth:
			usages = append(usages, "TLS Web Server Authentication")
		case x509.ExtKeyUsageClientAuth:
			usages = append(usages, "TLS Web Client Authentication")
		case x509.ExtKeyUsageCodeSigning:
			usages = append(usages, "Code Signing")
		case x509.ExtKeyUsageEmailProtection:
			usages = append(usages, "Email Protection")
		case x509.ExtKeyUsageIPSECEndSystem:
			usages = append(usages, "IPSec End System")
		case x509.ExtKeyUsageIPSECTunnel:
			usages = append(usages, "IPSec Tunnel")
		case x509.ExtKeyUsageIPSECUser:
			usages = append(usages, "IPSec User")
		case x509.ExtKeyUsageTimeStamping:
			usages = append(usages, "Time Stamping")
		case x509.ExtKeyUsageOCSPSigning:
			usages = append(usages, "OCSP Signing")
		case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
			usages = append(usages, "Microsoft Server Gated Crypto")
		case x509.ExtKeyUsageNetscapeServerGatedCrypto:
			usages = append(usages, "Netscape Server Gated Crypto")
		case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
			usages = append(usages, "Microsoft Commercial Code Signing")
		case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
			usages = append(usages, "Microsoft Kernel Code Signing")
		}
	}
	
	return usages
}

func parseCertificateMessage(data []byte, info *TLSInfo) {
	info.IsCertificate = true
	info.HandshakeType = "Certificate (0x0b)"
	
	if len(data) < 7 {
		return
	}

	// Skip handshake type (1) + length (3)
	pos := 4

	// Certificates length (3 bytes)
	certsLength := uint32(data[pos])<<16 | uint32(data[pos+1])<<8 | uint32(data[pos+2])
	pos += 3

	log.Printf("Parsing certificate message, certificates length: %d bytes", certsLength)

	// Parse each certificate in the chain
	certNum := 1
	for pos < len(data)-3 && pos < int(4+3+certsLength) {
		// Certificate length (3 bytes)
		certLength := uint32(data[pos])<<16 | uint32(data[pos+1])<<8 | uint32(data[pos+2])
		pos += 3

		if pos+int(certLength) > len(data) {
			log.Printf("Certificate %d: Invalid length %d", certNum, certLength)
			break
		}

		certData := data[pos : pos+int(certLength)]
		pos += int(certLength)

		// Parse X.509 certificate
		cert, err := x509.ParseCertificate(certData)
		if err != nil {
			log.Printf("Certificate %d: Failed to parse: %v", certNum, err)
			
			// Create certificate info with error and raw DER
			certInfo := CertificateInfo{
				ParseError: err.Error(),
				RawDER:     certData,
			}
			
			// Try to create PEM anyway
			pemBlock := &pem.Block{
				Type:  "CERTIFICATE",
				Bytes: certData,
			}
			certInfo.PEM = string(pem.EncodeToMemory(pemBlock))
			
			info.Certificates = append(info.Certificates, certInfo)
			certNum++
			continue
		}

		// Extract certificate information
		certInfo := CertificateInfo{
			// Subject
			Subject:      cert.Subject.String(),
			CommonName:   cert.Subject.CommonName,
			Organization: cert.Subject.Organization,
			Country:      cert.Subject.Country,
			Province:     cert.Subject.Province,
			Locality:     cert.Subject.Locality,
			
			// Issuer
			Issuer:             cert.Issuer.String(),
			IssuerCommonName:   cert.Issuer.CommonName,
			IssuerOrganization: cert.Issuer.Organization,
			
			// Validity
			NotBefore: cert.NotBefore.Format("2006-01-02 15:04:05 MST"),
			NotAfter:  cert.NotAfter.Format("2006-01-02 15:04:05 MST"),
			
			// Key information
			PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(),
			SignatureAlgorithm: cert.SignatureAlgorithm.String(),
			
			// Identifiers
			SerialNumber: cert.SerialNumber.String(),
			Version:      cert.Version,
			
			// Extensions
			SANs: cert.DNSNames,
			IsCA: cert.IsCA,
		}

		// Get public key size
		certInfo.PublicKeySize = getPublicKeySize(cert)

		// Parse Key Usage
		certInfo.KeyUsage = parseKeyUsage(cert.KeyUsage)

		// Parse Extended Key Usage
		certInfo.ExtKeyUsage = parseExtKeyUsage(cert.ExtKeyUsage)

		// Basic Constraints
		if cert.IsCA {
			if cert.MaxPathLen > 0 {
				certInfo.BasicConstraints = fmt.Sprintf("CA:TRUE, pathlen:%d", cert.MaxPathLen)
			} else if cert.MaxPathLenZero {
				certInfo.BasicConstraints = "CA:TRUE, pathlen:0"
			} else {
				certInfo.BasicConstraints = "CA:TRUE"
			}
		} else {
			certInfo.BasicConstraints = "CA:FALSE"
		}

		// Convert to PEM format
		pemBlock := &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: certData,
		}
		certInfo.PEM = string(pem.EncodeToMemory(pemBlock))

		info.Certificates = append(info.Certificates, certInfo)
		log.Printf("Certificate %d: Parsed successfully (Subject: %s)", certNum, cert.Subject.CommonName)
		certNum++
	}
}

func parseClientHello(data []byte, info *TLSInfo) {
	if len(data) < 38 {
		return
	}

	// Skip handshake type (1) + length (3)
	pos := 4

	// Client version (handshake version)
	clientVersion := binary.BigEndian.Uint16(data[pos : pos+2])
	if name, ok := tlsVersions[clientVersion]; ok {
		info.HandshakeVersion = fmt.Sprintf("%s (0x%04x)", name, clientVersion)
	} else {
		info.HandshakeVersion = fmt.Sprintf("0x%04x", clientVersion)
	}
	pos += 2

	// Random (32 bytes)
	info.Random = make([]byte, 32)
	copy(info.Random, data[pos:pos+32])
	pos += 32

	// Session ID
	if pos >= len(data) {
		return
	}
	sessionIDLen := int(data[pos])
	pos++
	if sessionIDLen > 0 && pos+sessionIDLen <= len(data) {
		info.SessionID = make([]byte, sessionIDLen)
		copy(info.SessionID, data[pos:pos+sessionIDLen])
	}
	pos += sessionIDLen

	// Cipher suites
	if pos+2 > len(data) {
		return
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2

	if pos+cipherSuitesLen > len(data) {
		return
	}

	for i := 0; i < cipherSuitesLen; i += 2 {
		if pos+i+2 <= len(data) {
			cipherSuite := binary.BigEndian.Uint16(data[pos+i : pos+i+2])
			if name, ok := tlsCipherSuites[cipherSuite]; ok {
				info.CipherSuites = append(info.CipherSuites, fmt.Sprintf("%s (0x%04x)", name, cipherSuite))
			} else {
				info.CipherSuites = append(info.CipherSuites, fmt.Sprintf("Unknown (0x%04x)", cipherSuite))
			}
		}
	}
	pos += cipherSuitesLen

	// Compression methods
	if pos >= len(data) {
		return
	}
	compressionLen := int(data[pos])
	pos++
	if compressionLen > 0 && pos+compressionLen <= len(data) {
		info.CompressionMethods = make([]byte, compressionLen)
		copy(info.CompressionMethods, data[pos:pos+compressionLen])
	}
	pos += compressionLen

	// Extensions
	if pos+2 > len(data) {
		return
	}
	extensionsLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2

	if pos+extensionsLen <= len(data) {
		parseExtensions(data[pos:pos+extensionsLen], info)
	}
}

func parseServerHello(data []byte, info *TLSInfo) {
	if len(data) < 38 {
		return
	}

	// Skip handshake type (1) + length (3)
	pos := 4

	// Server version (handshake version)
	serverVersion := binary.BigEndian.Uint16(data[pos : pos+2])
	if name, ok := tlsVersions[serverVersion]; ok {
		info.HandshakeVersion = fmt.Sprintf("%s (0x%04x)", name, serverVersion)
	} else {
		info.HandshakeVersion = fmt.Sprintf("0x%04x", serverVersion)
	}
	pos += 2

	// Random (32 bytes)
	info.Random = make([]byte, 32)
	copy(info.Random, data[pos:pos+32])
	pos += 32

	// Session ID
	if pos >= len(data) {
		return
	}
	sessionIDLen := int(data[pos])
	pos++
	if sessionIDLen > 0 && pos+sessionIDLen <= len(data) {
		info.SessionID = make([]byte, sessionIDLen)
		copy(info.SessionID, data[pos:pos+sessionIDLen])
	}
	pos += sessionIDLen

	// Cipher suite (single)
	if pos+2 > len(data) {
		return
	}
	cipherSuite := binary.BigEndian.Uint16(data[pos : pos+2])
	if name, ok := tlsCipherSuites[cipherSuite]; ok {
		info.CipherSuites = append(info.CipherSuites, fmt.Sprintf("%s (0x%04x)", name, cipherSuite))
	} else {
		info.CipherSuites = append(info.CipherSuites, fmt.Sprintf("Unknown (0x%04x)", cipherSuite))
	}
	pos += 2

	// Compression method
	if pos >= len(data) {
		return
	}
	compressionMethod := data[pos]
	info.CompressionMethods = []byte{compressionMethod}
	pos++

	// Extensions
	if pos+2 > len(data) {
		return
	}
	extensionsLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2

	if pos+extensionsLen <= len(data) {
		parseExtensions(data[pos:pos+extensionsLen], info)
	}
}

func parseExtensions(data []byte, info *TLSInfo) {
	pos := 0
	for pos+4 <= len(data) {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4

		if pos+extLen > len(data) {
			break
		}

		extData := data[pos : pos+extLen]

		var extName string
		if name, ok := tlsExtensions[extType]; ok {
			extName = name
		} else {
			extName = fmt.Sprintf("unknown_0x%04x", extType)
		}

		detail := ExtensionDetail{
			Type: extType,
			Name: extName,
			Data: parseExtensionData(extType, extData),
		}

		info.Extensions = append(info.Extensions, detail)
		pos += extLen
	}
}

func parseExtensionData(extType uint16, data []byte) string {
	switch extType {
	case 0: // server_name (SNI)
		if len(data) >= 5 {
			listLen := int(binary.BigEndian.Uint16(data[0:2]))
			if listLen+2 <= len(data) && data[2] == 0 {
				nameLen := int(binary.BigEndian.Uint16(data[3:5]))
				if 5+nameLen <= len(data) {
					return fmt.Sprintf("Server Name: %s", string(data[5:5+nameLen]))
				}
			}
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 1: // max_fragment_length
		if len(data) == 1 {
			sizes := map[byte]string{1: "512", 2: "1024", 3: "2048", 4: "4096"}
			if size, ok := sizes[data[0]]; ok {
				return fmt.Sprintf("Max Fragment Length: %s bytes", size)
			}
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 5: // status_request (OCSP)
		if len(data) >= 1 {
			if data[0] == 1 {
				return "OCSP Stapling Request"
			}
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 10: // supported_groups
		if len(data) >= 2 {
			groupsLen := int(binary.BigEndian.Uint16(data[0:2]))
			var groups []string
			for i := 2; i < 2+groupsLen && i+2 <= len(data); i += 2 {
				groupID := binary.BigEndian.Uint16(data[i : i+2])
				if name, ok := tlsSupportedGroups[groupID]; ok {
					groups = append(groups, fmt.Sprintf("%s (0x%04x)", name, groupID))
				} else {
					groups = append(groups, fmt.Sprintf("0x%04x", groupID))
				}
			}
			return fmt.Sprintf("Groups (%d): %s", len(groups), strings.Join(groups, ", "))
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 11: // ec_point_formats
		if len(data) >= 1 {
			formatLen := int(data[0])
			var formats []string
			for i := 1; i < 1+formatLen && i < len(data); i++ {
				switch data[i] {
				case 0:
					formats = append(formats, "uncompressed")
				case 1:
					formats = append(formats, "ansiX962_compressed_prime")
				case 2:
					formats = append(formats, "ansiX962_compressed_char2")
				default:
					formats = append(formats, fmt.Sprintf("0x%02x", data[i]))
				}
			}
			return fmt.Sprintf("Formats: %s", strings.Join(formats, ", "))
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 13: // signature_algorithms
		if len(data) >= 2 {
			algLen := int(binary.BigEndian.Uint16(data[0:2]))
			var algs []string
			for i := 2; i < 2+algLen && i+2 <= len(data); i += 2 {
				algID := binary.BigEndian.Uint16(data[i : i+2])
				if name, ok := tlsSignatureAlgorithms[algID]; ok {
					algs = append(algs, fmt.Sprintf("%s (0x%04x)", name, algID))
				} else {
					algs = append(algs, fmt.Sprintf("0x%04x", algID))
				}
			}
			return fmt.Sprintf("Algorithms (%d): %s", len(algs), strings.Join(algs, ", "))
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 16: // application_layer_protocol_negotiation (ALPN)
		if len(data) >= 2 {
			alpnLen := int(binary.BigEndian.Uint16(data[0:2]))
			var protocols []string
			alpnPos := 2
			for alpnPos < 2+alpnLen && alpnPos < len(data) {
				protoLen := int(data[alpnPos])
				alpnPos++
				if alpnPos+protoLen <= len(data) {
					protocols = append(protocols, string(data[alpnPos:alpnPos+protoLen]))
					alpnPos += protoLen
				} else {
					break
				}
			}
			return fmt.Sprintf("Protocols: %s", strings.Join(protocols, ", "))
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 18: // signed_certificate_timestamp
		return fmt.Sprintf("SCT Request (Length: %d bytes)", len(data))

	case 21: // padding
		return fmt.Sprintf("Padding: %d bytes", len(data))

	case 23: // extended_master_secret
		return "Extended Master Secret"

	case 27: // compress_certificate
		if len(data) >= 1 {
			algLen := int(data[0])
			var algs []string
			for i := 1; i < 1+algLen*2 && i+2 <= len(data); i += 2 {
				algID := binary.BigEndian.Uint16(data[i : i+2])
				switch algID {
				case 1:
					algs = append(algs, "zlib")
				case 2:
					algs = append(algs, "brotli")
				case 3:
					algs = append(algs, "zstd")
				default:
					algs = append(algs, fmt.Sprintf("0x%04x", algID))
				}
			}
			return fmt.Sprintf("Algorithms: %s", strings.Join(algs, ", "))
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 35: // session_ticket
		if len(data) == 0 {
			return "Empty (requesting new ticket)"
		}
		return fmt.Sprintf("Ticket Length: %d bytes", len(data))

	case 43: // supported_versions
		if len(data) >= 1 {
			versionsLen := int(data[0])
			var versions []string
			for i := 1; i < 1+versionsLen && i+2 <= len(data); i += 2 {
				versionID := binary.BigEndian.Uint16(data[i : i+2])
				if name, ok := tlsVersions[versionID]; ok {
					versions = append(versions, fmt.Sprintf("%s (0x%04x)", name, versionID))
				} else {
					versions = append(versions, fmt.Sprintf("0x%04x", versionID))
				}
			}
			return fmt.Sprintf("Versions: %s", strings.Join(versions, ", "))
		} else if len(data) == 2 {
			// ServerHello format (single version)
			versionID := binary.BigEndian.Uint16(data[0:2])
			if name, ok := tlsVersions[versionID]; ok {
				return fmt.Sprintf("Version: %s (0x%04x)", name, versionID)
			}
			return fmt.Sprintf("Version: 0x%04x", versionID)
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 45: // psk_key_exchange_modes
		if len(data) >= 1 {
			modesLen := int(data[0])
			var modes []string
			for i := 1; i < 1+modesLen && i < len(data); i++ {
				switch data[i] {
				case 0:
					modes = append(modes, "psk_ke")
				case 1:
					modes = append(modes, "psk_dhe_ke")
				default:
					modes = append(modes, fmt.Sprintf("0x%02x", data[i]))
				}
			}
			return fmt.Sprintf("Modes: %s", strings.Join(modes, ", "))
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 50: // signature_algorithms_cert
		if len(data) >= 2 {
			algLen := int(binary.BigEndian.Uint16(data[0:2]))
			var algs []string
			for i := 2; i < 2+algLen && i+2 <= len(data); i += 2 {
				algID := binary.BigEndian.Uint16(data[i : i+2])
				if name, ok := tlsSignatureAlgorithms[algID]; ok {
					algs = append(algs, fmt.Sprintf("%s (0x%04x)", name, algID))
				} else {
					algs = append(algs, fmt.Sprintf("0x%04x", algID))
				}
			}
			return fmt.Sprintf("Algorithms (%d): %s", len(algs), strings.Join(algs, ", "))
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 51: // key_share
		if len(data) >= 2 {
			// ClientHello format
			if data[0] != 0 || int(binary.BigEndian.Uint16(data[0:2])) < len(data) {
				sharesLen := int(binary.BigEndian.Uint16(data[0:2]))
				var shares []string
				pos := 2
				for pos+4 <= len(data) && pos < 2+sharesLen {
					groupID := binary.BigEndian.Uint16(data[pos : pos+2])
					keyLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
					groupName := fmt.Sprintf("0x%04x", groupID)
					if name, ok := tlsSupportedGroups[groupID]; ok {
						groupName = name
					}
					shares = append(shares, fmt.Sprintf("%s (%d bytes)", groupName, keyLen))
					pos += 4 + keyLen
				}
				return fmt.Sprintf("Key Shares: %s", strings.Join(shares, ", "))
			}
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	case 65281: // renegotiation_info
		if len(data) == 1 && data[0] == 0 {
			return "Secure Renegotiation"
		}
		return fmt.Sprintf("Length: %d bytes", len(data))

	default:
		if len(data) == 0 {
			return "Empty"
		}
		if len(data) <= 32 {
			return fmt.Sprintf("Data: %s", hex.EncodeToString(data))
		}
		return fmt.Sprintf("Length: %d bytes, Data: %s...", len(data), hex.EncodeToString(data[:32]))
	}
}

func printTLSInfo(info *TLSInfo) {
	if info.IsClientHello {
		fmt.Println("\n  ╔═══════════════════════════════════════════════════════════════")
		fmt.Println("  ║ TLS Client Hello")
		fmt.Println("  ╠═══════════════════════════════════════════════════════════════")
		fmt.Println("  ║ Layer 1: TLS Record")
		fmt.Printf("  ║   Content Type: Handshake (0x16)\n")
		fmt.Printf("  ║   Version: %s\n", info.RecordVersion)
		fmt.Printf("  ║   Length: %d bytes\n", info.RecordLength)
		fmt.Println("  ║")
		fmt.Println("  ║ Layer 2: Handshake Protocol")
		fmt.Printf("  ║   Type: %s\n", info.HandshakeType)
		fmt.Printf("  ║   Length: %d bytes\n", info.HandshakeLength)
		fmt.Println("  ║")
		fmt.Println("  ║ Layer 3: ClientHello Message")
		fmt.Printf("  ║   Version: %s\n", info.HandshakeVersion)
		fmt.Printf("  ║   Random: %s\n", hex.EncodeToString(info.Random))
		
		// Session ID
		if len(info.SessionID) > 0 {
			fmt.Printf("  ║   Session ID: %s\n", hex.EncodeToString(info.SessionID))
		} else {
			fmt.Println("  ║   Session ID: (empty)")
		}
		
		// Cipher Suites
		if len(info.CipherSuites) > 0 {
			fmt.Printf("  ║   Cipher Suites (%d suites):\n", len(info.CipherSuites))
			for _, cs := range info.CipherSuites {
				fmt.Printf("  ║     • %s\n", cs)
			}
		}
		
		// Compression Methods
		if len(info.CompressionMethods) > 0 {
			fmt.Printf("  ║   Compression Methods: ")
			for i, cm := range info.CompressionMethods {
				if i > 0 {
					fmt.Print(", ")
				}
				if cm == 0 {
					fmt.Print("null")
				} else {
					fmt.Printf("0x%02x", cm)
				}
			}
			fmt.Println()
		}
		
		// Extensions
		if len(info.Extensions) > 0 {
			fmt.Printf("  ║   Extensions (%d extensions):\n", len(info.Extensions))
			for _, ext := range info.Extensions {
				fmt.Printf("  ║     ┌─ %s (0x%04x)\n", ext.Name, ext.Type)
				fmt.Printf("  ║     └─ %s\n", ext.Data)
			}
		}
		
		fmt.Println("  ╚═══════════════════════════════════════════════════════════════")
		
	} else if info.IsServerHello {
		fmt.Println("\n  ╔═══════════════════════════════════════════════════════════════")
		fmt.Println("  ║ TLS Server Hello")
		fmt.Println("  ╠═══════════════════════════════════════════════════════════════")
		fmt.Println("  ║ Layer 1: TLS Record")
		fmt.Printf("  ║   Content Type: Handshake (0x16)\n")
		fmt.Printf("  ║   Version: %s\n", info.RecordVersion)
		fmt.Printf("  ║   Length: %d bytes\n", info.RecordLength)
		fmt.Println("  ║")
		fmt.Println("  ║ Layer 2: Handshake Protocol")
		fmt.Printf("  ║   Type: %s\n", info.HandshakeType)
		fmt.Printf("  ║   Length: %d bytes\n", info.HandshakeLength)
		fmt.Println("  ║")
		fmt.Println("  ║ Layer 3: ServerHello Message")
		fmt.Printf("  ║   Version: %s\n", info.HandshakeVersion)
		fmt.Printf("  ║   Random: %s\n", hex.EncodeToString(info.Random))
		
		// Session ID
		if len(info.SessionID) > 0 {
			fmt.Printf("  ║   Session ID: %s\n", hex.EncodeToString(info.SessionID))
		} else {
			fmt.Println("  ║   Session ID: (empty)")
		}
		
		// Cipher Suite
		if len(info.CipherSuites) > 0 {
			fmt.Printf("  ║   Selected Cipher Suite: %s\n", info.CipherSuites[0])
		}
		
		// Compression Method
		if len(info.CompressionMethods) > 0 {
			fmt.Printf("  ║   Compression Method: ")
			if info.CompressionMethods[0] == 0 {
				fmt.Println("null")
			} else {
				fmt.Printf("0x%02x\n", info.CompressionMethods[0])
			}
		}
		
		// Extensions
		if len(info.Extensions) > 0 {
			fmt.Printf("  ║   Extensions (%d extensions):\n", len(info.Extensions))
			for _, ext := range info.Extensions {
				fmt.Printf("  ║     ┌─ %s (0x%04x)\n", ext.Name, ext.Type)
				fmt.Printf("  ║     └─ %s\n", ext.Data)
			}
		}
		
		fmt.Println("  ╚═══════════════════════════════════════════════════════════════")
		
	} else if info.IsCertificate {
		fmt.Println("\n  ╔═══════════════════════════════════════════════════════════════")
		fmt.Println("  ║ TLS Certificate")
		fmt.Println("  ╠═══════════════════════════════════════════════════════════════")
		fmt.Println("  ║ Layer 1: TLS Record")
		fmt.Printf("  ║   Content Type: Handshake (0x16)\n")
		fmt.Printf("  ║   Version: %s\n", info.RecordVersion)
		fmt.Printf("  ║   Length: %d bytes\n", info.RecordLength)
		fmt.Println("  ║")
		fmt.Println("  ║ Layer 2: Handshake Protocol")
		fmt.Printf("  ║   Type: %s\n", info.HandshakeType)
		fmt.Printf("  ║   Length: %d bytes\n", info.HandshakeLength)
		fmt.Println("  ║")
		fmt.Println("  ║ Layer 3: Certificate Message")
		fmt.Printf("  ║   Certificate Chain (%d certificates):\n", len(info.Certificates))
		
		for i, cert := range info.Certificates {
			fmt.Printf("  ║\n")
			fmt.Printf("  ║   ╔═══════════════════════════════════════════════════════════\n")
			fmt.Printf("  ║   ║ Certificate #%d\n", i+1)
			fmt.Printf("  ║   ╠═══════════════════════════════════════════════════════════\n")
			
			// Check if parsing failed
			if cert.ParseError != "" {
				fmt.Printf("  ║   ║ ❌ Parse Error: %s\n", cert.ParseError)
				fmt.Printf("  ║   ║\n")
				fmt.Printf("  ║   ║ Raw DER Data (%d bytes):\n", len(cert.RawDER))
				
				// Display hex dump of DER data
				derHex := hex.Dump(cert.RawDER)
				for _, line := range strings.Split(derHex, "\n") {
					if line != "" {
						fmt.Printf("  ║   ║   %s\n", line)
					}
				}
				
				fmt.Printf("  ║   ║\n")
				fmt.Printf("  ║   ║ PEM Format (may be invalid):\n")
				pemLines := strings.Split(strings.TrimSpace(cert.PEM), "\n")
				for _, line := range pemLines {
					fmt.Printf("  ║   ║ %s\n", line)
				}
				fmt.Printf("  ║   ╚═══════════════════════════════════════════════════════════\n")
				continue
			}
			
			// Version and Serial Number
			fmt.Printf("  ║   ║ Version: %d\n", cert.Version)
			fmt.Printf("  ║   ║ Serial Number: %s\n", cert.SerialNumber)
			fmt.Printf("  ║   ║\n")
			
			// Subject
			fmt.Printf("  ║   ║ Subject:\n")
			fmt.Printf("  ║   ║   Common Name (CN): %s\n", cert.CommonName)
			if len(cert.Organization) > 0 {
				fmt.Printf("  ║   ║   Organization (O): %s\n", strings.Join(cert.Organization, ", "))
			}
			if len(cert.Country) > 0 {
				fmt.Printf("  ║   ║   Country (C): %s\n", strings.Join(cert.Country, ", "))
			}
			if len(cert.Province) > 0 {
				fmt.Printf("  ║   ║   Province (ST): %s\n", strings.Join(cert.Province, ", "))
			}
			if len(cert.Locality) > 0 {
				fmt.Printf("  ║   ║   Locality (L): %s\n", strings.Join(cert.Locality, ", "))
			}
			fmt.Printf("  ║   ║\n")
			
			// Issuer
			fmt.Printf("  ║   ║ Issuer:\n")
			fmt.Printf("  ║   ║   Common Name (CN): %s\n", cert.IssuerCommonName)
			if len(cert.IssuerOrganization) > 0 {
				fmt.Printf("  ║   ║   Organization (O): %s\n", strings.Join(cert.IssuerOrganization, ", "))
			}
			fmt.Printf("  ║   ║\n")
			
			// Validity
			fmt.Printf("  ║   ║ Validity:\n")
			fmt.Printf("  ║   ║   Not Before: %s\n", cert.NotBefore)
			fmt.Printf("  ║   ║   Not After:  %s\n", cert.NotAfter)
			fmt.Printf("  ║   ║\n")
			
			// Public Key
			fmt.Printf("  ║   ║ Public Key:\n")
			fmt.Printf("  ║   ║   Algorithm: %s\n", cert.PublicKeyAlgorithm)
			if cert.PublicKeySize > 0 {
				fmt.Printf("  ║   ║   Key Size: %d bits\n", cert.PublicKeySize)
			}
			fmt.Printf("  ║   ║\n")
			
			// Signature
			fmt.Printf("  ║   ║ Signature:\n")
			fmt.Printf("  ║   ║   Algorithm: %s\n", cert.SignatureAlgorithm)
			fmt.Printf("  ║   ║\n")
			
			// Extensions
			fmt.Printf("  ║   ║ X.509v3 Extensions:\n")
			
			// Basic Constraints
			fmt.Printf("  ║   ║   Basic Constraints: %s\n", cert.BasicConstraints)
			
			// Key Usage
			if len(cert.KeyUsage) > 0 {
				fmt.Printf("  ║   ║   Key Usage:\n")
				for _, usage := range cert.KeyUsage {
					fmt.Printf("  ║   ║     - %s\n", usage)
				}
			}
			
			// Extended Key Usage
			if len(cert.ExtKeyUsage) > 0 {
				fmt.Printf("  ║   ║   Extended Key Usage:\n")
				for _, usage := range cert.ExtKeyUsage {
					fmt.Printf("  ║   ║     - %s\n", usage)
				}
			}
			
			// Subject Alternative Names
			if len(cert.SANs) > 0 {
				fmt.Printf("  ║   ║   Subject Alternative Names (%d):\n", len(cert.SANs))
				for j, san := range cert.SANs {
					if j < 10 {
						fmt.Printf("  ║   ║     - %s\n", san)
					} else if j == 10 {
						fmt.Printf("  ║   ║     ... and %d more\n", len(cert.SANs)-10)
						break
					}
				}
			}
			
			fmt.Printf("  ║   ║\n")
			fmt.Printf("  ║   ║ PEM Format:\n")
			pemLines := strings.Split(strings.TrimSpace(cert.PEM), "\n")
			for _, line := range pemLines {
				fmt.Printf("  ║   ║ %s\n", line)
			}
			fmt.Printf("  ║   ╚═══════════════════════════════════════════════════════════\n")
		}
		
		fmt.Println("  ╚═══════════════════════════════════════════════════════════════")
	}
}

type ConnectionDumper struct {
	connID     int
	mu         sync.Mutex
	clientRx   uint64
	clientTx   uint64
	proxyRx    uint64
	proxyTx    uint64
	pcapWriter *PcapWriter
	clientIP   net.IP
	proxyIP    net.IP
}

func NewConnectionDumper(connID int, pcapWriter *PcapWriter, clientIP, proxyIP net.IP) *ConnectionDumper {
	return &ConnectionDumper{
		connID:     connID,
		pcapWriter: pcapWriter,
		clientIP:   clientIP,
		proxyIP:    proxyIP,
	}
}

func (d *ConnectionDumper) dumpData(direction string, data []byte, offset uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()

	timestamp := time.Now().Format("15:04:05.000000")
	fmt.Printf("\n[%s] Connection #%d - %s - Offset: %d, Length: %d\n",
		timestamp, d.connID, direction, offset, len(data))

	// Try to parse TLS handshake - may contain multiple TLS records
	if len(data) > 0 {
		parseAllTLSRecords(data)
		fmt.Println(hex.Dump(data))
	}

	// Write to pcap file if available
	if d.pcapWriter != nil && len(data) > 0 {
		var srcIP, dstIP net.IP
		var srcPort, dstPort uint16

		if direction == "CLIENT -> PROXY" {
			srcIP = d.clientIP
			dstIP = d.proxyIP
			srcPort = uint16(40000 + d.connID)
			dstPort = 443
		} else {
			srcIP = d.proxyIP
			dstIP = d.clientIP
			srcPort = 443
			dstPort = uint16(40000 + d.connID)
		}

		if err := d.pcapWriter.WritePacket(data, srcIP, dstIP, srcPort, dstPort); err != nil {
			log.Printf("[Connection #%d] Failed to write to pcap: %v", d.connID, err)
		}
	}
}

func (d *ConnectionDumper) copyAndDump(dst io.Writer, src io.Reader, direction string, dumpEnabled bool) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	var offset uint64

	for {
		nr, err := src.Read(buf)
		if nr > 0 {
			data := buf[0:nr]

			if dumpEnabled {
				d.dumpData(direction, data, offset)
			} else if d.pcapWriter != nil {
				// Even if console dump is disabled, still write to pcap
				d.dumpDataToPcap(direction, data)
			}

			nw, ew := dst.Write(data)
			if nw > 0 {
				written += int64(nw)
				offset += uint64(nw)
			}
			if ew != nil {
				return written, ew
			}
			if nr != nw {
				return written, io.ErrShortWrite
			}
		}
		if err != nil {
			if err != io.EOF {
				return written, err
			}
			break
		}
	}
	return written, nil
}

func (d *ConnectionDumper) dumpDataToPcap(direction string, data []byte) {
	if d.pcapWriter == nil || len(data) == 0 {
		return
	}

	var srcIP, dstIP net.IP
	var srcPort, dstPort uint16

	if direction == "CLIENT -> PROXY" {
		srcIP = d.clientIP
		dstIP = d.proxyIP
		srcPort = uint16(40000 + d.connID)
		dstPort = 443
	} else {
		srcIP = d.proxyIP
		dstIP = d.clientIP
		srcPort = 443
		dstPort = uint16(40000 + d.connID)
	}

	if err := d.pcapWriter.WritePacket(data, srcIP, dstIP, srcPort, dstPort); err != nil {
		log.Printf("[Connection #%d] Failed to write to pcap: %v", d.connID, err)
	}
}

func connectToProxy(proxyURL, targetHost string) (net.Conn, error) {
	parsedURL, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}

	if parsedURL.Scheme != "http" {
		return nil, fmt.Errorf("only HTTP proxy is supported, got: %s", parsedURL.Scheme)
	}

	proxyHost := parsedURL.Host
	if parsedURL.Port() == "" {
		proxyHost = net.JoinHostPort(parsedURL.Hostname(), "8080")
	}

	conn, err := net.DialTimeout("tcp", proxyHost, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to proxy: %w %s", err, proxyHost)
	}

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetHost, targetHost)

	if parsedURL.User != nil {
		username := parsedURL.User.Username()
		password, _ := parsedURL.User.Password()
		auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		connectReq += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", auth)
	}

	connectReq += "\r\n"

	_, err = conn.Write([]byte(connectReq))
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to send CONNECT request: %w", err)
	}

	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to read proxy response: %w", err)
	}

	var httpVersion string
	var statusCode int
	var statusText string
	_, err = fmt.Sscanf(statusLine, "HTTP/%s %d %s", &httpVersion, &statusCode, &statusText)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to parse proxy response: %w (line: %q)", err, statusLine)
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("failed to read proxy headers: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	if statusCode != 200 {
		conn.Close()
		return nil, fmt.Errorf("proxy returned status code: %d", statusCode)
	}

	return conn, nil
}

func handleConnection(clientConn net.Conn, config *Config, connID int, pcapWriter *PcapWriter) {
	defer clientConn.Close()

	log.Printf("[Connection #%d] New connection from %s", connID, clientConn.RemoteAddr())

	proxyConn, err := connectToProxy(config.ProxyURL, config.TargetHost)
	if err != nil {
		log.Printf("[Connection #%d] Failed to connect to proxy: %v", connID, err)
		return
	}
	defer proxyConn.Close()

	log.Printf("[Connection #%d] Connected to proxy, tunnel established to %s", connID, config.TargetHost)

	// Extract IPs for pcap
	clientIP := net.ParseIP("10.0.0.1")
	if tcpAddr, ok := clientConn.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = tcpAddr.IP
	}
	proxyIP := net.ParseIP("10.0.0.2")
	if tcpAddr, ok := proxyConn.RemoteAddr().(*net.TCPAddr); ok {
		proxyIP = tcpAddr.IP
	}

	dumper := NewConnectionDumper(connID, pcapWriter, clientIP, proxyIP)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, err := dumper.copyAndDump(proxyConn, clientConn, "CLIENT -> PROXY", config.DumpEnabled)
		if err != nil && err != io.EOF {
			log.Printf("[Connection #%d] Client->Proxy error: %v", connID, err)
		}
		proxyConn.Close()
		clientConn.Close()
	}()

	go func() {
		defer wg.Done()
		_, err := dumper.copyAndDump(clientConn, proxyConn, "PROXY -> CLIENT", config.DumpEnabled)
		if err != nil && err != io.EOF {
			log.Printf("[Connection #%d] Proxy->Client error: %v", connID, err)
		}
		clientConn.Close()
		proxyConn.Close()
	}()

	wg.Wait()
	log.Printf("[Connection #%d] Connection closed", connID)
}

func main() {
	var config Config

	// Get default proxy from environment variables
	defaultProxy := os.Getenv("HTTPS_PROXY")
	if defaultProxy == "" {
		defaultProxy = os.Getenv("https_proxy")
	}

	flag.IntVar(&config.ListenPort, "port", 8080, "Port to listen on")
	flag.StringVar(&config.ProxyURL, "proxy", defaultProxy, "HTTP proxy URL (e.g., http://user:pass@proxy.example.com:8080)")
	flag.StringVar(&config.TargetHost, "target", "", "Target host:port to connect to (e.g., example.com:443)")
	flag.BoolVar(&config.DumpEnabled, "dump", true, "Enable TCP dump output to console")
	flag.StringVar(&config.PcapFile, "pcap", "", "Output pcap file (e.g., capture.pcap)")

	flag.Parse()

	if config.ProxyURL == "" {
		fmt.Fprintf(os.Stderr, "Error: -proxy flag is required\n")
		flag.Usage()
		os.Exit(1)
	}

	if config.TargetHost == "" {
		fmt.Fprintf(os.Stderr, "Error: -target flag is required\n")
		flag.Usage()
		os.Exit(1)
	}

	// Initialize pcap writer if specified
	var pcapWriter *PcapWriter
	if config.PcapFile != "" {
		var err error
		pcapWriter, err = NewPcapWriter(config.PcapFile)
		if err != nil {
			log.Fatalf("Failed to create pcap file: %v", err)
		}
		defer pcapWriter.Close()
		log.Printf("Writing pcap to: %s", config.PcapFile)
	}

	listenAddr := fmt.Sprintf(":%d", config.ListenPort)
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", listenAddr, err)
	}
	defer listener.Close()

	log.Printf("Proxy dump server started")
	log.Printf("  Listening on: %s", listenAddr)
	log.Printf("  HTTP Proxy: %s", config.ProxyURL)
	log.Printf("  Target: %s", config.TargetHost)
	log.Printf("  Console dump enabled: %v", config.DumpEnabled)

	connID := 0
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Failed to accept connection: %v", err)
			continue
		}

		connID++
		go handleConnection(conn, &config, connID, pcapWriter)
	}
}
