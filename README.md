# Proxy Dump

A Go-based TCP proxy server that listens on a specified port, forwards all traffic through an HTTP proxy, and dumps every byte in tcpdump-like hexadecimal format.

## Features

- Listens on a configurable port (default: 8080)
- Forwards all traffic through an HTTP proxy using CONNECT method
- Supports HTTP proxy authentication (username/password)
- Dumps all traffic in hexadecimal format with timestamps (console output)
- **Saves traffic to pcap file format compatible with tcpdump and Wireshark**
- **Automatic TLS Handshake Parsing (Wireshark-style)**
  - **ClientHello**: TLS version, cipher suites, SNI, ALPN, extensions
  - **ServerHello**: Selected cipher suite, TLS version, extensions
  - **Certificate**: Complete X.509 certificate chain parsing (TLS 1.2 only)
    - **Basic Info**: Version, Serial Number
    - **Subject**: CN, O, C, ST, L (full Distinguished Name)
    - **Issuer**: Full CA information
    - **Validity**: Not Before, Not After
    - **Public Key**: Algorithm, Key Size (RSA/ECDSA/Ed25519)
    - **Signature**: Algorithm
    - **Extensions**: Basic Constraints, Key Usage, Extended Key Usage, SANs
    - **PEM Format**: Ready to copy and use
    - **Error Handling**: If parsing fails, displays raw DER hex dump + PEM
  - Note: TLS 1.3 certificates are encrypted and cannot be parsed
- Bidirectional traffic monitoring (client ↔ proxy)
- Concurrent connection handling
- Connection tracking with unique IDs

## Quick Start

### 1. Build

```bash
go build -o proxy-dump main.go
```

### 2. Run

Basic usage with explicit proxy:

```bash
./proxy-dump -proxy http://your-proxy:8080 -target example.com:443
```

Using environment variable for proxy (recommended):

```bash
export HTTPS_PROXY=http://your-proxy:8080
./proxy-dump -target example.com:443
```

### 3. Test

After starting proxy-dump, run the test in another terminal:

```bash
# Terminal 1: Start proxy-dump (listening on port 8080)
./proxy-dump -port 8080 -target update.code.visualstudio.com:443

# Terminal 2: Run the test
go test -v -run TestCustomHTTPClient
```

## Usage

### Command Format

```bash
./proxy-dump -target <host:port> [options]
```

### Required Flags

- `-target`: Target host and port to connect to (e.g., `example.com:443`)

### Optional Flags

- `-proxy`: HTTP proxy URL (e.g., `http://proxy.example.com:8080` or `http://user:pass@proxy.example.com:8080`)
  - If not specified, automatically reads from `HTTPS_PROXY` or `https_proxy` environment variable
- `-port`: Port to listen on (default: `8080`)
- `-dump`: Enable TCP dump output to console (default: `true`)
- `-pcap`: Output pcap file path (e.g., `capture.pcap`)

## Examples

### Basic Usage

Using environment variable for proxy (recommended):

```bash
export HTTPS_PROXY=http://proxy.example.com:8080
./proxy-dump -target example.com:443
```

Specifying proxy directly:

```bash
./proxy-dump -proxy http://proxy.example.com:8080 -target example.com:443
```

### With Proxy Authentication

```bash
./proxy-dump -proxy http://username:password@proxy.example.com:8080 -target example.com:443
```

Or using environment variable:

```bash
export HTTPS_PROXY=http://username:password@proxy.example.com:8080
./proxy-dump -target example.com:443
```

### Custom Listen Port

```bash
./proxy-dump -port 8443 -target example.com:443
```

### Disable Console Dump Output

```bash
./proxy-dump -dump=false -target example.com:443
```

### Save to Pcap File

```bash
./proxy-dump -pcap capture.pcap -target example.com:443
```

### Save to Pcap Without Console Output

```bash
./proxy-dump -dump=false -pcap capture.pcap -target example.com:443
```

### Analyze Pcap File with tcpdump

```bash
tcpdump -r capture.pcap -X
tcpdump -r capture.pcap -A
```

### Analyze Pcap File with Wireshark

```bash
wireshark capture.pcap
```

## Testing

### Method 1: Using Go Test

1. Start proxy-dump (listening on port 8080):

```bash
# Set your proxy
export HTTPS_PROXY=http://your-proxy:8080

# Start proxy-dump
./proxy-dump -port 8080 -target update.code.visualstudio.com:443
```

2. Run the test in another terminal:

```bash
go test -v -run TestCustomHTTPClient
```

The test will:
- Create an HTTP client that forces connection to `127.0.0.1:8080` (proxy-dump listening address)
- Send HTTPS request to `update.code.visualstudio.com`
- Perform TLS 1.2 handshake
- proxy-dump will capture and display the complete TLS handshake process

### Method 2: Using curl

```bash
# Start proxy-dump (listening on port 443)
./proxy-dump -target example.com:443

# In another terminal, test with curl
curl -v --resolve example.com:443:127.0.0.1 https://example.com
```

## Certificate Export

### Using openssl s_client to View and Export Certificates

View certificate details directly from server connection:

```bash
# Connect and view ALL certificate details (piped to openssl x509)
openssl s_client -connect example.com:443 -showcerts </dev/null 2>/dev/null | \
  openssl x509 -text

# View with detailed ASN.1 structure
openssl s_client -connect example.com:443 -showcerts </dev/null 2>/dev/null | \
  openssl x509 -text | head -100

# Pipe to asn1parse for raw structure
openssl s_client -connect example.com:443 </dev/null 2>/dev/null | \
  openssl x509 -outform DER | openssl asn1parse -inform DER -i -dump

# View specific fields directly
openssl s_client -connect example.com:443 </dev/null 2>/dev/null | \
  openssl x509 -noout -subject -issuer -dates -fingerprint

# View all extensions
openssl s_client -connect example.com:443 </dev/null 2>/dev/null | \
  openssl x509 -text -noout | grep -A 50 "X509v3 extensions"

# View SANs only
openssl s_client -connect example.com:443 </dev/null 2>/dev/null | \
  openssl x509 -noout -ext subjectAltName

# One-liner: connect, extract, and view full details
echo | openssl s_client -connect example.com:443 -showcerts 2>/dev/null | \
  openssl x509 -text -noout

# With SNI (Server Name Indication)
echo | openssl s_client -connect example.com:443 -servername example.com -showcerts 2>/dev/null | \
  openssl x509 -text

# View entire certificate chain (all certificates)
openssl s_client -connect example.com:443 -showcerts </dev/null 2>/dev/null
```

Export certificate to file:

```bash
# Export first certificate in PEM format
openssl s_client -connect example.com:443 -showcerts </dev/null 2>/dev/null | \
  openssl x509 -outform PEM -out certificate.pem

# Export entire certificate chain
openssl s_client -connect example.com:443 -showcerts </dev/null 2>/dev/null | \
  sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' > cert-chain.pem

# Export and view in one command
openssl s_client -connect example.com:443 </dev/null 2>/dev/null | \
  tee >(openssl x509 -text) | openssl x509 -outform PEM -out certificate.pem
```

### Using openssl s_client through proxy-dump

Connect through proxy-dump to view certificates:

```bash
# Start proxy-dump (listening on port 8443)
./proxy-dump -port 8443 -target example.com:443

# In another terminal, connect through proxy-dump and view certificate
openssl s_client -connect 127.0.0.1:8443 -servername example.com -showcerts </dev/null 2>/dev/null | \
  openssl x509 -text

# View all details with pipe
echo | openssl s_client -connect 127.0.0.1:8443 -servername example.com 2>/dev/null | \
  openssl x509 -text -noout

# Extract specific fields
openssl s_client -connect 127.0.0.1:8443 -servername example.com </dev/null 2>/dev/null | \
  openssl x509 -noout -subject -issuer -dates -ext subjectAltName

# proxy-dump will also display the certificate in PEM format in its console output
# Look for the "Certificate" section in the TLS handshake output
```

### Using curl with proxy-dump

When using curl through proxy-dump:

```bash
# Start proxy-dump
./proxy-dump -target example.com:443 -pcap capture.pcap

# In another terminal, trigger the connection
curl -v --resolve example.com:443:127.0.0.1 https://example.com

# proxy-dump will display the certificate in PEM format in the console output
# Look for the "Certificate" section in the TLS handshake output
```

The certificate will be displayed in the proxy-dump output under the Certificate section in PEM format, ready to copy and save.

### View Certificate Details

```bash
# View ALL certificate details (complete X.509 information)
openssl x509 -in certificate.pem -text -noout

# View certificate with even more verbose output
openssl x509 -in certificate.pem -text -noout -certopt no_sigdump

# View EVERYTHING including signature dump
openssl x509 -in certificate.pem -text -noout -certopt \
  ca_default,no_validity,no_serial,no_subject,no_extensions,no_signame

# Most detailed output - all X.509 fields
openssl x509 -in certificate.pem -text -noout -certopt \
  compatible,no_header,no_version,no_serial,no_signame,no_validity,\
  no_subject,no_issuer,no_pubkey,no_sigdump,no_aux,no_extensions

# Actually, for FULL details, use this (shows everything):
openssl x509 -in certificate.pem -text

# Or use asn1parse for raw ASN.1 structure
openssl asn1parse -in certificate.pem -i

# Quick checks
openssl x509 -in certificate.pem -noout -dates          # Validity period
openssl x509 -in certificate.pem -noout -subject        # Subject DN
openssl x509 -in certificate.pem -noout -issuer         # Issuer DN
openssl x509 -in certificate.pem -noout -fingerprint    # SHA1 fingerprint
openssl x509 -in certificate.pem -noout -fingerprint -sha256  # SHA256 fingerprint
openssl x509 -in certificate.pem -noout -serial         # Serial number
openssl x509 -in certificate.pem -noout -pubkey         # Public key
openssl x509 -in certificate.pem -noout -modulus        # RSA modulus (RSA only)
openssl x509 -in certificate.pem -noout -ext subjectAltName  # SANs only
openssl x509 -in certificate.pem -noout -ext keyUsage   # Key usage only
```

### Detailed Certificate Analysis

For the most comprehensive X.509 certificate information:

```bash
# Method 1: Full text output (recommended for human reading)
openssl x509 -in certificate.pem -text

# Method 2: ASN.1 structure (for deep analysis)
openssl asn1parse -in certificate.pem -i -dump

# Method 3: All fields with custom formatting
openssl x509 -in certificate.pem -text -noout -certopt \
  ca_default -nameopt multiline -dateopt iso_8601

# Method 4: Compare multiple certificates
for cert in *.pem; do
  echo "=== $cert ==="
  openssl x509 -in "$cert" -noout -subject -issuer -dates -fingerprint
  echo
done
```

### Extract Specific X.509 Extensions

```bash
# List all extensions
openssl x509 -in certificate.pem -text -noout | grep -A 20 "X509v3 extensions"

# Subject Alternative Names (SANs)
openssl x509 -in certificate.pem -noout -ext subjectAltName

# Key Usage
openssl x509 -in certificate.pem -noout -ext keyUsage

# Extended Key Usage
openssl x509 -in certificate.pem -noout -ext extendedKeyUsage

# Basic Constraints
openssl x509 -in certificate.pem -noout -ext basicConstraints

# Authority Key Identifier
openssl x509 -in certificate.pem -noout -ext authorityKeyIdentifier

# Subject Key Identifier
openssl x509 -in certificate.pem -noout -ext subjectKeyIdentifier

# CRL Distribution Points
openssl x509 -in certificate.pem -noout -ext crlDistributionPoints

# Authority Information Access (OCSP, CA Issuers)
openssl x509 -in certificate.pem -noout -ext authorityInfoAccess
```

### Method 3: Using Browser or Other Applications

1. Start proxy-dump:

```bash
./proxy-dump -port 8443 -target www.google.com:443
```

2. Configure your application to connect to `127.0.0.1:8443`

3. Observe proxy-dump output to see complete traffic dump and TLS handshake information

## How It Works

1. The program listens on the specified port (default: 8080)
2. When a client connects, it establishes a connection to the HTTP proxy
3. It sends an HTTP CONNECT request to the proxy with the target hostname
4. If proxy authentication is configured, it includes the `Proxy-Authorization` header
5. Once the tunnel is established (HTTP 200 response), it forwards all traffic bidirectionally
6. All data is dumped in hexadecimal format with timestamps and connection IDs
7. Automatically detects and parses TLS handshake messages (ClientHello, ServerHello, Certificate)

## Output Format

The dump output includes:

- Timestamp (HH:MM:SS.microseconds)
- Connection ID (unique per connection)
- Direction (`CLIENT -> PROXY` or `PROXY -> CLIENT`)
- Byte offset
- Data length
- **TLS handshake parsing (when detected)**
- Hexadecimal dump of the data

### Example Output - TLS ClientHello:

```
[16:30:45.123456] Connection #1 - CLIENT -> PROXY - Offset: 0, Length: 517

  ╔═══════════════════════════════════════════════════════════════
  ║ TLS Client Hello
  ╠═══════════════════════════════════════════════════════════════
  ║ Layer 1: TLS Record
  ║   Content Type: Handshake (0x16)
  ║   Version: TLS 1.0 (0x0301)
  ║   Length: 512 bytes
  ║
  ║ Layer 2: Handshake Protocol
  ║   Type: Client Hello (0x01)
  ║   Length: 508 bytes
  ║
  ║ Layer 3: ClientHello Message
  ║   Version: TLS 1.2 (0x0303)
  ║   Random: 1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f
  ║   Session ID: (empty)
  ║   Cipher Suites (15 suites):
  ║     • TLS_AES_128_GCM_SHA256 (0x1301)
  ║     • TLS_AES_256_GCM_SHA384 (0x1302)
  ║     • TLS_CHACHA20_POLY1305_SHA256 (0x1303)
  ║     • TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xc02b)
  ║     • TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)
  ║     • TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xc02c)
  ║     • TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xc030)
  ║     • TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (0xcca9)
  ║     • TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (0xcca8)
  ║     • TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (0xc013)
  ║     • TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA (0xc014)
  ║     • TLS_RSA_WITH_AES_128_GCM_SHA256 (0x009c)
  ║     • TLS_RSA_WITH_AES_256_GCM_SHA384 (0x009d)
  ║     • TLS_RSA_WITH_AES_128_CBC_SHA (0x002f)
  ║     • TLS_RSA_WITH_AES_256_CBC_SHA (0x0035)
  ║   Compression Methods: null
  ║   Extensions (13 extensions):
  ║     ┌─ server_name (0x0000)
  ║     └─ Server Name: www.example.com
  ║     ┌─ extended_master_secret (0x0017)
  ║     └─ Extended Master Secret
  ║     ┌─ renegotiation_info (0xff01)
  ║     └─ Secure Renegotiation
  ║     ┌─ supported_groups (0x000a)
  ║     └─ Groups (3): x25519 (0x001d), secp256r1 (0x0017), secp384r1 (0x0018)
  ║     ┌─ ec_point_formats (0x000b)
  ║     └─ Formats: uncompressed
  ║     ┌─ session_ticket (0x0023)
  ║     └─ Empty (requesting new ticket)
  ║     ┌─ application_layer_protocol_negotiation (0x0010)
  ║     └─ Protocols: h2, http/1.1
  ║     ┌─ status_request (0x0005)
  ║     └─ OCSP Stapling Request
  ║     ┌─ signature_algorithms (0x000d)
  ║     └─ Algorithms (9): ecdsa_secp256r1_sha256 (0x0403), rsa_pss_rsae_sha256 (0x0804), ...
  ║     ┌─ signed_certificate_timestamp (0x0012)
  ║     └─ SCT Request (Length: 0 bytes)
  ║     ┌─ key_share (0x0033)
  ║     └─ Key Shares: x25519 (32 bytes)
  ║     ┌─ psk_key_exchange_modes (0x002d)
  ║     └─ Modes: psk_dhe_ke
  ║     ┌─ supported_versions (0x002b)
  ║     └─ Versions: TLS 1.3 (0x0304), TLS 1.2 (0x0303)
  ╚═══════════════════════════════════════════════════════════════

00000000  16 03 01 02 00 01 00 01  fc 03 03 ab cd ef 12 34  |...............4|
00000010  56 78 90 ab cd ef 12 34  56 78 90 ab cd ef 12 34  |Vx.....4Vx.....4|
...
```

### Example Output - TLS ServerHello:

```
[16:30:45.234567] Connection #1 - PROXY -> CLIENT - Offset: 0, Length: 122

  ╔═══════════════════════════════════════════════════════════════
  ║ TLS Server Hello
  ╠═══════════════════════════════════════════════════════════════
  ║ Record Layer Version: TLS 1.2 (0x0303)
  ║ Handshake Version: TLS 1.2 (0x0303)
  ║ Random: 9f8e7d6c5b4a39281726354b5a69788796a5b4c3d2e1f0a1b2c3d4e5f6a7b8c9
  ║ Session ID: a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2
  ║
  ║ Selected Cipher Suite:
  ║   • TLS_AES_128_GCM_SHA256 (0x1301)
  ║
  ║ Compression Method: null
  ║
  ║ Extensions (5 extensions):
  ║   ┌─ supported_versions (0x002b)
  ║   └─ Version: TLS 1.3 (0x0304)
  ║   ┌─ key_share (0x0033)
  ║   └─ Length: 36 bytes
  ║   ┌─ server_name (0x0000)
  ║   └─ Empty
  ║   ┌─ renegotiation_info (0xff01)
  ║   └─ Secure Renegotiation
  ║   ┌─ extended_master_secret (0x0017)
  ║   └─ Extended Master Secret
  ╚═══════════════════════════════════════════════════════════════

00000000  16 03 03 00 7a 02 00 00  76 03 03 12 34 56 78 90  |....z...v...4Vx.|
00000010  ab cd ef 12 34 56 78 90  ab cd ef 12 34 56 78 90  |....4Vx.....4Vx.|
...
```

## Pcap File Format

The program generates standard pcap files that can be analyzed with:
- **tcpdump**: Command-line packet analyzer
- **Wireshark**: GUI network protocol analyzer
- **tshark**: Terminal-based Wireshark

The pcap file contains:
- Ethernet frames (with dummy MAC addresses)
- IPv4 packets with actual source/destination IPs
- TCP segments with synthesized ports
- Raw application data

## TLS Parsing Features

The program automatically detects and parses TLS handshake messages with **complete detail extraction**.

### Important: TLS Three-Layer Structure

The program displays **all three layers** of the TLS protocol stack:

1. **Layer 1: TLS Record** (5-byte header)
   - Content Type (1 byte): `0x16` = Handshake
   - Version (2 bytes): Record layer version
   - Length (2 bytes): Payload length

2. **Layer 2: Handshake Protocol** (4-byte header)
   - Handshake Type (1 byte): `0x01` = ClientHello, `0x02` = ServerHello
   - Length (3 bytes): Handshake message length

3. **Layer 3: ClientHello/ServerHello Message**
   - Version (2 bytes): Handshake version
   - Random, Session ID, Cipher Suites, Extensions, etc.

**Why this matters for TLS 1.3:**

TLS 1.3 uses **compatibility mode** with legacy version numbers:
- **Record Layer**: `0x0301` (TLS 1.0) for maximum compatibility
- **Handshake Layer**: `0x0303` (TLS 1.2) as required by TLS 1.3 spec
- **Real Version**: Negotiated via `supported_versions` extension (`0x0304` = TLS 1.3)

Example byte structure:
```
16 03 01 02 00  ← Layer 1: Record (Handshake, TLS 1.0, 512 bytes)
01 00 01 fc     ← Layer 2: Handshake (ClientHello, 508 bytes)
03 03 ...       ← Layer 3: ClientHello (TLS 1.2, Random, ...)
```

**How to identify TLS 1.3:**
- Look for the `supported_versions` extension with `0x0304` (TLS 1.3)
- The record and handshake versions are legacy compatibility fields
- Don't rely on version numbers in layers 1-3 alone!

### ClientHello Parsing:
- **Record layer version** (from TLS record header)
- **Handshake version** (from ClientHello message - TLS 1.0, 1.1, 1.2, 1.3)
- **Random bytes** (32-byte client random in hex)
- **Session ID** (with hex display)
- **All cipher suites** with names and hex codes (no limit)
- **Compression methods**
- **All extensions** with detailed parsing:
  - **server_name (SNI)**: Extracts target hostname
  - **supported_groups**: Lists all elliptic curves (x25519, secp256r1, etc.)
  - **signature_algorithms**: Shows all supported signature schemes
  - **application_layer_protocol_negotiation (ALPN)**: Lists protocols (h2, http/1.1, etc.)
  - **key_share**: Shows key exchange groups and sizes
  - **supported_versions**: Lists all TLS versions offered
  - **ec_point_formats**: Point format preferences
  - **psk_key_exchange_modes**: PSK modes
  - **status_request**: OCSP stapling
  - **session_ticket**: Ticket status
  - **extended_master_secret**: EMS support
  - **renegotiation_info**: Secure renegotiation
  - And 10+ more extension types

### ServerHello Parsing:
- **Record layer version** (from TLS record header)
- **Handshake version** (from ServerHello message - TLS 1.0, 1.1, 1.2, 1.3)
- **Random bytes** (32-byte server random in hex)
- **Session ID** (with hex display)
- **Selected cipher suite** with name and hex code
- **Compression method**
- **All extensions** with detailed parsing:
  - **supported_versions**: Negotiated TLS version
  - **key_share**: Server's key exchange data
  - **application_layer_protocol_negotiation (ALPN)**: Selected protocol
  - All other extensions with full details

### Supported Cipher Suites (30+):
- TLS 1.3 suites (AES-GCM, ChaCha20-Poly1305, AES-CCM)
- ECDHE-RSA and ECDHE-ECDSA suites
- Legacy RSA suites
- All with hex codes displayed

## Use Cases

- Debugging HTTPS/TLS connections through corporate proxies
- **Analyzing TLS handshakes without decryption**
- **Identifying cipher suite negotiation issues**
- **Extracting SNI and ALPN information from encrypted connections**
- Testing proxy configurations
- Monitoring application behavior through proxies
- Development and troubleshooting of proxy-aware applications
- Capturing traffic for offline analysis with Wireshark
- Creating reproducible test cases from real traffic

## Security Notes

- This tool dumps all traffic, including potentially sensitive data
- Use only in controlled environments for debugging purposes
- Proxy credentials are passed via command-line arguments (visible in process listings)
- Consider using environment variables or configuration files for sensitive credentials in production

## Requirements

- Go 1.16 or higher
- Network access to the HTTP proxy
- Appropriate permissions to bind to the listen port (ports below 1024 require root/admin on most systems)

## License

This project is open source. See the repository for license details.
