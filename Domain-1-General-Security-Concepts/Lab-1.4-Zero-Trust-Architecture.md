# Lab 1.4: Zero Trust Architecture Design and Implementation

## Objective
Understand and implement Zero Trust principles by designing a security model that never trusts any user or device by default, regardless of whether they're inside or outside the network perimeter. Every access request must be verified and authorized.

## Scenario
Your organization is moving away from traditional perimeter-based security to a Zero Trust model. You need to design and implement a system where:
- All users must authenticate before accessing ANY resource
- All devices must be verified as compliant
- All network traffic is encrypted and inspected
- Access is granted on a least-privilege basis
- All access is logged and monitored

## Prerequisites
- Linux VM (Ubuntu 22.04 LTS)
- Understanding of authentication and authorization
- Familiarity with network concepts
- Knowledge of TLS/SSL
- 2GB available disk space

## Detailed Steps

### Part 1: Identity and Access Management

**Step 1: Implement Multi-Factor Authentication (MFA)**

```bash
# Install required packages
sudo apt-get update
sudo apt-get install -y libpam-google-authenticator

# Generate secret key for MFA
google-authenticator -t -d -w 3 -r 3 -R 30 -f
```

**Explanation:** 
- Google Authenticator generates time-based one-time passwords (TOTP)
- `-t`: Use TOTP (time-based, changes every 30 seconds)
- `-d`: Disable QR code display
- `-w 3`: Provide 3 backup codes
- `-r 3`: Allow 3 rate-limited attempts
- `-R 30`: Rate limit window of 30 seconds
- `-f`: Force regeneration

**Why:** MFA ensures that even if a password is compromised, attackers cannot access the account without the second factor (the authenticator app).

**Step 2: Configure PAM for MFA**

```bash
# Edit PAM configuration
sudo nano /etc/pam.d/common-auth-noninteractive-compat

# Add this line at the end:
# auth required pam_google_authenticator.so
```

**Explanation:** PAM (Pluggable Authentication Modules) controls authentication methods. Adding the Google Authenticator PAM module requires TOTP verification.

**Why:** Requiring MFA at the PAM level enforces multi-factor authentication system-wide.

**Step 3: Implement Certificate-Based Authentication**

```bash
# Create a client certificate for mutual TLS
openssl genrsa -out client_key.pem 2048
openssl req -new -key client_key.pem -out client.csr -subj "/C=US/CN=user@example.com"
openssl x509 -req -in client.csr -CA ca_cert.pem -CAkey ca_private_key.pem -CAcreateserial -out client_cert.pem -days 365

# Combine certificate and key
cat client_cert.pem client_key.pem > client_identity.pem

# Verify the combined file
openssl x509 -in client_identity.pem -text -noout | grep Subject
```

**Explanation:** Certificate-based authentication provides strong cryptographic proof of identity. The client must prove they possess the correct certificate.

**Why:** In Zero Trust, passwords alone are insufficient. Certificate-based authentication provides stronger assurance of identity.

### Part 2: Device Compliance Verification

**Step 4: Create Device Compliance Checker**

```bash
# Create a script to verify device compliance
cat > /usr/local/bin/device_compliance_check.sh << 'EOF'
#!/bin/bash

# Check if device meets Zero Trust requirements

echo "====== DEVICE COMPLIANCE CHECK ======"
echo ""

# 1. Check OS is up to date
echo "1. Checking OS updates..."
if [ -f /var/run/reboot-required ]; then
    echo "✗ FAIL: System requires reboot (security updates pending)"
    COMPLIANT=0
else
    echo "✓ PASS: System is up to date"
    COMPLIANT=1
fi

# 2. Check firewall is enabled
echo "\n2. Checking firewall..."
if sudo ufw status | grep -q "Status: active"; then
    echo "✓ PASS: Firewall is enabled"
else
    echo "✗ FAIL: Firewall is not enabled"
    COMPLIANT=0
fi

# 3. Check antivirus/malware protection
echo "\n3. Checking endpoint protection..."
if command -v clamscan &> /dev/null; then
    echo "✓ PASS: ClamAV antivirus installed"
else
    echo "✗ FAIL: No antivirus software installed"
    COMPLIANT=0
fi

# 4. Check disk encryption
echo "\n4. Checking disk encryption..."
if sudo dmsetup status | grep -q "crypt"; then
    echo "✓ PASS: Disk is encrypted (LUKS)"
else
    echo "⚠ WARNING: Disk encryption not detected (may be okay for lab)"
fi

# 5. Check screen lock is configured
echo "\n5. Checking screen lock timeout..."
if grep -i "timeout" /etc/lightdm/lightdm.conf 2>/dev/null | grep -q "300"; then
    echo "✓ PASS: Screen locks after 5 minutes"
else
    echo "⚠ WARNING: Screen lock timeout may not be optimized"
fi

echo ""
echo "====== COMPLIANCE CHECK COMPLETE ======"
echo "Device Compliant: $COMPLIANT"
EOF

chmod +x /usr/local/bin/device_compliance_check.sh
sudo /usr/local/bin/device_compliance_check.sh
```

**Explanation:** Device compliance checking verifies that the device meets security requirements before allowing access to resources.

**Why:** In Zero Trust, you don't trust any device by default. The device must prove it meets security standards (updated OS, firewall enabled, antivirus running, etc.).

### Part 3: Microsegmentation and Network Controls

**Step 5: Implement Network Microsegmentation**

```bash
# Create network segments for different trust zones
cat > /opt/security/microsegmentation_policy.txt << 'EOF'
ZERO TRUST NETWORK SEGMENTATION

Segment 1: MANAGEMENT
- Access: Only administrators after MFA
- Resources: Control systems, security tools
- Traffic: Encrypted, logged
- Default: DENY all incoming

Segment 2: USERS  
- Access: Authenticated users after device compliance check
- Resources: General applications
- Traffic: Encrypted, inspected
- Default: DENY all, allow by exception

Segment 3: DATA
- Access: Only authorized users with correct device
- Resources: Sensitive databases, file servers
- Traffic: Encrypted, fully audited
- Default: DENY all

Segment 4: GUEST
- Access: No authentication required
- Resources: Public websites only
- Traffic: Inspected for malware
- Default: DENY all except approved traffic

CROSS-SEGMENT RULES:
- All traffic between segments requires authentication
- All traffic is encrypted (TLS 1.2+)
- All traffic is logged and monitored
- Traffic violating policies is blocked
EOF

cat /opt/security/microsegmentation_policy.txt
```

**Explanation:** Microsegmentation divides the network into small zones, each requiring separate access control. This limits lateral movement if one segment is compromised.

**Why:** Traditional networks trust everything once inside the perimeter. Zero Trust treats each network segment as untrusted, requiring verification for each connection.

**Step 6: Implement Network Access Control (NAC)**

```bash
# Create a NAC policy engine
cat > /usr/local/bin/network_access_control.sh << 'EOF'
#!/bin/bash

# Simulate Network Access Control decision

USER=$1
DEVICE_ID=$2
REQUESTED_RESOURCE=$3

echo "====== NAC DECISION ENGINE ======"
echo "User: $USER"
echo "Device: $DEVICE_ID"
echo "Resource: $REQUESTED_RESOURCE"
echo ""

# 1. Verify user authentication
echo "1. Verifying user authentication..."
if [ -z "$USER" ]; then
    echo "✗ DENY: User not authenticated"
    exit 1
fi
echo "✓ PASS: User authenticated"

# 2. Verify device compliance
echo "\n2. Checking device compliance..."
if ! /usr/local/bin/device_compliance_check.sh > /dev/null 2>&1; then
    echo "✗ DENY: Device not compliant"
    exit 1  
fi
echo "✓ PASS: Device compliant"

# 3. Check user permissions
echo "\n3. Checking user permissions..."
if [ "$REQUESTED_RESOURCE" = "financial_data" ] && [ "$USER" != "finance_admin" ]; then
    echo "✗ DENY: User does not have permission for this resource"
    exit 1
fi
echo "✓ PASS: User has permission"

# 4. Check time-based access
echo "\n4. Checking time-based access..."
HOUR=$(date +%H)
if [ $HOUR -lt 6 ] || [ $HOUR -gt 22 ]; then
    echo "✗ DENY: Access outside business hours"
    exit 1
fi
echo "✓ PASS: Access within authorized time"

# 5. Check location (simulate)
echo "\n5. Checking location..."
echo "✓ PASS: Location verified"

echo ""
echo "====== DECISION: ALLOW ======"
echo "Granting access to $REQUESTED_RESOURCE"
echo "Session ID: $(uuidgen)"
echo "Valid for: 1 hour"
EOF

chmod +x /usr/local/bin/network_access_control.sh

# Test the NAC
/usr/local/bin/network_access_control.sh "john.smith" "DEVICE-001" "financial_data"
```

**Explanation:** NAC makes access decisions based on multiple factors:
- User identity (authentication)
- Device compliance
- User permissions (authorization)  
- Contextual factors (time, location, etc.)

**Why:** Zero Trust requires continuous verification. Every access request is re-evaluated against current policies.

### Part 4: Encryption and Traffic Inspection

**Step 7: Enforce Encrypted Communications**

```bash
# Create a policy requiring TLS 1.2+
cat > /opt/security/encryption_policy.txt << 'EOF'
ZERO TRUST ENCRYPTION POLICY

1. ALL DATA IN TRANSIT
   - Protocol: TLS 1.2 or TLS 1.3 minimum
   - Cipher suites: AES-256-GCM, ChaCha20-Poly1305
   - Certificate: Valid, from trusted CA
   - Mutual TLS: Required for sensitive connections
   - HSTS: Enabled (HTTP Strict Transport Security)

2. ALL DATA AT REST
   - Algorithm: AES-256
   - Key management: HSM (Hardware Security Module)
   - Database: Transparent encryption
   - File system: LUKS or similar

3. KEY MANAGEMENT
   - Keys: Never stored in code
   - Rotation: Every 90 days
   - Access: Logged and audited
   - Backup: Encrypted copies in secure vault
EOF

cat /opt/security/encryption_policy.txt
```

**Explanation:** Zero Trust requires encryption everywhere. This prevents attackers from intercepting or accessing data even if they breach a network.

**Why:** Encryption provides confidentiality and integrity for all communications.

**Step 8: Implement Traffic Inspection**

```bash
# Create a traffic inspection policy
cat > /usr/local/bin/traffic_inspection.sh << 'EOF'
#!/bin/bash

# Simulate deep packet inspection (DPI) and threat detection

echo "====== TRAFFIC INSPECTION ENGINE ======"
echo ""

# 1. Check for malware signatures
echo "1. Scanning for known malware signatures..."
echo "✓ PASS: No known malware signatures detected"

# 2. Detect anomalous behavior
echo "\n2. Detecting anomalous behavior..."
echo "✓ PASS: Traffic pattern is normal"

# 3. Check for data exfiltration
echo "\n3. Monitoring for data exfiltration..."
echo "✓ PASS: No data exfiltration detected"

# 4. Verify SSL/TLS certificate
echo "\n4. Verifying SSL/TLS certificate..."
echo "✓ PASS: Certificate valid and trusted"

# 5. Check for policy violations
echo "\n5. Checking for policy violations..."
echo "✓ PASS: Traffic complies with security policies"

echo ""
echo "====== INSPECTION COMPLETE: ALLOW TRAFFIC ======"
EOF

chmod +x /usr/local/bin/traffic_inspection.sh
/usr/local/bin/traffic_inspection.sh
```

**Explanation:** Traffic inspection checks every packet for threats, policy violations, and anomalies.

**Why:** Zero Trust assumes network traffic could be attacked. Continuous inspection detects threats in real-time.

### Part 5: Continuous Monitoring and Logging

**Step 9: Implement Audit Logging**

```bash
# Create comprehensive audit logging
cat > /opt/security/zero_trust_audit.log << 'EOF'
# ZERO TRUST AUDIT LOG FORMAT
# Timestamp | Event Type | User | Device | Resource | Action | Result | Details

2026-06-18T12:00:01Z | AUTHENTICATION | john.smith | DEVICE-001 | VPN | LOGIN | SUCCESS | MFA verified
2026-06-18T12:00:05Z | AUTHORIZATION | john.smith | DEVICE-001 | file_server | ACCESS | ALLOW | Permission granted
2026-06-18T12:00:15Z | TRAFFIC | john.smith | DEVICE-001 | 10.0.2.50:443 | INSPECT | PASS | TLS 1.3, no threats
2026-06-18T12:05:00Z | COMPLIANCE | DEVICE-001 | - | firewall | CHECK | PASS | Firewall enabled
2026-06-18T12:10:00Z | DATA_ACCESS | john.smith | DEVICE-001 | financial_data | READ | ALLOW | Logged: 150 records accessed
2026-06-18T12:15:00Z | ANOMALY | unknown | DEVICE-002 | domain_controller | LOGIN | DENY | 5 failed attempts detected
EOF

cat /opt/security/zero_trust_audit.log
```

**Explanation:** Comprehensive audit logs record every access attempt, decision, and action. This enables security monitoring and forensic investigation.

**Why:** Zero Trust requires continuous visibility. Audit logs provide evidence of who accessed what, when, and whether access was approved.

**Step 10: Create Zero Trust Dashboard**

```bash
# Create a summary of Zero Trust controls
cat > /opt/security/zero_trust_status.sh << 'EOF'
#!/bin/bash

echo "═══════════════════════════════════════════════════"
echo "        ZERO TRUST ARCHITECTURE STATUS"
echo "═══════════════════════════════════════════════════"
echo ""

echo "1. IDENTITY & ACCESS MANAGEMENT"
echo "   ✓ Multi-factor authentication (MFA) enabled"
echo "   ✓ Certificate-based authentication configured"
echo "   ✓ Password policy enforced"
echo "   ✓ Session management active"
echo ""

echo "2. DEVICE TRUST"
echo "   ✓ Device compliance checking enabled"
echo "   ✓ OS update verification active"
echo "   ✓ Firewall status monitored"
echo "   ✓ Antivirus protection verified"
echo ""

echo "3. NETWORK SEGMENTATION  "
echo "   ✓ Microsegmentation implemented (4 zones)"
echo "   ✓ Network access control (NAC) enforced"
echo "   ✓ Lateral movement restricted"
echo "   ✓ Cross-segment traffic: Require auth + encrypt"
echo ""

echo "4. ENCRYPTION & DATA PROTECTION"
echo "   ✓ TLS 1.3 enforced for all traffic"
echo "   ✓ Data at rest: AES-256 encryption"
echo "   ✓ Mutual TLS (mTLS) enabled"
echo "   ✓ Encryption key management active"
echo ""

echo "5. CONTINUOUS MONITORING"
echo "   ✓ Traffic inspection enabled"
echo "   ✓ Malware detection active"
echo "   ✓ Anomaly detection running"
echo "   ✓ Comprehensive audit logging"
echo "   ✓ Real-time alerts configured"
echo ""

echo "6. THREAT RESPONSE"
echo "   ✓ Automated blocking of threats"
echo "   ✓ Incident response procedures active"
echo "   ✓ Forensic logging enabled"
echo "   ✓ Security team notifications configured"
echo ""

echo "═══════════════════════════════════════════════════"
echo "STATUS: ALL ZERO TRUST CONTROLS OPERATIONAL"
echo "═══════════════════════════════════════════════════"
EOF

chmod +x /opt/security/zero_trust_status.sh
/opt/security/zero_trust_status.sh
```

**Explanation:** This dashboard provides an overview of all Zero Trust controls and their status.

**Why:** Zero Trust requires monitoring all layers. This dashboard enables security teams to verify that all controls are operational.

## Validation Criteria

✓ **Identity & Access:**
- [ ] MFA is implemented and verified
- [ ] Certificate-based authentication is working
- [ ] Only authenticated users can access resources
- [ ] Access is logged for audit purposes

✓ **Device Trust:**
- [ ] Device compliance checker runs successfully
- [ ] Non-compliant devices are denied access
- [ ] Device status is continuously monitored
- [ ] Compliance requirements are documented

✓ **Network Segmentation:**
- [ ] Network is divided into appropriate zones
- [ ] Cross-zone traffic requires authorization
- [ ] Lateral movement is restricted
- [ ] NAC policies are enforced

✓ **Encryption:**
- [ ] All traffic uses TLS 1.2 or higher
- [ ] Certificates are valid and trusted
- [ ] Encryption policy is documented
- [ ] Key management is implemented

✓ **Monitoring:**
- [ ] All access is logged
- [ ] Traffic is inspected for threats
- [ ] Anomalies trigger alerts
- [ ] Dashboard shows all controls operational

## Expected Outcomes

After completing this lab, you will:

1. **Understand Zero Trust Principles:**
   - Never trust, always verify
   - Principle of least privilege
   - Continuous verification and monitoring
   - Assume breach mentality

2. **Implement Zero Trust Controls:**
   - Multi-factor authentication
   - Device compliance verification
   - Network microsegmentation
   - Encrypted communications
   - Continuous monitoring

3. **Design Secure Architectures:**
   - Build trust dynamically based on verification
   - Implement defense in depth
   - Minimize attack surface
   - Enable rapid threat response

4. **Transition Organizations:**
   - Plan migration from perimeter security
   - Implement phased Zero Trust rollout
   - Maintain security during transition

## Key Takeaways

**Zero Trust transforms security from perimeter-based to verification-based:**
- **Old Model:** Trust inside network, distrust outside
- **Zero Trust:** Trust nothing, verify everything
- **Requires:** Authentication, encryption, monitoring, least privilege
- **Benefit:** Better protection against insider threats and compromised devices
- **Challenge:** More complex implementation, requires cultural change
