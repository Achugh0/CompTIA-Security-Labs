# Lab 1.2: CIA Triad Implementation and Practical Application

## Objective
Understand and implement the three pillars of the CIA Triad (Confidentiality, Integrity, and Availability) by designing and deploying security controls that demonstrate how each pillar protects organizational data and systems.

## Scenario
You are responsible for securing a file server in your organization. The server stores sensitive financial documents that must remain confidential, cannot be modified, and must always be accessible to authorized users. You need to implement controls for each CIA component to protect this critical asset.

## Prerequisites
- Linux VM (Ubuntu 22.04 LTS) for file server
- Windows VM for client access
- Basic file system knowledge
- Understanding of encryption concepts
- Familiarity with file permissions
- 2GB available disk space for demonstration files

## Detailed Steps

### Part 1: Confidentiality (Keeping Secrets)

**Step 1: Create Sensitive Data File**

On the Linux server:

```bash
# Create a sensitive financial document
mkdir -p /opt/secure/documents
cd /opt/secure/documents
echo "Financial Report Q2 2026" > financial_report.txt
echo "Revenue: $5,000,000" >> financial_report.txt
echo "Expenses: $3,500,000" >> financial_report.txt
echo "Profit: $1,500,000" >> financial_report.txt
```

**Explanation:** This creates a file containing sensitive financial information. Without confidentiality controls, anyone with file system access could read these numbers, compromising the organization's competitive position.

**Why:** Confidentiality ensures that only authorized personnel can access sensitive information. A competitor, disgruntled employee, or attacker could use financial data to make informed moves against your organization.

**Step 2: Demonstrate Confidentiality Breach (Without Controls)**

```bash
# Show that the file is currently readable by anyone
ls -l financial_report.txt
cat financial_report.txt
```

**Expected Output:**
```
-rw-r--r-- 1 user user 92 Jun 18 11:00 financial_report.txt
Financial Report Q2 2026
Revenue: $5,000,000
Expenses: $3,500,000
Profit: $1,500,000
```

**Explanation:** The permissions `-rw-r--r--` mean:
- Owner can read and write (rw-)
- Group members can read (r--)
- Others can read (r--)

This is a confidentiality breach because anyone on the system can read sensitive financial data.

**Why:** Without confidentiality controls, sensitive data is exposed to unauthorized access. This violates the confidentiality principle.

**Step 3: Implement File-Level Confidentiality Control**

```bash
# Restrict file permissions - only owner can read/write
chmod 600 financial_report.txt
ls -l financial_report.txt
```

**Expected Output:**
```
-rw------- 1 user user 92 Jun 18 11:00 financial_report.txt
```

**Explanation:** The permissions `rw-------` mean:
- Owner can read and write (rw-)
- Group cannot access (---)
- Others cannot access (---)

Now, only the file owner can read the sensitive financial data.

**Why:** File-level access controls are the first line of confidentiality defense. They prevent unauthorized users from reading sensitive data.

**Step 4: Test Confidentiality Control**

Create another user account and attempt to read the protected file:

```bash
# Create a new user (simulating another employee)
sudo useradd -m testuser
sudo passwd testuser  # Set a password

# Switch to the new user
su - testuser

# Attempt to read the protected file
cat /opt/secure/documents/financial_report.txt
```

**Expected Result:**
```
cat: /opt/secure/documents/financial_report.txt: Permission denied
```

**Explanation:** Even though testuser is a valid system user, they cannot read the file because the permissions restrict access. This demonstrates the confidentiality control working.

**Why:** This test proves that your confidentiality control actually prevents unauthorized access, not just theoretically but in practice.

**Step 5: Implement Encryption for Enhanced Confidentiality**

Even if someone gains file system access (through stolen credentials or physical access), encryption provides an additional layer of confidentiality:

```bash
# Exit back to the original user
exit

# Create an encrypted archive of sensitive data
cd /opt/secure/documents
tar czf financial_data.tar.gz financial_report.txt

# Encrypt the archive with OpenSSL
openssl enc -aes-256-cbc -salt -in financial_data.tar.gz -out financial_data.tar.gz.enc -k "SecurePassword123!"

# Remove the unencrypted archive
rm financial_data.tar.gz

# Verify encryption
file financial_data.tar.gz.enc
```

**Expected Output:**
```
financial_data.tar.gz.enc: data
```

**Explanation:** The file is now encrypted with AES-256-CBC encryption. The file type shows as "data" instead of being readable as a tar archive. The encryption makes the data unreadable without the correct decryption key.

**Why:** Encryption provides defense-in-depth. Even if an attacker obtains the encrypted file, they cannot read it without the encryption key. This is critical for data at rest (stored on disk).

**Step 6: Demonstrate Encryption Protection**

```bash
# Show that the encrypted file is not human-readable
cat financial_data.tar.gz.enc

# Attempt to extract without decryption
tar tzf financial_data.tar.gz.enc
```

**Expected Result:**
Garbled output or error message showing the file cannot be read as a tar archive.

**Explanation:** The encrypted data appears as random binary characters. Without the correct decryption key and password, the data is completely unusable.

**Why:** This demonstrates that encryption provides true confidentiality. The data exists, but it's meaningless to anyone without the key.

**Step 7: Implement Data Classification for Confidentiality**

```bash
# Create metadata for confidentiality levels
mkdir -p /opt/secure/classification

# Create a classification policy file
cat > /opt/secure/classification/policy.txt << 'EOF'
DATA CLASSIFICATION POLICY

PUBLIC: Can be shared with anyone
INTERNAL: For internal use only
CONFIDENTIAL: Restricted to department
SECRET: Only executive access
TOP SECRET: CEO only

Financial reports are classified as: CONFIDENTIAL
EOF

# Label our sensitive file
setfattr -n user.classification -v "CONFIDENTIAL" financial_report.txt

# Verify the classification metadata
getfattr -d financial_report.txt
```

**Explanation:** Extended file attributes store metadata about data classification. This helps track which files require which level of confidentiality protection.

**Why:** Data classification is foundational to confidentiality. You can't protect data appropriately if you don't know its sensitivity level.

### Part 2: Integrity (Preventing Unauthorized Changes)

**Step 8: Create Hash for Integrity Verification**

Integrity ensures data hasn't been modified. We'll use cryptographic hashing to detect changes:

```bash
# Generate a SHA-256 hash of the original file
sha256sum financial_report.txt > financial_report.txt.sha256

# View the hash
cat financial_report.txt.sha256
```

**Expected Output:**
```
ab3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b financial_report.txt
```

**Explanation:** This SHA-256 hash is a cryptographic fingerprint of the file. Any change to the file, no matter how small, will produce a completely different hash. This allows us to detect unauthorized modifications.

**Why:** Integrity controls prevent attackers from silently modifying data. If an attacker changes financial data, the hash will change, alerting you to the tampering.

**Step 9: Demonstrate Integrity Control**

```bash
# Verify the current file hasn't been modified
sha256sum -c financial_report.txt.sha256
```

**Expected Output:**
```
financial_report.txt: OK
```

**Explanation:** The file still matches the original hash, confirming no modifications have occurred.

**Why:** This is part of regular integrity verification. Organizations check file hashes periodically to detect unauthorized changes.

**Step 10: Simulate an Integrity Breach**

```bash
# Attacker modifies the profit number
sed -i 's/1,500,000/500,000/' financial_report.txt

# View the modified file
cat financial_report.txt

# Verify the integrity
sha256sum -c financial_report.txt.sha256
```

**Expected Output:**
```
Financial Report Q2 2026
Revenue: $5,000,000
Expenses: $3,500,000
Profit: $500,000

financial_report.txt: FAILED
```

**Explanation:** The integrity check FAILED because the file has been modified. The hash no longer matches the original, proving someone tampered with the data. The integrity control detected the breach.

**Why:** This demonstrates the critical value of integrity controls. Organizations can immediately detect when sensitive data has been altered, enabling quick response to potential fraud.

**Step 11: Restore Original File**

```bash
# Restore the correct value
sed -i 's/500,000/1,500,000/' financial_report.txt

# Verify integrity is restored
sha256sum -c financial_report.txt.sha256
```

**Expected Output:**
```
financial_report.txt: OK
```

**Explanation:** After restoring the correct data, the hash matches again, confirming the file's integrity.

**Why:** This shows that integrity controls are not just for detection but also enable verification that corrections have been made properly.

**Step 12: Implement Digital Signatures for Integrity**

Digital signatures provide integrity assurance and non-repudiation (proof of who made changes):

```bash
# Generate an RSA key pair for digital signatures
openssl genrsa -out /opt/secure/private_key.pem 2048

# Extract public key
openssl rsa -in /opt/secure/private_key.pem -pubout -out /opt/secure/public_key.pem

# Sign the financial report
openssl dgst -sha256 -sign /opt/secure/private_key.pem financial_report.txt > financial_report.txt.sig

# Verify the signature
openssl dgst -sha256 -verify /opt/secure/public_key.pem -signature financial_report.txt.sig financial_report.txt
```

**Expected Output:**
```
Verified OK
```

**Explanation:** The digital signature proves:
1. The file hasn't been modified (integrity)
2. The file was signed by the holder of the private key (authentication)
3. The signer cannot deny they signed it (non-repudiation)

**Why:** Digital signatures provide stronger integrity assurance than hashes because they also prove who made the document and prevent the signer from denying their actions.

**Step 13: Demonstrate Signature Verification Failure**

```bash
# Tamper with the file
echo "Profit: $50,000,000" >> financial_report.txt

# Attempt to verify the signature
openssl dgst -sha256 -verify /opt/secure/public_key.pem -signature financial_report.txt.sig financial_report.txt
```

**Expected Output:**
```
Verification Failure
```

**Explanation:** The signature verification fails because the file has been modified. This proves the integrity control is working.

**Why:** This demonstrates that tampering with the file after signing immediately becomes apparent through signature verification failure.

### Part 3: Availability (Ensuring Access)

**Step 14: Create Backup for Availability**

Availability ensures authorized users can always access data and systems when needed. Backups are critical:

```bash
# Create backup directory
mkdir -p /opt/secure/backups

# Restore the original file first
sed -i '$d' financial_report.txt  # Remove the tampering line

# Create a backup
cp financial_report.txt /opt/secure/backups/financial_report_backup_$(date +%Y%m%d_%H%M%S).txt

# Verify backup exists
ls -l /opt/secure/backups/
```

**Explanation:** Backups protect against data loss from hardware failures, ransomware, accidental deletion, or disasters. Without backups, any data loss becomes permanent, violating availability.

**Why:** Availability is impossible without backups. If the only copy of critical data is destroyed, authorized users cannot access it, regardless of how good your controls are.

**Step 15: Implement Redundancy for Availability**

```bash
# Create multiple copies on different storage locations
cp -r /opt/secure/documents /opt/secure/documents_backup

# Simulate file system to demonstrate redundancy
mkdir -p /mnt/secondary_storage
cp /opt/secure/documents/financial_report.txt /mnt/secondary_storage/

# Verify both copies exist
echo "Primary location:"
ls -l /opt/secure/documents/financial_report.txt

echo "Secondary location:"
ls -l /mnt/secondary_storage/financial_report.txt
```

**Explanation:** By maintaining copies of critical data in multiple locations, you ensure that data loss in one location doesn't result in unavailability. This is redundancy for availability.

**Why:** Single points of failure must be eliminated for critical systems. If data exists in only one location and that location fails, the data becomes unavailable.

**Step 16: Create Disaster Recovery Plan**

```bash
# Create a recovery procedure document
cat > /opt/secure/DISASTER_RECOVERY_PLAN.md << 'EOF'
# Disaster Recovery Plan

## Data Loss Scenario
IF: Primary financial_report.txt becomes unavailable or corrupted
THEN: Follow these recovery steps:

### Step 1: Identify the Problem
- Check if file exists: `ls -l /opt/secure/documents/financial_report.txt`
- Verify file integrity: `sha256sum -c financial_report.txt.sha256`

### Step 2: Assess Impact
- Determine when the problem started
- Identify which backup to restore from
- Calculate how much data will be lost (RPO)

### Step 3: Restore from Backup
```bash
cp /opt/secure/backups/financial_report_backup_YYYYMMDD_HHMMSS.txt /opt/secure/documents/financial_report.txt
```

### Step 4: Verify Recovery
- Check file exists
- Verify hash matches expected value
- Test file accessibility

### Step 5: Document Recovery
- Note the recovery time (RTO)
- Update backup procedures if needed
- Conduct post-incident review

## Recovery Time Objectives (RTO)
- Critical systems: 1 hour
- Important systems: 4 hours
- Standard systems: 24 hours

## Recovery Point Objectives (RPO)
- Critical data: Hourly backups
- Important data: Daily backups
- Standard data: Weekly backups
EOF

cat /opt/secure/DISASTER_RECOVERY_PLAN.md
```

**Explanation:** A disaster recovery plan documents:
- How to recognize when availability is compromised
- Steps to restore service quickly
- Time objectives for recovery
- Who is responsible for each step

**Why:** During a disaster, people are stressed and decisions must be made quickly. A documented plan ensures consistent, effective recovery procedures.

**Step 17: Implement Monitoring for Availability**

```bash
# Create a monitoring script that checks if the file is accessible
cat > /usr/local/bin/check_availability.sh << 'EOF'
#!/bin/bash

FILE="/opt/secure/documents/financial_report.txt"
LOG="/var/log/availability_monitor.log"

# Check if file exists
if [ -f "$FILE" ]; then
    TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
    SIZE=$(stat -f%z "$FILE" 2>/dev/null || stat -c%s "$FILE")
    ACCESSIBLE="YES"
    echo "[$TIMESTAMP] AVAILABLE - File size: $SIZE bytes" >> $LOG
else
    TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
    ACCESSIBLE="NO"
    echo "[$TIMESTAMP] UNAVAILABLE - File not found" >> $LOG
    # Send alert to administrator
    echo "ALERT: Financial report unavailable!" | mail -s "Availability Alert" admin@company.com 2>/dev/null || true
fi
EOF

chmod +x /usr/local/bin/check_availability.sh
```

**Explanation:** This monitoring script:
- Checks if the critical file is accessible
- Records availability status with timestamps
- Alerts administrators if the file becomes unavailable
- Enables proactive availability management

**Why:** You can't manage availability if you don't monitor it. This script provides continuous visibility into the availability status of critical data.

**Step 18: Schedule Regular Availability Monitoring**

```bash
# Add the monitoring script to cron to run every 5 minutes
sudo crontab -e

# Add this line:
# */5 * * * * /usr/local/bin/check_availability.sh

# Verify the cron job
sudo crontab -l | grep check_availability

# Check the availability logs
tail -10 /var/log/availability_monitor.log
```

**Explanation:** By scheduling the availability check every 5 minutes, you ensure continuous monitoring. Any availability issues are detected and logged within 5 minutes.

**Why:** Continuous monitoring provides early warning of availability problems, allowing quick remediation before users are affected.

### Part 4: Integrated CIA Testing

**Step 19: Comprehensive Security Test**

```bash
# Create a test script that verifies all three CIA pillars
cat > /opt/secure/cia_verification.sh << 'EOF'
#!/bin/bash

echo "====== CIA TRIAD VERIFICATION ======"
echo ""

# CONFIDENTIALITY TEST
echo "1. CONFIDENTIALITY TEST"
echo "Checking file permissions..."
PERMS=$(stat -c "%a" /opt/secure/documents/financial_report.txt)
echo "File permissions: $PERMS"
if [ "$PERMS" = "600" ]; then
    echo "✓ PASS: File is readable only by owner"
else
    echo "✗ FAIL: File has overly permissive permissions"
fi

echo "Checking encryption..."
if [ -f "/opt/secure/documents/financial_data.tar.gz.enc" ]; then
    echo "✓ PASS: Encrypted backup exists"
else
    echo "✗ FAIL: No encrypted backup found"
fi
echo ""

# INTEGRITY TEST
echo "2. INTEGRITY TEST"
echo "Verifying file integrity..."
SHA256_RESULT=$(sha256sum -c /opt/secure/documents/financial_report.txt.sha256 2>&1)
if echo "$SHA256_RESULT" | grep -q "OK"; then
    echo "✓ PASS: File integrity verified"
else
    echo "✗ FAIL: File integrity check failed"
fi

echo "Verifying digital signature..."
SIG_RESULT=$(openssl dgst -sha256 -verify /opt/secure/public_key.pem -signature /opt/secure/documents/financial_report.txt.sig /opt/secure/documents/financial_report.txt 2>&1)
if echo "$SIG_RESULT" | grep -q "Verified OK"; then
    echo "✓ PASS: Digital signature valid"
else
    echo "✗ FAIL: Digital signature verification failed"
fi
echo ""

# AVAILABILITY TEST
echo "3. AVAILABILITY TEST"
echo "Checking primary file..."
if [ -f "/opt/secure/documents/financial_report.txt" ]; then
    echo "✓ PASS: Primary file exists and accessible"
else
    echo "✗ FAIL: Primary file not accessible"
fi

echo "Checking backup copies..."
BACKUP_COUNT=$(find /opt/secure/backups -name "*.txt" | wc -l)
echo "Backup copies found: $BACKUP_COUNT"
if [ "$BACKUP_COUNT" -gt 0 ]; then
    echo "✓ PASS: Backup copies exist for recovery"
else
    echo "✗ FAIL: No backup copies found"
fi

echo "Checking secondary storage..."
if [ -f "/mnt/secondary_storage/financial_report.txt" ]; then
    echo "✓ PASS: Secondary copy exists"
else
    echo "✗ FAIL: No secondary copy found"
fi

echo ""
echo "====== CIA VERIFICATION COMPLETE ======"
EOF

chmod +x /opt/secure/cia_verification.sh

# Run the verification
/opt/secure/cia_verification.sh
```

**Explanation:** This comprehensive test verifies that all three CIA pillars are implemented and functioning:
- Confidentiality: File permissions and encryption
- Integrity: Hash verification and digital signatures
- Availability: Primary file, backups, and secondary storage

**Why:** A complete security implementation addresses all three pillars. Testing all three ensures nothing is overlooked.

## Validation Criteria

✓ **Confidentiality:**
- [ ] File permissions are 600 (owner read/write only)
- [ ] Unauthorized users receive "Permission denied" when attempting to read the file
- [ ] Encrypted backup file cannot be read without decryption
- [ ] Data classification metadata is assigned to sensitive files

✓ **Integrity:**
- [ ] Original file hash matches current hash
- [ ] Hash verification fails after any file modification
- [ ] Digital signature verification passes for unmodified files
- [ ] Digital signature verification fails for modified files

✓ **Availability:**
- [ ] Primary file is accessible to authorized users
- [ ] Backup copies exist in multiple locations
- [ ] Restore procedure successfully recovers data
- [ ] Monitoring alerts administrator if file becomes unavailable

## Expected Outcomes

After completing this lab, you will:

1. **Understand the CIA Triad:**
   - Confidentiality prevents unauthorized access to information
   - Integrity prevents unauthorized modification of data
   - Availability ensures authorized access is always possible

2. **Implement CIA Controls:**
   - Use file permissions and encryption for confidentiality
   - Use hashing and digital signatures for integrity
   - Use backups and redundancy for availability

3. **Recognize CIA Trade-offs:**
   - Understand that CIA elements sometimes conflict
   - Learn how to balance competing security needs
   - Apply organizational risk tolerance to CIA decisions

4. **Design Security Solutions:**
   - Implement complete CIA coverage for critical systems
   - Choose appropriate controls based on asset value
   - Verify all CIA pillars are addressed

## Troubleshooting Guide

**Issue:** File permissions not changing
- **Solution:** Use `sudo chmod` if you don't own the file

**Issue:** Encryption/decryption password not working
- **Solution:** Ensure you're using the exact same password for encryption and decryption

**Issue:** Hash verification failing after backup restore
- **Solution:** The hash was taken before modifications; take a new hash after restoring

**Issue:** Cron job not running
- **Solution:** Verify the script is executable and the cron syntax is correct

## Key Takeaways

**The CIA Triad is fundamental to security architecture:**
- **Confidentiality** + encryption + access controls = data secrecy
- **Integrity** + hashing + digital signatures = data accuracy
- **Availability** + backups + redundancy = data accessibility

All three pillars must be implemented for comprehensive security. Weakness in any pillar creates vulnerabilities that attackers can exploit.