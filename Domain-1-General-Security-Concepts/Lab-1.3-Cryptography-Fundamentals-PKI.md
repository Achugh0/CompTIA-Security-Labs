# Lab 1.3: Cryptography Fundamentals and PKI Operations

## Objective
Understand and implement core cryptographic concepts including symmetric encryption, asymmetric encryption, hashing, and Public Key Infrastructure (PKI) operations in a practical environment.

## Scenario
You are designing a secure communication system for your organization. You need to implement encryption to protect data in transit and at rest, ensure data integrity through hashing, and establish trust through PKI. This lab demonstrates how cryptographic tools work together to create a comprehensive security solution.

## Prerequisites
- Linux VM with OpenSSL installed
- Basic understanding of encryption concepts
- Familiarity with command-line operations
- 1GB disk space for certificate generation

## Detailed Steps

### Part 1: Symmetric Encryption (AES)

**Step 1: Understanding Symmetric Encryption**

```bash
# Create a sample document
echo "Confidential Business Strategy - Do Not Share" > document.txt
echo "Q2 Goals: Expand market share by 25%" >> document.txt
echo "Target Revenue: $10,000,000" >> document.txt

cat document.txt
```

**Explanation:** Symmetric encryption uses the same key for both encryption and decryption. Both parties must have the same secret key. It's fast and efficient for protecting bulk data.

**Why:** Symmetric encryption (like AES) is ideal for protecting large files because it's computationally efficient. The tradeoff is that key distribution becomes challenging - both parties need the same secret key.

**Step 2: Encrypt with AES-256**

```bash
# Encrypt the document with AES-256-CBC
openssl enc -aes-256-cbc -salt -in document.txt -out document.txt.enc -k "MySecretPassword123!"

# Verify the encrypted file
file document.txt.enc
ls -lh document.txt*
```

**Expected Output:**
```
file document.txt.enc: data
-rw-r--r-- 1 user user  105 Jun 18 12:00 document.txt
-rw-r--r-- 1 user user  144 Jun 18 12:01 document.txt.enc
```

**Explanation:** 
- The encrypted file is binary data (unreadable)
- AES-256 uses a 256-bit key derived from your password
- The `-salt` option adds random data to enhance security
- The encrypted file is typically larger than the original

**Why:** The salt prevents attackers from using pre-computed rainbow tables. Even if two users encrypt the same document with the same password, the results will be different due to different salts.

**Step 3: Demonstrate Encryption Protection**

```bash
# Show that the encrypted file is not readable
cat document.txt.enc

# Attempt to search for keywords
grep "Business" document.txt.enc
```

**Expected Output:** Garbled binary data, no readable text

**Explanation:** The encrypted data is completely unreadable. Without the correct password, attackers cannot access the plaintext.

**Why:** This demonstrates the core principle of encryption: unauthorized parties cannot access encrypted data.

**Step 4: Decrypt the File**

```bash
# Decrypt the file
openssl enc -d -aes-256-cbc -in document.txt.enc -out document.txt.dec -k "MySecurePassword123!"

# Compare original and decrypted
diff document.txt document.txt.dec
echo "Decrypted content:"
cat document.txt.dec
```

**Explanation:** Using the same password, OpenSSL derives the same key and can decrypt the file. The decrypted content matches the original.

**Why:** This verifies that symmetric encryption is reversible when you have the correct key, but impossible without it.

**Step 5: Demonstrate Wrong Password Failure**

```bash
# Attempt decryption with wrong password
openssl enc -d -aes-256-cbc -in document.txt.enc -out document_wrong.txt -k "WrongPassword123!"

# Check the result
echo "File decrypted with wrong password:"
cat document_wrong.txt
file document_wrong.txt
```

**Expected Output:** Garbled binary data that's not valid text

**Explanation:** Using the wrong password produces garbage output. There's no way to recover the original data without the correct key.

**Why:** This demonstrates that encryption security depends entirely on key/password secrecy. A strong password is essential.

### Part 2: Asymmetric Encryption (RSA)

**Step 6: Generate RSA Key Pair**

```bash
# Generate a 2048-bit RSA private key
openssl genrsa -out private_key.pem 2048

# Extract the public key from the private key
openssl rsa -in private_key.pem -pubout -out public_key.pem

# View key details
echo "\n=== Private Key ==="
head -2 private_key.pem
echo "... (encrypted key content) ..."
tail -2 private_key.pem

echo "\n=== Public Key ==="
cat public_key.pem
```

**Expected Output:**
```
-----BEGIN RSA PRIVATE KEY-----
... (base64 encoded key material)
-----END RSA PRIVATE KEY-----

-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBIgKCAQEA...
... (more base64 content)
-----END PUBLIC KEY-----
```

**Explanation:**
- Private key: Used for decryption and signing (must be kept secret)
- Public key: Used for encryption and signature verification (can be shared)
- RSA is asymmetric: keys work in pairs, one encrypts what the other decrypts

**Why:** Asymmetric encryption solves the key distribution problem. You can publicly share your public key without compromising security.

**Step 7: Encrypt Data with Public Key**

```bash
# Create message to encrypt
echo "Secret meeting at 2 PM tomorrow" > message.txt

# Encrypt with public key
openssl pkeyutl -encrypt -inkey public_key.pem -pubin -in message.txt -out message.txt.enc

# Verify encrypted file
file message.txt.enc
ls -l message.txt*
```

**Explanation:** Anyone with the public key can encrypt data, but only the owner of the private key can decrypt it.

**Why:** This enables secure communication where the sender doesn't need the receiver's secret key. The public key is sufficient for encryption.

**Step 8: Decrypt Data with Private Key**

```bash
# Decrypt with private key
openssl pkeyutl -decrypt -inkey private_key.pem -in message.txt.enc -out message.txt.dec

# Verify decryption
echo "Original:"
cat message.txt
echo "\nDecrypted:"
cat message.txt.dec
```

**Explanation:** Only the owner of the private key can decrypt data encrypted with the corresponding public key.

**Why:** This ensures confidentiality in public channels. Anyone can send you encrypted messages, but only you can read them.

### Part 3: Hashing and Digital Signatures

**Step 9: Generate File Hash**

```bash
# Create document
echo "Financial Report - Q2 2026" > report.txt
echo "Revenue: $10M" >> report.txt

# Generate different hash values
echo "=== MD5 Hash (Deprecated) ==="
md5sum report.txt

echo "\n=== SHA-1 Hash (Weak) ==="
sha1sum report.txt

echo "\n=== SHA-256 Hash (Current Standard) ==="
sha256sum report.txt

echo "\n=== SHA-512 Hash (Stronger) ==="
sha512sum report.txt
```

**Expected Output:**
```
8f4c7e9a2b1d3c5e6f7a8b9c0d1e2f3a4b5c6d7e report.txt (MD5)
3a2b1c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b report.txt (SHA-1)
ab3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b report.txt (SHA-256)
...
```

**Explanation:**
- Hashes convert data of any size to a fixed-length fingerprint
- Different algorithms produce different lengths
- Even tiny changes in input produce completely different hashes
- Hashing is one-way (cannot reverse the hash to get original data)

**Why:** Hashes are used to verify data integrity. Organizations store hashes of files and periodically recompute them to detect unauthorized changes.

**Step 10: Demonstrate Hash Sensitivity**

```bash
# Get original hash
ORIG_HASH=$(sha256sum report.txt | cut -d' ' -f1)
echo "Original hash: $ORIG_HASH"

# Modify the file slightly
echo "Revenue: $12M" >> report.txt

# Get new hash
NEW_HASH=$(sha256sum report.txt | cut -d' ' -f1)
echo "Modified hash: $NEW_HASH"

# Compare
if [ "$ORIG_HASH" = "$NEW_HASH" ]; then
    echo "Hashes match (no change)"
else
    echo "Hashes differ (file modified)"
fi
```

**Expected Output:**
```
Hashes differ (file modified)
```

**Explanation:** Adding even one character to the file completely changes the hash. This makes hashes ideal for detecting tampering.

**Why:** This demonstrates why hashes are used for integrity verification. Any modification is immediately detected.

**Step 11: Create Digital Signature**

```bash
# Restore original report
echo "Financial Report - Q2 2026" > report.txt
echo "Revenue: $10M" >> report.txt

# Sign the report with private key
openssl dgst -sha256 -sign private_key.pem report.txt -out report.txt.sig

# View signature (binary format)
file report.txt.sig
ls -l report.txt.sig

# Convert to readable format
base64 report.txt.sig > report.txt.sig.b64
echo "Signature (base64):"
head -c 100 report.txt.sig.b64
echo "..."
```

**Explanation:**
- Digital signature = hash of document encrypted with private key
- Only the signer (holder of private key) can create the signature
- Anyone with the public key can verify the signature
- Signature proves both authenticity and integrity

**Why:** Digital signatures prove who signed the document and that it hasn't been modified since signing.

**Step 12: Verify Digital Signature**

```bash
# Verify the signature
openssl dgst -sha256 -verify public_key.pem -signature report.txt.sig report.txt
```

**Expected Output:**
```
Verified OK
```

**Explanation:** The signature verifies successfully, proving:
1. The document hasn't been modified
2. The signer is the holder of the corresponding private key

**Why:** This provides non-repudiation - the signer cannot deny they signed the document.

**Step 13: Demonstrate Signature Failure After Modification**

```bash
# Tamper with the report
sed -i 's/10M/50M/' report.txt

# Attempt to verify the signature
openssl dgst -sha256 -verify public_key.pem -signature report.txt.sig report.txt
```

**Expected Output:**
```
Verification Failure
```

**Explanation:** The signature verification fails because the document has been modified.

**Why:** This proves that even small changes to the document invalidate the signature, ensuring integrity protection.

### Part 4: Public Key Infrastructure (PKI)

**Step 14: Create Self-Signed Certificate**

```bash
# Generate a certificate signing request (CSR)
openssl req -new -key private_key.pem -out server.csr -subj "/C=US/ST=California/L=San Francisco/O=MyCompany/CN=secure.example.com"

# Create self-signed certificate (valid for 365 days)
openssl x509 -req -days 365 -in server.csr -signkey private_key.pem -out server.crt

# View certificate details
openssl x509 -in server.crt -text -noout
```

**Expected Output:**
```
Certificate:
    Data:
        Version: 1 (0x0)
        Serial Number: ...
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C = US, ST = California, L = San Francisco, O = MyCompany, CN = secure.example.com
        Subject: C = US, ST = California, L = San Francisco, O = MyCompany, CN = secure.example.com
        Validity
            Not Before: Jun 18 12:00:00 2026 GMT
            Not After : Jun 18 12:00:00 2027 GMT
        Public Key Information:
            Public Key Algorithm: rsaEncryption
                RSA Public Key: (2048 bit)
```

**Explanation:**
- Certificate binds a public key to an identity
- Contains subject information (who you are)
- Includes validity dates (when the certificate is valid)
- Self-signed means the issuer and subject are the same

**Why:** Certificates enable trust establishment. When you connect to a server, you verify its certificate to ensure you're communicating with the right entity.

**Step 15: Extract Public Key from Certificate**

```bash
# Extract public key from certificate
openssl x509 -in server.crt -pubkey -noout > cert_public_key.pem

# Verify it matches the original public key
diff public_key.pem cert_public_key.pem
echo "Keys match: $?"
```

**Explanation:** Certificates contain the public key embedded in them. You can extract the public key from a certificate.

**Why:** This enables secure communication. You obtain the server's certificate, extract its public key, and use it for encryption.

**Step 16: Create Certificate Chain**

```bash
# Create CA private key
openssl genrsa -out ca_private_key.pem 2048

# Create CA self-signed certificate
openssl req -new -x509 -days 3650 -key ca_private_key.pem -out ca_cert.pem -subj "/C=US/O=MyCA/CN=Root CA"

# Create server CSR
openssl req -new -key private_key.pem -out server2.csr -subj "/C=US/CN=secure.example.com"

# Sign server CSR with CA certificate
openssl x509 -req -in server2.csr -CA ca_cert.pem -CAkey ca_private_key.pem -CAcreateserial -out server2.crt -days 365

# View certificate chain
echo "=== Server Certificate ==="
openssl x509 -in server2.crt -text -noout | grep -A2 "Issuer\|Subject"
```

**Explanation:**
- CA (Certificate Authority) signs server certificates
- Certificate chain: Root CA -> Server Certificate
- Each certificate is signed by the one above it
- Clients verify the chain up to a trusted root

**Why:** Trust is established through a chain of certificates. You trust the root CA, which signs intermediate CAs, which sign server certificates.

## Validation Criteria

✓ **Symmetric Encryption:**
- [ ] AES-256 encryption successfully encrypts a file
- [ ] Correct password can decrypt the file
- [ ] Wrong password cannot decrypt the file
- [ ] Encrypted file is binary and unreadable

✓ **Asymmetric Encryption:**
- [ ] RSA key pair is generated successfully
- [ ] Public key can encrypt data
- [ ] Private key can decrypt data
- [ ] Data encrypted with public key can only be decrypted with private key

✓ **Hashing:**
- [ ] Hash values are consistent for the same data
- [ ] Modifying data changes the hash
- [ ] Different algorithms produce different hash values
- [ ] Hash is one-way (cannot reverse to original data)

✓ **Digital Signatures:**
- [ ] Signature can be created with private key
- [ ] Signature verifies with public key
- [ ] Modifying data causes signature verification to fail
- [ ] Signature proves authenticity and integrity

✓ **PKI:**
- [ ] Self-signed certificate is created successfully
- [ ] Certificate contains correct subject and validity information
- [ ] Public key can be extracted from certificate
- [ ] Certificate chain is properly established

## Expected Outcomes

After completing this lab, you will:

1. **Understand Cryptographic Concepts:**
   - Symmetric encryption (fast, key distribution challenge)
   - Asymmetric encryption (solves key distribution, slower)
   - Hashing (one-way, for integrity verification)
   - Digital signatures (proves authenticity and integrity)

2. **Implement Cryptographic Solutions:**
   - Use AES for bulk data encryption
   - Use RSA for key distribution and authentication
   - Use hashes for integrity verification
   - Use digital signatures for non-repudiation

3. **Manage PKI:**
   - Generate and manage key pairs
   - Create and verify certificates
   - Understand certificate chains and trust models

4. **Apply Cryptography Practically:**
   - Encrypt sensitive files
   - Sign important documents
   - Verify data integrity and authenticity

## Troubleshooting Guide

**Issue:** OpenSSL not found
- **Solution:** Install with `sudo apt-get install openssl`

**Issue:** Permission denied on private key
- **Solution:** Use `chmod 600 private_key.pem` to restrict access

**Issue:** Signature verification fails unexpectedly
- **Solution:** Verify the private key and public key match with `openssl pkey -in private_key.pem -text -noout`

## Key Takeaways

**Cryptography is fundamental to modern security:**
- **Symmetric encryption** protects bulk data efficiently
- **Asymmetric encryption** solves key distribution and enables signatures
- **Hashing** detects data modification
- **Digital signatures** prove authenticity and enable non-repudiation
- **PKI** establishes trust through certificate chains

Combining these techniques creates a comprehensive cryptographic security framework.