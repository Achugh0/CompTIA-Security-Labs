# Lab 1.1: Security Controls Classification and Implementation

## Objective
Understand and implement the three main categories of security controls (preventive, detective, and corrective) by setting up a practical security control environment that demonstrates how each control type works together to protect an organization's assets.

## Scenario
You are a security administrator tasked with implementing a multi-layered security control strategy for a small organization. You need to design and implement controls at each layer, then test them to verify they function correctly. This lab demonstrates how different control types work in conjunction to prevent, detect, and respond to security incidents.

## Prerequisites
- Linux VM (Ubuntu 22.04 LTS)
- Windows VM (Windows Server 2022 or Windows 10)
- Administrative access to both systems
- Basic understanding of firewall concepts
- Familiarity with user account management
- Access to SSH and RDP protocols

## Lab Setup

### Environment Configuration
1. Configure a lab network with two VMs
2. Ensure both VMs can communicate via network
3. Set up a local user account system for testing

## Detailed Steps

### Part 1: Preventive Controls Implementation

**Step 1: Configure Host-Based Firewall (Preventive Control)**

```bash
# On Linux VM (Ubuntu)
sudo ufw enable
```

**Explanation:** The Uncomplicated Firewall (UFW) is a preventive control that blocks unauthorized network traffic *before* it reaches the system. By enabling UFW, you're establishing the first line of defense. Preventive controls stop security incidents from occurring in the first place.

**Why:** Preventive controls are the most cost-effective because they stop threats before they can cause damage. A firewall prevents unauthorized connections by filtering traffic based on predefined rules.

**Step 2: Set Firewall Rules**

```bash
# Block all incoming connections by default
sudo ufw default deny incoming
# Allow outgoing connections
sudo ufw default allow outgoing
# Allow SSH on port 22
sudo ufw allow 22/tcp
# Allow HTTP on port 80
sudo ufw allow 80/tcp
# Allow HTTPS on port 443
sudo ufw allow 443/tcp
```

**Explanation:** These rules establish a whitelist-based approach to traffic. By default denying everything and explicitly allowing only necessary services, you implement the principle of least privilege. Only traffic matching specific criteria (ports 22, 80, 443) is permitted.

**Why:** This follows the "deny by default, allow by exception" principle, which is a preventive security best practice. It reduces your attack surface significantly.

**Step 3: Verify Firewall Status**

```bash
sudo ufw status verbose
```

**Expected Output:**
```
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), allow (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
80/tcp                     ALLOW       Anywhere
443/tcp                    ALLOW       Anywhere
22/tcp (v6)                ALLOW       Anywhere (v6)
80/tcp (v6)                ALLOW       Anywhere (v6)
443/tcp (v6)               ALLOW       Anywhere (v6)
```

**Explanation:** This output confirms your preventive controls are active. The firewall is now preventing unauthorized traffic from reaching your system.

**Step 4: Implement Account Lockout Policy (Preventive Control)**

On Linux, configure PAM (Pluggable Authentication Modules) to lock accounts after failed login attempts:

```bash
# Edit PAM configuration
sudo nano /etc/pam.d/common-auth
```

Add this line near the beginning:
```
auth required pam_tally2.so onerr=fail audit silent deny=3 unlock_time=600
```

**Explanation:** This preventive control locks accounts for 10 minutes (600 seconds) after 3 failed login attempts. This prevents brute force password attacks by automatically disabling an account under attack, stopping the attacker from continuing their attempt.

**Why:** Brute force attacks require multiple attempts. By automatically locking accounts after failed attempts, you prevent attackers from systematically trying passwords against valid accounts.

**Step 5: Verify Account Lockout**

```bash
# Check current tally (failed attempts)
sudo pam_tally2
```

**Explanation:** This command shows which accounts have accumulated failed login attempts. It helps you understand the preventive control's status.

### Part 2: Detective Controls Implementation

**Step 6: Enable System Logging (Detective Control)**

Detective controls don't prevent incidents but identify them as they occur or shortly after. They're the security cameras of IT security.

```bash
# Enable rsyslog if not already running
sudo systemctl status rsyslog
# Start if not running
sudo systemctl start rsyslog
# Enable on boot
sudo systemctl enable rsyslog
```

**Explanation:** Rsyslog is a detective control that logs all system events. These logs create an audit trail that allows you to detect when security incidents occur, who was involved, and what happened. Without logging, you wouldn't know an attack occurred.

**Why:** "If it's not logged, it didn't happen" is a security principle. Detective controls create evidence of security events, enabling incident investigation and legal compliance.

**Step 7: Configure SSH Login Monitoring**

```bash
# View SSH authentication logs
sudo tail -f /var/log/auth.log | grep sshd
```

**Explanation:** SSH logs record all authentication attempts (successful and failed). By monitoring this log file, you can detect unauthorized access attempts in real-time or during investigations. Each log entry shows timestamp, username, IP address, and success/failure status.

**Why:** SSH is a common attack vector. By logging all SSH attempts, you create a detective control that identifies when someone is trying to gain unauthorized access to your system.

**Step 8: Generate a Failed Login Event**

In another terminal, attempt to SSH with wrong credentials:

```bash
ssh wronguser@localhost
# When prompted, enter a wrong password
```

**Back in the monitoring terminal, you should see:**
```
Jun 18 10:45:23 ubuntu sshd[2341]: Invalid user wronguser from 127.0.0.1 port 54321
Jun 18 10:45:25 ubuntu sshd[2341]: Received disconnect from 127.0.0.1 port 54321 [preauth]
```

**Explanation:** These log entries are evidence that the detective control detected an unauthorized access attempt. The logs include:
- Timestamp: when the attempt occurred
- Process: sshd (SSH daemon)
- Event: "Invalid user" showing an authentication failure
- Source: IP address and port of the attacker
- Process ID: 2341 for tracking this specific event

**Why:** This log entry proves your detective control is working. It captures evidence of the attack attempt for later investigation and analysis.

**Step 9: Set Up Intrusion Detection with Fail2Ban (Detective Control)**

Fail2Ban detects attack patterns and can trigger corrective actions:

```bash
# Install Fail2Ban
sudo apt-get update
sudo apt-get install -y fail2ban

# Start the service
sudo systemctl start fail2ban
sudo systemctl enable fail2ban
```

**Explanation:** Fail2Ban is a detective control that monitors log files for patterns indicating attacks (like multiple failed SSH login attempts). It bridges between detection and response by automatically triggering corrective actions.

**Why:** Fail2Ban automates the detection process, monitoring thousands of log entries for suspicious patterns that humans might miss.

**Step 10: Configure Fail2Ban for SSH Protection**

```bash
# Create a local Fail2Ban configuration
sudo nano /etc/fail2ban/jail.local
```

Add the following configuration:

```
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 3

[sshd]
enabled = true
port = ssh
logpath = /var/log/auth.log
```

**Explanation:**
- `bantime = 3600`: Ban IP addresses for 1 hour (3600 seconds)
- `findtime = 600`: Look back 10 minutes for failed attempts
- `maxretry = 3`: Ban after 3 failed attempts within the time window
- This configuration makes Fail2Ban a detective control that identifies attack patterns

**Why:** These thresholds are tuned to detect brute force attacks while avoiding false positives. A legitimate user might mistype their password once or twice, but three failures in 10 minutes indicates an attack.

**Step 11: Verify Fail2Ban Status**

```bash
# Restart Fail2Ban with new configuration
sudo systemctl restart fail2ban

# Check Fail2Ban status
sudo fail2ban-client status

# Check specifically for sshd
sudo fail2ban-client status sshd
```

**Expected Output:**
```
Status for the jail: sshd
|- Filter
|  |- Currently failed: 0
|  |- Total failed: 0
|  `- File list:   /var/log/auth.log
`- Actions
   |- Currently banned: 0
   |- Total banned: 0
   `- IP list:
```

**Explanation:** This output shows Fail2Ban is actively monitoring SSH authentication attempts. The detective control is watching for attack patterns.

### Part 3: Corrective Controls Implementation

**Step 12: Configure Automated Response to Attacks (Corrective Control)**

Corrective controls respond to detected security incidents, limiting damage and restoring normal operations.

```bash
# Fail2Ban is already configured for corrective action
# When it detects an attack pattern, it automatically:
# 1. Blocks the attacking IP address in the firewall
# 2. Prevents further connection attempts

# You can manually ban an IP to test this:
sudo fail2ban-client set sshd banip 192.168.1.100

# Verify the IP is banned
sudo fail2ban-client status sshd
```

**Explanation:** When Fail2Ban detects 3 failed SSH attempts within 10 minutes, it automatically runs a firewall rule to block that IP address. This is a corrective control because it responds to a detected threat by taking action to prevent further harm.

**Why:** Corrective controls stop attacks in progress. While detective controls identify threats, corrective controls actually stop them from continuing.

**Step 13: Create a Corrective Script for Account Lockout**

```bash
# Create a script that responds to attack detection
sudo nano /usr/local/bin/lock_account.sh
```

Add the following script:

```bash
#!/bin/bash
# Corrective control script: Lock account under attack

ACCOUNT=$1
LOCK_TIME=${2:-3600}

echo "[CORRECTIVE ACTION] Locking account $ACCOUNT for $LOCK_TIME seconds"
echo "Reason: Suspected brute force attack"

# Lock the account
sudo usermod -L $ACCOUNT

# Log the corrective action
echo "$(date): Account $ACCOUNT locked due to brute force attack" >> /var/log/security-corrective-actions.log

# Schedule unlock after specified time
(sleep $LOCK_TIME && sudo usermod -U $ACCOUNT && echo "$(date): Account $ACCOUNT automatically unlocked" >> /var/log/security-corrective-actions.log) &
```

Make it executable:

```bash
sudo chmod +x /usr/local/bin/lock_account.sh
```

**Explanation:** This script demonstrates a corrective control by:
1. Locking the account when an attack is detected
2. Logging the corrective action for audit purposes
3. Automatically unlocking after the specified time period

This prevents the attacker from using the compromised account while allowing the legitimate user's access to be restored automatically.

**Why:** Corrective controls must be proportionate and reversible. Permanently disabling accounts would be excessive; automatically restoring access prevents long-term denial of service to legitimate users.

**Step 14: Test the Corrective Control**

Simulate an attack by attempting multiple failed logins:

```bash
# In one terminal, monitor Fail2Ban
sudo tail -f /var/log/fail2ban.log

# In another terminal, attempt multiple failed SSH logins
for i in {1..5}; do
  sshd wrong_password 2>/dev/null || true
  sleep 2
done
```

Watch the Fail2Ban logs to see the corrective action being triggered:

```
2026-06-18 10:50:23,456 fail2ban.actions [2341]: NOTICE [sshd] Ban 127.0.0.1
2026-06-18 10:50:23,457 fail2ban.filter [2342]: Found 127.0.0.1 - 2026-06-18 10:50:23
```

**Explanation:** These log entries show:
1. The detector identified the attack pattern
2. The corrective action banned the IP address
3. The attack was stopped automatically

**Why:** Testing corrective controls verifies they actually work when needed. In a real security incident, discovering that your corrective controls don't function would be catastrophic.

**Step 15: Verify the Corrective Action**

```bash
# Check which IPs are currently banned
sudo fail2ban-client status sshd

# Attempt to SSH from the banned IP (you'll get connection refused)
ssh user@localhost
```

**Expected Result:** Connection refused, proving the corrective control is blocking the attacker.

### Part 4: Integrated Control Testing

**Step 16: Demonstrate Complete Control Chain**

```bash
# View the complete control lifecycle in logs
echo "=== PREVENTIVE CONTROLS ==="
echo "Firewall Rules:"
sudo ufw status

echo -e "\n=== DETECTIVE CONTROLS ==="
echo "Failed Login Attempts:"
sudo grep "Failed password" /var/log/auth.log | tail -5

echo -e "\n=== CORRECTIVE CONTROLS ==="
echo "Currently Banned IPs:"
sudo fail2ban-client status sshd | grep "IP list" -A 5
```

**Explanation:** This demonstrates how the three control types work together:
1. Preventive (Firewall) stops most unauthorized traffic
2. Detective (Logging) identifies when attacks bypass preventive controls
3. Corrective (Fail2Ban) responds to detected attacks by stopping the attacker

**Why:** No single control is 100% effective. The defense-in-depth approach uses multiple control types to create overlapping protection.

## Validation Criteria

✓ **Preventive Controls:**
- [ ] UFW firewall is enabled and showing active status
- [ ] Default policy is deny incoming, allow outgoing
- [ ] SSH, HTTP, and HTTPS ports are explicitly allowed
- [ ] Account lockout policy is configured and active
- [ ] Attempting to connect to blocked ports results in connection timeout

✓ **Detective Controls:**
- [ ] Rsyslog is running and logging system events
- [ ] SSH authentication attempts (both successful and failed) appear in /var/log/auth.log
- [ ] Fail2Ban is running and monitoring SSH logs
- [ ] Failed login attempts are detected and logged with timestamp and source IP

✓ **Corrective Controls:**
- [ ] Fail2Ban bans attacking IPs after detecting multiple failed attempts
- [ ] Banned IPs are blocked from further SSH connection attempts
- [ ] Corrective actions are logged for audit purposes
- [ ] Ban duration is enforced (temporary bans expire after configured time)

## Expected Outcomes

After completing this lab, you will:

1. **Understand Control Categories:**
   - Preventive controls stop attacks before they happen
   - Detective controls identify attacks as they occur
   - Corrective controls respond to detected attacks

2. **Practical Implementation Skills:**
   - Configure firewalls for preventive protection
   - Set up logging for detection capabilities
   - Implement automated response mechanisms

3. **Defense-in-Depth Concept:**
   - Recognize that no single control is sufficient
   - Understand how multiple control types work together
   - Apply layered security principles

4. **Real-World Application:**
   - Design security controls for organizational environments
   - Select appropriate control types for different threats
   - Evaluate control effectiveness through testing

## Troubleshooting Guide

**Issue:** UFW commands require sudo
- **Solution:** All firewall commands must be run with sudo privileges

**Issue:** Fail2Ban not detecting attacks
- **Solution:** Verify rsyslog is running and SSH is logging to /var/log/auth.log

**Issue:** Cannot SSH after configuring firewall
- **Solution:** Verify port 22 is allowed in firewall rules with `sudo ufw status`

**Issue:** Account lockout not working
- **Solution:** Verify PAM configuration file syntax and restart SSH service

## Security Notes

- These labs demonstrate controls in a safe, isolated environment
- In production, implement controls according to your organization's risk tolerance
- Regular testing of controls ensures they function when needed
- Document all control configurations for compliance and audit purposes

## Key Takeaways

**Security is a three-part process:**
1. **Prevent** attacks from occurring (preventive controls)
2. **Detect** attacks that bypass prevention (detective controls)
3. **Respond** to detected attacks (corrective controls)

By understanding and implementing all three types, you create a comprehensive security posture that addresses the complete lifecycle of security incidents.