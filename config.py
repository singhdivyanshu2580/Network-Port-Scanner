"""
Configuration settings, security limits, allowlists, and port reference data
for NetScan - Network Port Scanner.
"""

import ipaddress
import os


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DATABASE_PATH = os.path.join(INSTANCE_DIR, "scanner.db")


class Config:
    """Centralized application configuration with safe local defaults."""

    APP_NAME = "NetScan – Network Port Scanner"
    HOST = "127.0.0.1"
    PORT = int(os.environ.get("NETSCAN_PORT", 5000))
    DEBUG = False  # Never expose Flask debug mode publicly

    DATABASE_PATH = DATABASE_PATH

    # Default scan settings
    DEFAULT_TARGET = "localhost"
    MIN_PORT = 1
    MAX_PORT = 65535
    STANDARD_SCAN_START = 1
    STANDARD_SCAN_END = 1024
    MAX_CUSTOM_SCAN_PORTS = 2000

    MIN_TIMEOUT = 0.2
    MAX_TIMEOUT = 5.0
    DEFAULT_TIMEOUT = 2.5

    # Bounded concurrency to prevent socket exhaustion or CPU spikes
    MAX_WORKERS = 50

    # Simple in-memory rate limiting for scan initiation (per client IP)
    RATE_LIMIT_WINDOW_SECONDS = 60
    RATE_LIMIT_MAX_SCANS = 15

    # Server-side authorized target allowlist.
    # Additional authorized lab targets (hostnames or IPs) can be supplied via
    # the NETSCAN_ALLOWLIST environment variable (comma-separated).
    _extra_allowlist = [
        item.strip().lower()
        for item in os.environ.get("NETSCAN_ALLOWLIST", "").split(",")
        if item.strip()
    ]
    AUTHORIZED_HOSTNAMES = {"localhost", "127.0.0.1", "::1"} | set(_extra_allowlist)

    # Resolved IP networks permitted by default (loopback only unless lab IPs are added).
    # For authorized lab demonstrations on private subnets, explicitly add the lab IP/CIDR
    # to NETSCAN_ALLOWLIST or AUTHORIZED_NETWORKS below.
    AUTHORIZED_NETWORKS = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
    ]

    # Frequently used TCP ports for Quick Scan
    QUICK_SCAN_PORTS = [
        20, 21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
        443, 445, 993, 995, 1433, 1521, 3306, 3389,
        5000, 5432, 5900, 6379, 8000, 8080, 8443,
    ]


# Indicative common port -> service & security reference mappings.
# Note: Port-based service identification is indicative, not a confirmed service/version.
COMMON_PORT_DETAILS = {
    20: {
        "port_label": "20",
        "service": "FTP Data",
        "protocol": "TCP",
        "purpose": "File transfer (data channel)",
        "explanation": "Transfers file payloads during active-mode FTP sessions.",
        "risk_info": "FTP transmits data in cleartext. Verify whether encrypted alternatives such as SFTP or FTPS are enforced.",
    },
    21: {
        "port_label": "21",
        "service": "FTP",
        "protocol": "TCP",
        "purpose": "File transfer (control channel)",
        "explanation": "Handles FTP authentication commands and directory navigation.",
        "risk_info": "Cleartext credentials and anonymous login misconfigurations are common risks; prefer SFTP (port 22) where possible.",
    },
    22: {
        "port_label": "22",
        "service": "SSH",
        "protocol": "TCP",
        "purpose": "Secure remote access",
        "explanation": "Provides encrypted remote shell access, command execution, and secure file transfer (SFTP/SCP).",
        "risk_info": "Exposed SSH services are frequent brute-force targets. Enforce key-based authentication, disable root login, and restrict source IPs.",
    },
    23: {
        "port_label": "23",
        "service": "Telnet",
        "protocol": "TCP",
        "purpose": "Remote terminal access",
        "explanation": "Legacy interactive command-line protocol for remote administration.",
        "risk_info": "Transmits usernames, passwords, and session data in plaintext. Disable Telnet in favor of SSH unless required in isolated lab setups.",
    },
    25: {
        "port_label": "25",
        "service": "SMTP",
        "protocol": "TCP",
        "purpose": "Sending emails",
        "explanation": "Routes outbound and server-to-server email messages across networks.",
        "risk_info": "Improperly configured SMTP servers can act as open relays for spam or spoofing. Enforce TLS, SPF, DKIM, and relay restrictions.",
    },
    53: {
        "port_label": "53",
        "service": "DNS",
        "protocol": "TCP",
        "purpose": "Domain name resolution",
        "explanation": "Resolves domain names to IP addresses and handles DNS zone transfers over TCP.",
        "risk_info": "Misconfigured TCP port 53 may allow unauthorized DNS zone transfers (AXFR) or expose internal host records.",
    },
    80: {
        "port_label": "80",
        "service": "HTTP",
        "protocol": "TCP",
        "purpose": "Web communication",
        "explanation": "Serves unencrypted web pages, APIs, and browser traffic.",
        "risk_info": "Traffic over HTTP is unencrypted and vulnerable to interception. Redirect users to HTTPS (port 443) for sensitive interactions.",
    },
    110: {
        "port_label": "110",
        "service": "POP3",
        "protocol": "TCP",
        "purpose": "Receiving emails",
        "explanation": "Downloads email messages from a mail server to a client.",
        "risk_info": "Standard POP3 sends credentials without encryption. Prefer POP3S (port 995) with TLS enabled.",
    },
    135: {
        "port_label": "135",
        "service": "MSRPC",
        "protocol": "TCP",
        "purpose": "Microsoft RPC endpoint mapper",
        "explanation": "Coordinates Windows remote procedure call services and dynamic port allocation.",
        "risk_info": "Should not be exposed to untrusted networks; restrict access using host and perimeter firewalls.",
    },
    139: {
        "port_label": "139",
        "service": "NetBIOS-SSN",
        "protocol": "TCP",
        "purpose": "Legacy Windows file/session sharing",
        "explanation": "Supports NetBIOS session services for older Windows file and printer sharing.",
        "risk_info": "Legacy protocol susceptible to enumeration if exposed; disable if not required by legacy applications.",
    },
    143: {
        "port_label": "143",
        "service": "IMAP",
        "protocol": "TCP",
        "purpose": "Email access",
        "explanation": "Allows email clients to read and synchronize mailboxes stored on a remote server.",
        "risk_info": "Plaintext IMAP exposes credentials and messages unless STARTTLS is enforced or IMAPS (port 993) is used.",
    },
    443: {
        "port_label": "443",
        "service": "HTTPS",
        "protocol": "TCP",
        "purpose": "Secure web communication",
        "explanation": "Delivers HTTP traffic encrypted inside a TLS/SSL tunnel.",
        "risk_info": "Confirm valid TLS certificates, strong cipher suites, and modern TLS versions (TLS 1.2/1.3).",
    },
    445: {
        "port_label": "445",
        "service": "SMB",
        "protocol": "TCP",
        "purpose": "File sharing",
        "explanation": "Provides Windows network file sharing, printer access, and inter-process communication.",
        "risk_info": "High-value lateral movement target if exposed broadly. Block port 445 at network perimeters, disable SMBv1, and enforce SMB signing.",
    },
    993: {
        "port_label": "993",
        "service": "IMAPS",
        "protocol": "TCP",
        "purpose": "Encrypted email access",
        "explanation": "Provides IMAP mailbox synchronization over TLS encryption.",
        "risk_info": "Verify strong authentication controls and modern TLS configuration.",
    },
    995: {
        "port_label": "995",
        "service": "POP3S",
        "protocol": "TCP",
        "purpose": "Encrypted email retrieval",
        "explanation": "Provides POP3 email downloads wrapped in TLS encryption.",
        "risk_info": "Ensure strong passwords or MFA are enforced on mail accounts.",
    },
    1433: {
        "port_label": "1433",
        "service": "MSSQL",
        "protocol": "TCP",
        "purpose": "Microsoft SQL Server communication",
        "explanation": "Handles client and application database connections to Microsoft SQL Server.",
        "risk_info": "Database ports should remain internal to application subnets and require strong authentication and encrypted connections.",
    },
    1521: {
        "port_label": "1521",
        "service": "Oracle DB",
        "protocol": "TCP",
        "purpose": "Oracle Database listener",
        "explanation": "Accepts client connections for Oracle Database instances.",
        "risk_info": "Restrict network access to authorized application servers and monitor listener logs.",
    },
    3306: {
        "port_label": "3306",
        "service": "MySQL",
        "protocol": "TCP",
        "purpose": "Database communication",
        "explanation": "Default TCP port used by MySQL and MariaDB clients and servers.",
        "risk_info": "Should rarely be exposed externally. Bind to localhost or private subnets and enforce least-privilege accounts.",
    },
    3389: {
        "port_label": "3389",
        "service": "RDP",
        "protocol": "TCP",
        "purpose": "Remote desktop access",
        "explanation": "Provides graphical remote desktop sessions to Windows systems.",
        "risk_info": "Frequently targeted for credential stuffing and brute-force attacks. Require VPN/Zero-Trust access, NLA, and MFA.",
    },
    5000: {
        "port_label": "5000",
        "service": "Flask / Dev HTTP",
        "protocol": "TCP",
        "purpose": "Local web application development",
        "explanation": "Common default port for Flask, Python development servers, and UPnP services.",
        "risk_info": "Development servers should remain bound to 127.0.0.1 and never run with debug mode enabled in production.",
    },
    5432: {
        "port_label": "5432",
        "service": "PostgreSQL",
        "protocol": "TCP",
        "purpose": "Database communication",
        "explanation": "Default listener port for PostgreSQL relational database servers.",
        "risk_info": "Limit access via pg_hba.conf and firewall rules; enforce TLS and strong role-based access control.",
    },
    5900: {
        "port_label": "5900",
        "service": "VNC",
        "protocol": "TCP",
        "purpose": "Remote graphical desktop sharing",
        "explanation": "Transmits screen updates and input events for Virtual Network Computing.",
        "risk_info": "Often lacks strong encryption by default; tunnel VNC over SSH or VPN and use strong authentication.",
    },
    6379: {
        "port_label": "6379",
        "service": "Redis",
        "protocol": "TCP",
        "purpose": "In-memory data store",
        "explanation": "Used by Redis for caching, message brokering, and key-value storage.",
        "risk_info": "Historically ships with minimal access restrictions if misconfigured; bind to localhost and require ACL/password auth.",
    },
    8000: {
        "port_label": "8000",
        "service": "HTTP Alt / Dev",
        "protocol": "TCP",
        "purpose": "Alternative web server port",
        "explanation": "Frequently used by Django, FastAPI, and internal web tooling.",
        "risk_info": "Ensure non-production services are not inadvertently exposed outside the host or authorized lab network.",
    },
    8080: {
        "port_label": "8080",
        "service": "HTTP Alternate",
        "protocol": "TCP",
        "purpose": "Alternative web service",
        "explanation": "Commonly used for HTTP proxies, reverse proxies, Tomcat, and secondary web apps.",
        "risk_info": "Verify whether administrative interfaces or unencrypted APIs are accessible and enforce authentication and TLS.",
    },
    8443: {
        "port_label": "8443",
        "service": "HTTPS Alternate",
        "protocol": "TCP",
        "purpose": "Alternative encrypted web service",
        "explanation": "Used for HTTPS administrative consoles and secondary TLS web applications.",
        "risk_info": "Validate TLS certificate trust, restrict admin portals, and monitor authentication logs.",
    },
}


# Ordered educational entries for the Port Reference module (includes all 14 required items)
PORT_REFERENCE_LIST = [
    {
        "port": "20/21",
        "service": "FTP",
        "protocol": "TCP",
        "purpose": "File transfer",
        "explanation": "File Transfer Protocol uses port 21 for control commands and port 20 for active-mode data transfers.",
        "security_considerations": "Credentials and file contents travel in plaintext. Replace with SFTP or FTPS and disable anonymous access.",
    },
    {
        "port": "22",
        "service": "SSH",
        "protocol": "TCP",
        "purpose": "Secure remote access",
        "explanation": "Secure Shell encrypts remote administrative sessions, tunneling, and file transfers (SCP/SFTP).",
        "security_considerations": "Use SSH keys instead of passwords, disable root login, keep OpenSSH patched, and monitor failed logins.",
    },
    {
        "port": "23",
        "service": "Telnet",
        "protocol": "TCP",
        "purpose": "Remote terminal access",
        "explanation": "An unencrypted text-based terminal protocol used on legacy network hardware and systems.",
        "security_considerations": "All keystrokes and passwords can be sniffed on the network. Disable Telnet and migrate to SSH.",
    },
    {
        "port": "25",
        "service": "SMTP",
        "protocol": "TCP",
        "purpose": "Sending emails",
        "explanation": "Simple Mail Transfer Protocol relays outgoing messages between mail servers.",
        "security_considerations": "Prevent open mail relays, enforce STARTTLS, and configure SPF, DKIM, and DMARC records.",
    },
    {
        "port": "53",
        "service": "DNS",
        "protocol": "TCP/UDP",
        "purpose": "Domain name resolution",
        "explanation": "Translates human-readable hostnames to IP addresses; TCP 53 is used for large responses and zone transfers.",
        "security_considerations": "Restrict zone transfers (AXFR) to authorized secondary servers and enable DNSSEC where appropriate.",
    },
    {
        "port": "80",
        "service": "HTTP",
        "protocol": "TCP",
        "purpose": "Web communication",
        "explanation": "Hypertext Transfer Protocol serves standard unencrypted web pages and REST endpoints.",
        "security_considerations": "Vulnerable to eavesdropping and tampering in transit. Redirect traffic to HTTPS (port 443).",
    },
    {
        "port": "110",
        "service": "POP3",
        "protocol": "TCP",
        "purpose": "Receiving emails",
        "explanation": "Post Office Protocol v3 retrieves messages from a remote mail server to a local client.",
        "security_considerations": "Transmits authentication in cleartext by default. Enforce TLS (POP3S on port 995).",
    },
    {
        "port": "143",
        "service": "IMAP",
        "protocol": "TCP",
        "purpose": "Email access",
        "explanation": "Internet Message Access Protocol synchronizes folders and messages across multiple devices.",
        "security_considerations": "Avoid unencrypted logins; require STARTTLS or IMAPS (port 993) with strong account security.",
    },
    {
        "port": "443",
        "service": "HTTPS",
        "protocol": "TCP",
        "purpose": "Secure web communication",
        "explanation": "HTTP layered over TLS/SSL to guarantee confidentiality, integrity, and server identity.",
        "security_considerations": "Maintain valid certificates, disable deprecated SSL/TLS 1.0/1.1 protocols, and use HSTS.",
    },
    {
        "port": "445",
        "service": "SMB",
        "protocol": "TCP",
        "purpose": "File sharing",
        "explanation": "Server Message Block enables shared access to files, printers, and named pipes on Windows networks.",
        "security_considerations": "Never expose to the public internet. Disable SMBv1, enable SMB signing, and segment internal access.",
    },
    {
        "port": "3306",
        "service": "MySQL",
        "protocol": "TCP",
        "purpose": "Database communication",
        "explanation": "Standard TCP port for MySQL and MariaDB relational database client connections.",
        "security_considerations": "Bind only to localhost or trusted internal networks, use strong passwords, and enforce TLS.",
    },
    {
        "port": "3389",
        "service": "RDP",
        "protocol": "TCP",
        "purpose": "Remote desktop access",
        "explanation": "Remote Desktop Protocol allows interactive GUI access to Windows workstations and servers.",
        "security_considerations": "High-risk if internet-facing. Place behind a VPN, enable Network Level Authentication (NLA), and require MFA.",
    },
    {
        "port": "5432",
        "service": "PostgreSQL",
        "protocol": "TCP",
        "purpose": "Database communication",
        "explanation": "Primary TCP listener port for PostgreSQL database connections.",
        "security_considerations": "Restrict client IP ranges in pg_hba.conf, use SCRAM-SHA-256 auth, and encrypt connections.",
    },
    {
        "port": "8080",
        "service": "HTTP Alternate",
        "protocol": "TCP",
        "purpose": "Alternative web service",
        "explanation": "Frequently hosts proxy servers, application containers, or secondary HTTP web applications.",
        "security_considerations": "Check for exposed admin consoles or default credentials and place behind an authenticated HTTPS proxy.",
    },
]
