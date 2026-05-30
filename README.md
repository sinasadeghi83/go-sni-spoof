# SNI-Spoofing Go

A cross-platform network utility written in Go to bypass Deep Packet Inspection (DPI) by spoofing the Server Name Indication (SNI) in TLS handshakes.

## 🚀 Objective
Many DPI systems block or throttle traffic based on the SNI (the hostname you're connecting to) visible in the initial TLS Client Hello packet. This tool intercepts your connection and injects a "fake" Client Hello (with a whitelisted SNI like `google.com`) before the real one, confusing the DPI while allowing the destination server to handle the real connection.

## 🛠 Techniques
The tool supports two primary bypass methods:

### 1. `wrong_seq` (Wrong Sequence Number)
- **Mechanism:** Injects a fake packet with a TCP sequence number that is out-of-order/outside the expected window.
- **Result:** The DPI parses the fake "safe" SNI and stops monitoring the stream. The destination server's strict TCP stack drops the invalid packet, allowing the real Client Hello that follows to establish the connection.

### 2. `ttl` (Time-To-Live)
- **Mechanism:** Injects a fake packet with a valid sequence number but a very low TTL (e.g., 5).
- **Result:** The packet reaches the DPI (usually a few hops away), which marks the connection as "safe." However, the packet expires and is dropped by a router before it ever reaches the destination server.

## 📋 Prerequisites

### Linux
- `iptables` or `nftables`
- `libnetfilter_queue` development files (usually `libnetfilter-queue-dev` on Debian/Ubuntu)
- Root/Sudo privileges.

### Windows
- `WinDivert.dll` and `WinDivert.sys` (must be in the same directory as the executable).
- Administrator privileges.

## 📥 Installation

```bash
git clone <repository-url>
cd sni-spoofing-go
go mod tidy
go build -o snispoof cmd/snispoof/main.go
```

## 📖 Usage Guide

### Linux Setup
On Linux, you must first route the desired traffic to an NFQUEUE.

1. **Route traffic to queue 1:**
   ```bash
   sudo iptables -A OUTPUT -p tcp --dport 443 -j NFQUEUE --queue-num 1
   ```

2. **Run the tool:**
   ```bash
   # Use the wrong_seq method for all port 443 traffic
   sudo ./snispoof --method wrong_seq --queue 1

   # Spoof only a specific target IP with a custom fake SNI
   sudo ./snispoof --connect-ip 1.2.3.4 --fake-sni www.bing.com --queue 1
   ```

### Windows Setup
On Windows, WinDivert handles the filtering automatically based on the provided parameters.

1. **Run as Administrator:**
   ```bash
   # Use the TTL method for a specific IP
   .\snispoof.exe --method ttl --ttl 3 --connect-ip 93.184.216.34
   ```

### 3. Relay Mode (Local Proxy)
In this mode, the tool acts as a simple TCP relay. You connect your application to the tool's local port, and it handles the connection to the remote server while performing the spoofing. This avoids complex `iptables` rules.

1. **Run the tool in relay mode:**
   ```bash
   # Listen locally on port 40443 and relay to example.com:443
   sudo ./snispoof --listen :40443 --remote example.com:443 --method wrong_seq
   ```

2. **Connect your application:**
   ```bash
   curl -v -k --resolve example.com:40443:127.0.0.1 https://example.com:40443
   ```

## ⚙️ Configuration
You can use command-line flags or a `config.json` file.

| Flag | Shorthand | Default | Description |
| :--- | :--- | :--- | :--- |
| `--method` | `-m` | `wrong_seq` | Bypass method: `wrong_seq` or `ttl` |
| `--fake-sni` | `-s` | `www.google.com` | The whitelisted SNI to show to the DPI |
| `--ttl` | `-t` | `5` | TTL value for the `ttl` method |
| `--port` | `-p` | `443` | Target port to intercept |
| `--connect-ip` | | `""` | Optional target IP to filter |
| `--listen` | `-l` | `""` | Listen address for relay mode (e.g. `:40443`) |
| `--remote` | `-r` | `""` | Remote address for relay mode (e.g. `example.com:443`) |
| `--queue` | `-q` | `1` | Linux NFQUEUE number |
| `--config` | | `""` | Path to a config file (JSON) |

### Example `config.json`
```json
{
  "method": "wrong_seq",
  "fake_sni": "www.google.com",
  "ttl": 5,
  "port": 443,
  "queue": 1
}
```

## 🏗 Architecture
- `pkg/inject`: Platform-specific packet interception (NFQUEUE for Linux, WinDivert for Windows).
- `pkg/spoof`: Logic for tracking TCP states and constructing forged TLS payloads.
- `pkg/proxy`: Placeholder for transparent proxy relay orchestration.

## ⚠️ Disclaimer
This tool is for educational and research purposes only. Use it responsibly and ensure you comply with local laws and regulations.
