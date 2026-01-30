# Network Port Scanner

A Python TCP port scanner for discovering open ports on a target host. Uses multithreading for fast scans.

**Use only on hosts you are authorized to test.** Unauthorized port scanning may be illegal.

## Requirements

- Python 3.8+
- No external dependencies (uses only the standard library)

## Usage

```bash
# Scan common ports on a host (default)
python port_scanner.py 192.168.1.1

# Scan a port range
python port_scanner.py scanme.nmap.org -p 1-1000

# Scan specific ports
python port_scanner.py 10.0.0.1 -p 80,443,8080,3389

# Longer timeout and verbose (show closed/filtered too)
python port_scanner.py 192.168.1.1 -p 1-500 -t 2 -v

# Fewer concurrent threads (quieter on the network)
python port_scanner.py 192.168.1.1 -p common -w 20
```

## Options

| Option | Description |
|--------|-------------|
| `target` | IP or hostname to scan |
| `-p`, `--ports` | `common`, single port, range (e.g. `1-1024`), or list (e.g. `80,443`) |
| `-t`, `--timeout` | Timeout per port in seconds (default: 1.0) |
| `-w`, `--workers` | Max concurrent threads (default: 100) |
| `-v`, `--verbose` | Print status for every port, not just open |

## How it works

The scanner uses **TCP connect scanning**: it attempts a normal TCP connection to each port. If the connection succeeds, the port is considered open; otherwise it is reported as closed or filtered (e.g. timeout or connection refused).

## Example output

```
Resolved scanme.nmap.org -> 45.33.32.156

Scanning 21 common ports on 45.33.32.156...
----------------------------------------
  Port    22: open (SSH)
  Port    80: open (HTTP)
  Port   992: open
  Port  31337: open
----------------------------------------
Open ports: 4
  22 (SSH)
  80 (HTTP)
  992
  31337
```

---

## Publishing to GitHub

1. **Install Git** (if needed): [git-scm.com/downloads](https://git-scm.com/downloads) — use default options and ensure "Git from the command line" is enabled.

2. **Create a new repository on GitHub**
   - Go to [github.com/new](https://github.com/new)
   - Name it (e.g. `port-scanner` or `network-port-scanner`)
   - Leave "Add a README" **unchecked** (you already have one)
   - Click **Create repository**

3. **In a terminal, from this project folder**, run:

   ```bash
   git init
   git add .
   git commit -m "Initial commit: Python network port scanner"
   git branch -M main
   git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPO_NAME.git
   git push -u origin main
   ```

   Replace `YOUR_USERNAME` and `YOUR_REPO_NAME` with your GitHub username and the repo name you chose. If GitHub asks for credentials, use a **Personal Access Token** as the password (Settings → Developer settings → Personal access tokens).
