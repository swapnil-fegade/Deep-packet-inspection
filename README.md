# DPI Engine - Deep Packet Inspection System (Java)

This document explains **everything** about this project - from basic networking concepts to the complete code architecture. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?** 
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Session ID: [list]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
│             │     │ - Classify  │     └─────────────┘
│             │     │ - Block     │
│             │     │ - Report    │
└─────────────┘     └─────────────┘
```

### Two Versions

| Version | File | Use Case |
|---------|------|----------|
| Simple (Single-threaded) | `java/src/packetanalyzer/MainWorking.java` | Learning, small captures |
| Multi-threaded | `java/src/packetanalyzer/MainDpi.java` | Production, large captures |

---

## 4. File Structure

```
packet_analyzer/
├── java/
│   ├── bin/                        # Compiled class files
│   └── src/
│       └── packetanalyzer/
│           ├── MainAnalyzer.java   # ★ VERBOSE PACKET ANALYZER ★
│           ├── MainSimple.java     # ★ BASIC SNI EXTRACTOR ★
│           ├── MainWorking.java    # ★ SINGLE-THREADED ENGINE ★
│           ├── MainDpi.java        # ★ MULTI-THREADED ENGINE ★
│           ├── types/
│           │   ├── FiveTuple.java          - Flow/connection identifier
│           │   ├── AppType.java            - Application classification enum
│           │   ├── ConnectionState.java    - Connection state enum
│           │   ├── PacketAction.java       - Packet action enum
│           │   ├── Connection.java         - Flow statistics tracker
│           │   ├── PacketJob.java          - Queued packet description
│           │   └── DPIStats.java           - Aggregated statistics
│           ├── parser/
│           │   ├── ParsedPacket.java       - Extracted header structures
│           │   └── PacketParser.java       - Binary packet header parser (Ethernet, IPv4, TCP, UDP)
│           ├── reader/
│           │   ├── PcapGlobalHeader.java   - PCAP file global header representation
│           │   ├── PcapPacketHeader.java   - Individual PCAP packet header
│           │   ├── RawPacket.java          - Container for raw packet headers & bytes
│           │   └── PcapReader.java         - Binary PCAP reader (handles endianness)
│           ├── extractor/
│           │   ├── SNIExtractor.java       - TLS Client Hello parser
│           │   ├── HTTPHostExtractor.java  - HTTP Host header parser
│           │   ├── DNSExtractor.java       - DNS query hostname extractor
│           │   └── QUICSNIExtractor.java   - QUIC Initial SNI finder
│           ├── rules/
│           │   └── RuleManager.java        - Blocked IPs/Apps/Domains (thread-safe)
│           ├── tracker/
│           │   ├── ConnectionTracker.java  - Single-threaded flow tracking map
│           │   └── GlobalConnectionTable.java - Global aggregator for tracker statistics
│           ├── engine/
│           │   ├── LoadBalancer.java       - Dispatch packets to FP queues using consistent hashing
│           │   ├── LBManager.java          - Manages load balancer threads
│           │   ├── FastPathProcessor.java  - Main worker thread (tracker, rules, extraction)
│           │   ├── FPManager.java          - Manages FP worker threads
│           │   ├── DPIEngine.java          - Orchestrator for reader, LB, FP, and writer
│           │   ├── ThreadSafeQueue.java    - Queue wrapper around LinkedBlockingQueue
│           │   └── PacketOutputCallback.java - Callback interface for packet forwarding
│           └── utils/
│               └── ByteUtils.java          - Hex rendering, LE/BE reading, IP conversion
│
├── generate_test_pcap.py           # Creates test data
├── test_dpi.pcap                   # Sample capture with various traffic
└── README.md                       # This file!
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `MainWorking.java`:

### Step 1: Read PCAP File

```java
PcapReader reader = new PcapReader();
reader.open("capture.pcap");
```

**What happens:**
1. Open the file in binary mode via `BufferedInputStream`.
2. Read the 24-byte global header (magic number, version, etc.).
3. Verify if it's a valid PCAP file and determine endianness.

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```java
RawPacket raw = new RawPacket();
while (reader.readNextPacket(raw)) {
    // raw.data contains the packet bytes
    // raw.header contains timestamp and length
}
```

**What happens:**
1. Read 16-byte packet header.
2. Read N bytes of packet data (N = header.inclLen).
3. Return false when no more packets.

### Step 3: Parse Protocol Headers

```java
ParsedPacket parsed = new ParsedPacket();
PacketParser.parse(raw, parsed);
```

**What happens (in PacketParser.java):**

```
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header  
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.srcMac     = "00:11:22:33:44:55"
parsed.destMac    = "aa:bb:cc:dd:ee:ff"
parsed.srcIp      = "192.168.1.100"
parsed.destIp     = "172.217.14.206"
parsed.srcPort    = 54321
parsed.destPort   = 443
parsed.protocol   = 6 (TCP)
parsed.hasTcp     = true
```

**Parsing the Ethernet Header (14 bytes):**
```
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

**Parsing the IP Header (20+ bytes):**
```
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 8:      TTL (Time To Live)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12-15: Source IP (read as Little Endian for internal consistency)
Bytes 16-19: Destination IP
```
**Parsing the TCP Header (20+ bytes):**
```
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (header length)
Byte 13:     Flags (SYN, ACK, FIN, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```java
FiveTuple tuple = new FiveTuple(
    ByteUtils.parseIP(parsed.srcIp),
    ByteUtils.parseIP(parsed.destIp),
    parsed.srcPort,
    parsed.destPort,
    parsed.protocol
);

Flow flow = flows.get(tuple); // Get or create
```

**What happens:**
- The flow table is a Hash Map: `FiveTuple → Flow`.
- If this 5-tuple exists, we get the existing flow.
- If not, a new flow is created.
- All packets with the same 5-tuple share the same flow.

### Step 5: Extract SNI (Deep Packet Inspection)

```java
// For HTTPS traffic (port 443)
if (parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 5) {
    byte[] payload = new byte[parsed.payloadLength];
    System.arraycopy(raw.data, parsed.payloadOffset, payload, 0, parsed.payloadLength);
    
    Optional<String> sni = SNIExtractor.extract(payload, parsed.payloadLength);
    if (sni.isPresent()) {
        flow.sni = sni.get();
        flow.appType = AppType.sniToAppType(sni.get());
    }
}
```

**What happens (in SNIExtractor.java):**

1. **Check if it's a TLS Client Hello:**
   ```
   Byte 0: Content Type = 0x16 (Handshake) ✓
   Byte 5: Handshake Type = 0x01 (Client Hello) ✓
   ```

2. **Navigate to Extensions:**
   ```
   Skip: Version, Random, Session ID, Cipher Suites, Compression
   ```

3. **Find SNI Extension (type 0x0000):**
   ```
   Extension Type: 0x0000 (SNI)
   Extension Length: N
   SNI List Length: M
   SNI Type: 0x00 (hostname)
   SNI Length: L
   SNI Value: "www.youtube.com"  ← We extract THIS!
   ```

4. **Map SNI to App Type:**
   ```java
   // In AppType.java
   if (lowerSni.contains("youtube")) {
       return AppType.YOUTUBE;
   }
   ```

### Step 6: Check Blocking Rules

```java
if (rules.isBlocked(tuple.srcIp, flow.appType, flow.sni)) {
    flow.blocked = true;
}
```

**What happens:**
```java
// Check IP blacklist
if (blockedIps.contains(srcIp)) return true;

// Check app blacklist
if (blockedApps.contains(app)) return true;

// Check domain blacklist (substring match)
for (String dom : blockedDomains) {
    if (sni.contains(dom)) return true;
}

return false;
```

### Step 7: Forward or Drop

```java
if (flow.blocked) {
    dropped++;
    // Don't write to output
} else {
    forwarded++;
    // Write packet header and data to output stream
    output.write(packetHeaderBytes);
    output.write(raw.data);
}
```

### Step 8: Generate Report

After processing all packets:
```java
// Count apps and print report
"YouTube: 150 packets (15%)"
"Facebook: 80 packets (8%)"
...
```

---

## 6. The Journey of a Packet (Multi-threaded Version)

The multi-threaded version (`MainDpi.java` / `DPIEngine.java`) adds **parallelism** for high performance:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
               ┌──────────────┴──────────────┐
               │  hash(5-tuple) % num_lbs    │
               ▼                             ▼
     ┌─────────────────┐           ┌─────────────────┐
     │  LB0 Thread     │           │  LB1 Thread     │
     │  (Load Balancer)│           │  (Load Balancer)│
     └────────┬────────┘           └────────┬────────┘
              │                             │
       ┌──────┴──────┐               ┌──────┴──────┐
       │hash % 2     │               │hash % 2     │
       ▼             ▼               ▼             ▼
 ┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
 │FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
 │(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
 └─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
       │            │              │            │
       └────────────┴──────────────┴────────────┘
                           │
                           ▼
               ┌───────────────────────┐
               │   Output Queue        │
               └───────────┬───────────┘
                           │
                           ▼
               ┌───────────────────────┐
               │  Output Writer Thread │
               │  (writes to PCAP)     │
               └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute work across FPs.
2. **Fast Paths (FPs):** Do the actual DPI processing.
3. **Consistent Hashing:** Same 5-tuple always goes to same FP.

**Why consistent hashing matters:**
```
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN):         hash → FP2
Packet 2 (SYN-ACK):     hash → FP2  (same FP!)
Packet 3 (Client Hello): hash → FP2  (same FP!)
Packet 4 (Data):        hash → FP2  (same FP!)

All packets of this connection go to FP2.
FP2 can track the flow state correctly.
```

### Detailed Flow

#### Step 1: Reader Thread

```java
// Main thread reads PCAP
while (reader.readNextPacket(raw)) {
    PacketJob job = createPacketJob(raw, parsed, packetId++);
    
    // Hash to select Load Balancer
    LoadBalancer lb = lbManager.getLBForPacket(job.tuple);
    
    // Push to LB's queue
    lb.getInputQueue().push(job);
}
```

#### Step 2: Load Balancer Thread

```java
@Override
public void run() {
    while (running.get()) {
        Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
        if (jobOpt.isEmpty()) continue;
        
        PacketJob job = jobOpt.get();
        
        // Hash to select Fast Path
        int fpIndex = selectFP(job.tuple); // (int) Long.remainderUnsigned(hash, numFps)
        
        // Push to FP's queue
        fpQueues.get(fpIndex).push(job);
    }
}
```

#### Step 3: Fast Path Thread

```java
@Override
public void run() {
    while (running.get()) {
        Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
        if (jobOpt.isEmpty()) {
            connTracker.cleanupStale(300000L);
            continue;
        }
        
        PacketJob job = jobOpt.get();
        
        // Look up flow (each FP has its own flow table)
        Connection conn = connTracker.getOrCreateConnection(job.tuple);
        
        // Classify (SNI/HTTP Host extraction)
        inspectPayload(job, conn);
        
        // Check rules
        PacketAction action = checkRules(job, conn);
        
        // Forward/Drop
        if (action == PacketAction.DROP) {
            packetsDropped.incrementAndGet();
        } else {
            outputCallback.onOutput(job, action); // Pushes to output queue
        }
    }
}
```

#### Step 4: Output Writer Thread

```java
private void outputThreadFunc() {
    while (running.get() || !outputQueue.isEmpty()) {
        Optional<PacketJob> jobOpt = outputQueue.popWithTimeout(100);
        if (jobOpt.isPresent()) {
            writeOutputPacket(jobOpt.get(), outputBigEndian);
        }
    }
}
```

---

## 7. Deep Dive: Each Component

### `PcapReader.java`

- **Purpose**: Read PCAP files byte-by-byte with correct endianness checking.
- **Key structures**:
  - `PcapGlobalHeader`: Represents the 24-byte file header (magic number `0xa1b2c3d4` or swapped `0xd4c3b2a1`).
  - `PcapPacketHeader`: Represents the 16-byte header containing milliseconds timestamp, original length, and captured length.
  - `RawPacket`: Holds a packet header and raw data byte array.

### `PacketParser.java`

- **Purpose**: Extract protocol fields from raw byte offsets.
- **Important concepts**:
  Since Java does not support pointer-to-struct casts, headers are parsed using bitwise shifts and masks on byte indices:
  ```java
  // Read Big-Endian 16-bit integer (e.g. source/destination port)
  public static int readUint16BE(byte[] data, int offset) {
      return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
  }
  ```

### `SNIExtractor.java`

- **Purpose**: Walks the TLS handshake byte array.
- **Protocol offsets**:
  - Validates record Content Type is `0x16` (Handshake) and Type is `0x01` (Client Hello).
  - Skips Session ID length bytes, Cipher Suites length bytes, and Compression Methods length bytes.
  - Iterates through extensions looking for type `0x0000` (SNI extension).
  - Reads the hostname string value directly out of the extension block.

---

## 8. How SNI Extraction Works

### The TLS Handshake

When you visit `https://www.youtube.com`:

```
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: www.youtube.com)    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │
```

**We can only extract SNI from the Client Hello!**

---

## 9. How Blocking Works

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |
| Port | `23` | Blocked destination port |

---

## 10. Building and Running

### Prerequisites
- **Java Development Kit (JDK) 8** or higher (JDK 24 recommended).
- **Python 3** (only for generating test data).

### Build Commands
Compile all classes from the root directory:
```bash
mkdir -p java/bin
javac -d java/bin -sourcepath java/src java/src/packetanalyzer/MainDpi.java java/src/packetanalyzer/MainWorking.java java/src/packetanalyzer/MainSimple.java java/src/packetanalyzer/MainAnalyzer.java
```

### Running

**Multi-threaded Engine (Recommended):**
```bash
java -cp java/bin packetanalyzer.MainDpi test_dpi.pcap output_dpi.pcap
```

**With blocking filters:**
```bash
java -cp java/bin packetanalyzer.MainDpi test_dpi.pcap output_dpi.pcap \
    --block-app YouTube \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

**Configure LB/FP threads:**
```bash
java -cp java/bin packetanalyzer.MainDpi input.pcap output.pcap --lbs 4 --fps 4
# Spawns 4 load balancers × 4 fast paths = 16 worker threads
```

**Single-threaded Engine:**
```bash
java -cp java/bin packetanalyzer.MainWorking test_dpi.pcap output_working.pcap --block-app YouTube
```

**Verbose Packet Analyzer:**
```bash
java -cp java/bin packetanalyzer.MainAnalyzer test_dpi.pcap 10
# Prints detailed headers for the first 10 packets
```

**Simple SNI Checker:**
```bash
java -cp java/bin packetanalyzer.MainSimple test_dpi.pcap
```

### Creating Test Data

```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with test traffic
```
