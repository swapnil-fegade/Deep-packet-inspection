# Windows Setup & Running Guide (Java)

This guide walks you through setting up, building, and running the Deep Packet Inspection (DPI) System on Windows. The project has been fully ported to Java to support cross-platform execution with high performance and zero native dependencies.

---

## Prerequisites

Before building and running the project, make sure you have the following installed on your system:

1. **Java Development Kit (JDK):**
   - **Version:** JDK 11 or higher is required (JDK 24 is recommended).
   - **Download:** You can get the official JDK from [Oracle JDK Downloads](https://www.oracle.com/java/technologies/downloads/) or [Adoptium Eclipse Temurin](https://adoptium.net/).
   
2. **Python 3:**
   - **Use Case:** Only required if you want to regenerate or customize the test PCAP files using `generate_test_pcap.py`.
   - **Download:** [Python Downloads](https://www.python.org/downloads/) (ensure you check the box to "Add Python to PATH" during installation).

---

## Step 1: Install and Configure JDK

If you already have a working JDK in your path, you can skip to [Step 2](#step-2-verify-installation).

### 1. Run the Installer
Download the installer (e.g., `.msi` or `.exe` for Windows x64) and follow the onscreen prompts. The default installation path is usually:
```
C:\Program Files\Java\jdk-<version>
```

### 2. Configure Environment Variables
To compile and run Java applications from any command prompt/terminal, you need to add Java to your system `PATH`:

1. Press `Win + R`, type `sysdm.cpl`, and press **Enter** (opens System Properties).
2. Go to the **Advanced** tab and click **Environment Variables...**
3. Under **System Variables**, click **New...** to add a new variable:
   - **Variable name:** `JAVA_HOME`
   - **Variable value:** `C:\Program Files\Java\jdk-<version>` (use your actual JDK folder path)
4. Under **System Variables**, find the **Path** variable and click **Edit...**
5. Click **New** and add:
   ```
   %JAVA_HOME%\bin
   ```
6. Click **OK** to save and close all properties dialogs.
7. **Restart any open terminals/Command Prompts** to apply the environment changes.

---

## Step 2: Verify Installation

Open a new Command Prompt (`cmd`) or PowerShell window and run:

```cmd
java -version
javac -version
```

You should see output indicating your installed version of Java, for example:
```
java version "24.0.1" 2025-04-15
javac 24.0.1
```

If you receive a `'javac' is not recognized` error, double-check your `JAVA_HOME` and `Path` environment variables.

---

## Step 3: Build the Project

We compile all Java modules directly into the `java/bin/` output directory. 

1. Open a Command Prompt or PowerShell and navigate to the project root directory:
   ```cmd
   cd C:\path\to\Packet_analyzer
   ```

2. Compile the Java files:
   ```cmd
   mkdir java\bin 2>nul
   javac -d java/bin -sourcepath java/src java/src/packetanalyzer/Main*.java
   ```

If the compilation succeeds, the compiled `.class` files will be placed inside `java/bin/packetanalyzer/`.

---

## Step 4: Generate Test Traffic (Optional)

If `test_dpi.pcap` is missing or if you want to regenerate it, run the Python generator script:

```cmd
python generate_test_pcap.py
```

This creates a sample PCAP file (`test_dpi.pcap`) containing simulated TCP flows (e.g., Handshakes, HTTP, HTTPS Client Hellos with SNI strings for YouTube, Facebook, Twitter, etc.).

---

## Step 5: Running the Applications

There are four primary entry points (Command Line Interfaces) included in the system. Run them using the Java Classpath flag `-cp java/bin`:

### 1. Multi-threaded DPI Engine (`MainDpi`)
This is the main production engine. It spawns a reader thread, multiple load balancers, multiple fast path processors, and an output writer thread.

* **Basic Execution:**
  ```cmd
  java -cp java/bin packetanalyzer.MainDpi test_dpi.pcap output_dpi.pcap
  ```

* **Running with Rule Blocks:**
  You can block traffic on the fly by specifying IPs, application names, or domain patterns:
  ```cmd
  java -cp java/bin packetanalyzer.MainDpi test_dpi.pcap output_dpi.pcap --block-app YouTube --block-ip 192.168.1.50 --block-domain facebook
  ```

* **Customizing Thread Pool (LBs and FPs):**
  Adjust the workload distribution by tweaking load balancers (`--lbs`) and fast path processors per balancer (`--fps`):
  ```cmd
  java -cp java/bin packetanalyzer.MainDpi test_dpi.pcap output_dpi.pcap --lbs 4 --fps 4
  ```

---

### 2. Single-threaded DPI Engine (`MainWorking`)
Ideal for debugging, testing, or learning. It performs flow tracking and rule matching on a single thread.

* **Basic Execution:**
  ```cmd
  java -cp java/bin packetanalyzer.MainWorking test_dpi.pcap output_working.pcap
  ```

* **Running with Rule Blocks:**
  ```cmd
  java -cp java/bin packetanalyzer.MainWorking test_dpi.pcap output_working.pcap --block-app YouTube --block-ip 192.168.1.50
  ```

---

### 3. Verbose Packet Analyzer (`MainAnalyzer`)
Decodes and prints binary packet headers (Ethernet, IPv4, TCP, UDP, Ports, Payload Offsets) for a specified number of packets.

* **Basic Execution (inspect first 10 packets):**
  ```cmd
  java -cp java/bin packetanalyzer.MainAnalyzer test_dpi.pcap 10
  ```

---

### 4. Simple SNI Extractor (`MainSimple`)
A lightweight utility that parses the PCAP file and prints out any plain-text SNI (Server Name Indication) values found in TLS Client Hellos.

* **Basic Execution:**
  ```cmd
  java -cp java/bin packetanalyzer.MainSimple test_dpi.pcap
  ```

---

## Using Visual Studio Code (Alternative)

If you prefer using VS Code for development and execution:

1. **Install Java Extensions:**
   - Open VS Code and go to Extensions (`Ctrl+Shift+X`).
   - Search for and install **Extension Pack for Java** (by Microsoft).

2. **Open the Project Folder:**
   - Go to **File → Open Folder...** and select the `Packet_analyzer` root directory.
   - VS Code will automatically detect the Java project and resolve the source directories.

3. **Running the Code:**
   - Open any file like `java/src/packetanalyzer/MainDpi.java`.
   - Click the **Run** or **Debug** button above the `main` method.
   - To pass command-line arguments (e.g., input and output PCAPs), configure a launch configuration under `.vscode/launch.json`:
     ```json
     {
         "version": "0.2.0",
         "configurations": [
             {
                 "type": "java",
                 "name": "MainDpi",
                 "request": "launch",
                 "mainClass": "packetanalyzer.MainDpi",
                 "args": "test_dpi.pcap output_dpi.pcap --block-app YouTube"
             }
         ]
     }
     ```

---

## Troubleshooting

### Error: `java.io.FileNotFoundException: test_dpi.pcap (The system cannot find the file specified)`
* **Cause:** The input PCAP file is not present in the current working directory.
* **Fix:** Ensure you run the python generator script (`python generate_test_pcap.py`) in the root directory before running the engine.

### Error: `'javac' is not recognized as an internal or external command`
* **Cause:** JDK is either not installed, or its `bin` directory is not configured in the Windows `Path` variable.
* **Fix:** Re-examine [Step 1](#step-1-install-and-configure-jdk). Ensure that you open a **new** Command Prompt window after editing environment variables.

### Performance issues or heap space errors on extremely large PCAP captures
* **Cause:** Large packet captures can consume significant JVM heap memory, especially when tracking massive numbers of concurrent connections.
* **Fix:** Increase the JVM maximum heap allocation size using the `-Xmx` flag:
  ```cmd
  java -Xmx4g -cp java/bin packetanalyzer.MainDpi large_capture.pcap filtered.pcap
  ```

---

## Getting Real PCAP Traffic

To test the DPI Engine with real network traffic captured from your network card:

1. Download and install **Wireshark** (includes Npcap): https://www.wireshark.org/
2. Open Wireshark and double-click your active network card (e.g., Ethernet or Wi-Fi) to start capturing.
3. Browse a few HTTPS websites (e.g., visit YouTube, Wikipedia) or make DNS requests.
4. Stop the capture (Red Square button).
5. Save the capture: Go to **File → Save As...** and select **Wireshark/tcpdump/... - pcap** format. Save it as `my_traffic.pcap`.
6. Run the Java DPI Engine on your capture file:
   ```cmd
   java -cp java/bin packetanalyzer.MainDpi my_traffic.pcap output_filtered.pcap --block-domain wikipedia
   ```
7. Open `output_filtered.pcap` back in Wireshark to verify that all packets belonging to Wikipedia connections have been successfully blocked and dropped.
