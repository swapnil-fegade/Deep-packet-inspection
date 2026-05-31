package packetanalyzer.reader;

import packetanalyzer.utils.ByteUtils;
import java.io.BufferedInputStream;
import java.io.FileInputStream;
import java.io.IOException;

public class PcapReader implements AutoCloseable {
    private static final long PCAP_MAGIC_NATIVE = 0xa1b2c3d4L;
    private static final long PCAP_MAGIC_SWAPPED = 0xd4c3b2a1L;

    private BufferedInputStream inputStream;
    private PcapGlobalHeader globalHeader;
    private boolean needsByteSwap = false;
    private String filename;

    public PcapReader() {}

    public boolean open(String filename) {
        close();
        this.filename = filename;
        try {
            this.inputStream = new BufferedInputStream(new FileInputStream(filename));
            
            // Read 24-byte global header
            byte[] headerBytes = new byte[24];
            int readBytes = inputStream.read(headerBytes);
            if (readBytes < 24) {
                System.err.println("Error: Could not read PCAP global header");
                close();
                return false;
            }

            // Parse magic number to determine endianness
            // Check native first
            long magic = ByteUtils.readUint32BE(headerBytes, 0);
            if (magic == PCAP_MAGIC_NATIVE) {
                needsByteSwap = false;
                globalHeader = new PcapGlobalHeader(
                    magic,
                    ByteUtils.readUint16BE(headerBytes, 4),
                    ByteUtils.readUint16BE(headerBytes, 6),
                    (int) ByteUtils.readUint32BE(headerBytes, 8),
                    ByteUtils.readUint32BE(headerBytes, 12),
                    ByteUtils.readUint32BE(headerBytes, 16),
                    ByteUtils.readUint32BE(headerBytes, 20)
                );
            } else if (magic == PCAP_MAGIC_SWAPPED) {
                needsByteSwap = true;
                globalHeader = new PcapGlobalHeader(
                    magic,
                    ByteUtils.readUint16LE(headerBytes, 4),
                    ByteUtils.readUint16LE(headerBytes, 6),
                    (int) ByteUtils.readUint32LE(headerBytes, 8),
                    ByteUtils.readUint32LE(headerBytes, 12),
                    ByteUtils.readUint32LE(headerBytes, 16),
                    ByteUtils.readUint32LE(headerBytes, 20)
                );
            } else {
                // Let's also check if the magic number is written in little-endian order natively
                long magicLE = ByteUtils.readUint32LE(headerBytes, 0);
                if (magicLE == PCAP_MAGIC_NATIVE) {
                    // File is little-endian, and our host is also little-endian (or we just parse as LE)
                    needsByteSwap = false; // We read via LE functions
                    globalHeader = new PcapGlobalHeader(
                        magicLE,
                        ByteUtils.readUint16LE(headerBytes, 4),
                        ByteUtils.readUint16LE(headerBytes, 6),
                        (int) ByteUtils.readUint32LE(headerBytes, 8),
                        ByteUtils.readUint32LE(headerBytes, 12),
                        ByteUtils.readUint32LE(headerBytes, 16),
                        ByteUtils.readUint32LE(headerBytes, 20)
                    );
                } else if (magicLE == PCAP_MAGIC_SWAPPED) {
                    needsByteSwap = true;
                    globalHeader = new PcapGlobalHeader(
                        magicLE,
                        ByteUtils.readUint16BE(headerBytes, 4),
                        ByteUtils.readUint16BE(headerBytes, 6),
                        (int) ByteUtils.readUint32BE(headerBytes, 8),
                        ByteUtils.readUint32BE(headerBytes, 12),
                        ByteUtils.readUint32BE(headerBytes, 16),
                        ByteUtils.readUint32BE(headerBytes, 20)
                    );
                } else {
                    System.err.println("Error: Invalid PCAP magic number: 0x" + Long.toHexString(magic));
                    close();
                    return false;
                }
            }

            System.out.println("Opened PCAP file: " + filename);
            System.out.println("  Version: " + globalHeader.versionMajor + "." + globalHeader.versionMinor);
            System.out.println("  Snaplen: " + globalHeader.snaplen + " bytes");
            System.out.println("  Link type: " + globalHeader.network + 
                               (globalHeader.network == 1 ? " (Ethernet)" : ""));
            
            return true;
        } catch (IOException e) {
            System.err.println("Error: Could not open file: " + filename + " (" + e.getMessage() + ")");
            close();
            return false;
        }
    }

    public boolean readNextPacket(RawPacket packet) {
        if (inputStream == null) {
            return false;
        }

        try {
            // Read 16-byte packet header
            byte[] headerBytes = new byte[16];
            int readBytes = readFully(headerBytes, 16);
            if (readBytes < 16) {
                return false; // EOF
            }

            PcapPacketHeader phdr = new PcapPacketHeader();
            if (needsByteSwap) {
                phdr.tsSec = ByteUtils.readUint32LE(headerBytes, 0);
                phdr.tsUsec = ByteUtils.readUint32LE(headerBytes, 4);
                phdr.inclLen = ByteUtils.readUint32LE(headerBytes, 8);
                phdr.origLen = ByteUtils.readUint32LE(headerBytes, 12);
            } else {
                // If native magic was BE, we read BE. But normally magic is LE.
                // Wait! PCAP files on PC are almost always LE. The native check checks magic == 0xa1b2c3d4.
                // If it is native (0xa1b2c3d4) when read BE, then it's a BE file. If it's native when read LE, it's a LE file.
                // We handled this above: if magic was read BE as 0xa1b2c3d4, then needsByteSwap = false, and we read BE.
                // If magic was read LE as 0xa1b2c3d4, then needsByteSwap = false, and we read LE.
                // Wait, in our open() logic, if magic was read BE as 0xa1b2c3d4, we set needsByteSwap = false and used readUint32BE.
                // If magic was read LE as 0xa1b2c3d4, we set needsByteSwap = false and used readUint32LE!
                // To support both, we should store a boolean isBigEndian and read accordingly.
                // Let's refine this: in open(), if it matched BE, isBigEndian = true. If it matched LE, isBigEndian = false.
                // Let's make sure we track this.
                // Let's check how C++ does it. In C++:
                // constexpr uint32_t PCAP_MAGIC_NATIVE = 0xa1b2c3d4;
                // constexpr uint32_t PCAP_MAGIC_SWAPPED = 0xd4c3b2a1;
                // If global_header_.magic_number == PCAP_MAGIC_NATIVE, needs_byte_swap_ = false.
                // If global_header_.magic_number == PCAP_MAGIC_SWAPPED, needs_byte_swap_ = true.
                // And we read using standard binary read. This assumes the binary read on the CPU matches the file's endianness for native,
                // and is swapped for swapped.
                // In Java, bytes are read as individual bytes.
                // Let's define boolean fileBigEndian.
                // If magic was read BE as 0xa1b2c3d4, it's BE.
                // If magic was read LE as 0xa1b2c3d4, it's LE.
                // Let's adjust this simply.
                if (globalHeader.magicNumber == PCAP_MAGIC_NATIVE) {
                    // BE magic read BE
                    phdr.tsSec = ByteUtils.readUint32BE(headerBytes, 0);
                    phdr.tsUsec = ByteUtils.readUint32BE(headerBytes, 4);
                    phdr.inclLen = ByteUtils.readUint32BE(headerBytes, 8);
                    phdr.origLen = ByteUtils.readUint32BE(headerBytes, 12);
                } else {
                    // LE magic read LE, or swapped, etc.
                    phdr.tsSec = ByteUtils.readUint32LE(headerBytes, 0);
                    phdr.tsUsec = ByteUtils.readUint32LE(headerBytes, 4);
                    phdr.inclLen = ByteUtils.readUint32LE(headerBytes, 8);
                    phdr.origLen = ByteUtils.readUint32LE(headerBytes, 12);
                }
            }

            // Sanity check
            if (phdr.inclLen > globalHeader.snaplen || phdr.inclLen > 65535) {
                System.err.println("Error: Invalid packet length: " + phdr.inclLen);
                return false;
            }

            // Read raw data
            byte[] data = new byte[(int) phdr.inclLen];
            int readData = readFully(data, (int) phdr.inclLen);
            if (readData < phdr.inclLen) {
                System.err.println("Error: Could not read packet data");
                return false;
            }

            packet.header = phdr;
            packet.data = data;
            return true;
        } catch (IOException e) {
            System.err.println("Error reading packet: " + e.getMessage());
            return false;
        }
    }

    private int readFully(byte[] buffer, int length) throws IOException {
        int totalRead = 0;
        while (totalRead < length) {
            int read = inputStream.read(buffer, totalRead, length - totalRead);
            if (read == -1) {
                break; // EOF
            }
            totalRead += read;
        }
        return totalRead;
    }

    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }

    public boolean isBigEndian() {
        return globalHeader != null && globalHeader.magicNumber == PCAP_MAGIC_NATIVE;
    }

    public boolean isOpen() {
        return inputStream != null;
    }

    @Override
    public void close() {
        if (inputStream != null) {
            try {
                inputStream.close();
            } catch (IOException ignored) {}
            inputStream = null;
        }
        needsByteSwap = false;
    }
}
