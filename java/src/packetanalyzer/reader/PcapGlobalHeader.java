package packetanalyzer.reader;

public class PcapGlobalHeader {
    public long magicNumber;   // uint32 represented as long
    public int versionMajor;   // uint16 represented as int
    public int versionMinor;   // uint16 represented as int
    public int thiszone;       // int32
    public long sigfigs;       // uint32 represented as long
    public long snaplen;       // uint32 represented as long
    public long network;       // uint32 represented as long

    public PcapGlobalHeader() {}

    public PcapGlobalHeader(long magicNumber, int versionMajor, int versionMinor,
                            int thiszone, long sigfigs, long snaplen, long network) {
        this.magicNumber = magicNumber;
        this.versionMajor = versionMajor;
        this.versionMinor = versionMinor;
        this.thiszone = thiszone;
        this.sigfigs = sigfigs;
        this.snaplen = snaplen;
        this.network = network;
    }
}
