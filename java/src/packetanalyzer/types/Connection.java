package packetanalyzer.types;

public class Connection {
    public FiveTuple tuple;
    public ConnectionState state = ConnectionState.NEW;
    public AppType appType = AppType.UNKNOWN;
    public String sni = "";

    public long packetsIn = 0;
    public long packetsOut = 0;
    public long bytesIn = 0;
    public long bytesOut = 0;

    public long firstSeen; // Milliseconds timestamp
    public long lastSeen;  // Milliseconds timestamp

    public PacketAction action = PacketAction.FORWARD;

    // For TCP state tracking
    public boolean synSeen = false;
    public boolean synAckSeen = false;
    public boolean finSeen = false;

    public Connection() {
        long now = System.currentTimeMillis();
        this.firstSeen = now;
        this.lastSeen = now;
    }

    public Connection(FiveTuple tuple) {
        this();
        this.tuple = tuple;
    }
}
