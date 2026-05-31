package packetanalyzer.engine;

import packetanalyzer.types.PacketAction;
import packetanalyzer.types.PacketJob;

@FunctionalInterface
public interface PacketOutputCallback {
    void onOutput(PacketJob job, PacketAction action);
}
