package io.github.bryanheby.meowz.android.aidl;
import io.github.bryanheby.meowz.android.aidl.TrafficStats;
import io.github.bryanheby.meowz.android.aidl.VpnServiceSnapshot;

interface IMeowzAndroidServiceCallback {
    void stateChanged(in VpnServiceSnapshot snapshot, String msg);
    void trafficUpdated(long profileId, in TrafficStats stats);
    void trafficPersisted(long profileId);
    oneway void forwardingChanged(int flags);
    oneway void dnsActivationRejected(String issue);
}
