-keep class io.github.bryanheby.meowz.android.core.MeowzAndroidCore { *; }

# Called by name over JNI from meowz-android-ffi's owner.rs.
-keepclassmembers class io.github.bryanheby.meowz.android.bg.VpnService {
    int connectionOwnerUid(int, byte[], int, byte[], int);
    java.lang.String packageForUid(int);
    java.lang.String[] packagesForOverlayUid(int);
    boolean protectDirectSocket(int);
    byte[] resolveDirectDns(byte[], long);
    byte[] resolveCoreDns(byte[], long);
    byte[][] resolveCoreHostname(java.lang.String, long);
    void recordUnexpectedTunExit(long,int);
}

# Optional JNI class; absent in Lite.
-keep class io.github.bryanheby.meowz.android.core.ZeroTierNative { *; }
