-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

-keep class app.tauri.** { *; }
-keep class com.starkbypass.app.** { *; }
-keep class com.starkbypass.app.StarkNativeBridge { *; }
-keep class com.starkbypass.app.StarkVpnPlugin { *; }
-keepclassmembers class com.starkbypass.app.StarkVpnService {
    public boolean protectSocket(int);
}
