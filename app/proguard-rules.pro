# BouncyCastle 内部大量使用反射与 Provider 注册，整体保留
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**

# org.json 由系统提供，避免重复告警
-dontwarn org.json.**