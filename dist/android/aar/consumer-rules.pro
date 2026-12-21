# Keep the JNI method names when R8 shrinks the facade.
-keepclasseswithmembernames class * { native <methods>; }
