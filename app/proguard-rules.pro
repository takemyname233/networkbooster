# dnsjava 依赖反射较少；保留其协议包以避免 R8 误删
-keep class org.xbill.DNS.** { *; }
-dontwarn org.slf4j.**
-dontwarn java.lang.invoke.**
-dontwarn sun.net.spi.nameservice.**
-dontwarn javax.naming.**
-dontwarn lombok.**
-dontwarn org.jdom2.**
-dontwarn com.google.re2j.**
-dontwarn com.sun.jna.**
