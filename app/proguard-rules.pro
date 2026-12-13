# NFC-X Advanced R8 / ProGuard Configuration

# Preserve clean stack traces for local offline crash diagnostics
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Kotlinx Serialization (Navigation routes, encrypted Room JSON payloads, sanitized exports)
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt

-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}

-keep,includedescriptorclasses class com.example.nfcx.domain.model.**$$serializer { *; }
-keepclassmembers class com.example.nfcx.domain.model.** {
    *** Companion;
}
-keepclasseswithmembers class com.example.nfcx.domain.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}

-keep,includedescriptorclasses class com.example.nfcx.ui.navigation.**$$serializer { *; }
-keepclassmembers class com.example.nfcx.ui.navigation.** {
    *** Companion;
}
-keepclasseswithmembers class com.example.nfcx.ui.navigation.** {
    kotlinx.serialization.KSerializer serializer(...);
}

-keep,includedescriptorclasses class com.example.nfcx.data.telemetry.**$$serializer { *; }
-keepclassmembers class com.example.nfcx.data.telemetry.** {
    *** Companion;
}
-keepclasseswithmembers class com.example.nfcx.data.telemetry.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Room Database & Entities
-keep class * extends androidx.room.RoomDatabase
-keep @androidx.room.Entity class *
-dontwarn androidx.room.paging.**

# WorkManager background history retention worker
-keep class com.example.nfcx.data.worker.** { *; }

# Keep Android NFC & USB Host APIs referenced across OEM implementations
-keep class android.nfc.** { *; }
-keep class android.hardware.usb.** { *; }
