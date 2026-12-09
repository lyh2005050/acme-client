import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// 签名凭据不写死在源码里（本仓库公开）。优先读工程根目录的 keystore.properties（已 gitignore），
// 其次读环境变量，都没有则不签名，只产出 unsigned 包。
val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

fun prop(key: String, env: String): String? =
    keystoreProps.getProperty(key) ?: System.getenv(env)

android {
    namespace = "com.example.acmeclient"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.example.acmeclient"
        minSdk = 26
        targetSdk = 36
        versionCode = 2
        versionName = "1.0.1"
    }

    signingConfigs {
        create("release") {
            val storePath = prop("storeFile", "ACME_STORE_FILE")
            val ksFile = storePath?.let { file(it) }
            if (ksFile != null && ksFile.exists()) {
                storeFile = ksFile
                storePassword = prop("storePassword", "ACME_STORE_PASSWORD")
                keyAlias = prop("keyAlias", "ACME_KEY_ALIAS")
                keyPassword = prop("keyPassword", "ACME_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            isDebuggable = true
        }
        release {
            isDebuggable = false
            isMinifyEnabled = false
            isShrinkResources = false
            // 只有拿到密钥才签名，否则产出 unsigned 包（便于他人 clone 后自行签名）
            signingConfig = signingConfigs.getByName("release").takeIf { it.storeFile != null }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    // BouncyCastle：生成 PKCS#10 CSR（bcprov 由 bcpkix 传递带入）
    implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
}
