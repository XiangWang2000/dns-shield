import java.util.Base64
import java.util.Properties

plugins {
  alias(libs.plugins.android.application)
  alias(libs.plugins.kotlin.compose)
  alias(libs.plugins.google.devtools.ksp)
}

val keystoreProperties = Properties().apply {
  val propertiesFile = rootProject.file("keystore.properties")
  if (propertiesFile.isFile) {
    propertiesFile.inputStream().use(::load)
  }
}

fun signingValue(environmentName: String, propertyName: String): String? =
  System.getenv(environmentName)?.takeIf { it.isNotBlank() }
    ?: keystoreProperties.getProperty(propertyName)?.takeIf { it.isNotBlank() }

val releaseStoreFile = signingValue("KEYSTORE_PATH", "storeFile")
val releaseStorePassword = signingValue("STORE_PASSWORD", "storePassword")
val releaseKeyAlias = signingValue("KEY_ALIAS", "keyAlias")
val releaseKeyPassword = signingValue("KEY_PASSWORD", "keyPassword")
val releaseSigningReady = listOf(
  releaseStoreFile,
  releaseStorePassword,
  releaseKeyAlias,
  releaseKeyPassword
).all { it != null }
// Guard the resolved Android task, including Gradle abbreviations and transitive invocations.
if (!releaseSigningReady) {
  tasks.matching { it.name == "preReleaseBuild" }.configureEach {
    doFirst {
      throw GradleException(
        "Release signing is incomplete. Configure keystore.properties or " +
          "KEYSTORE_PATH, STORE_PASSWORD, KEY_ALIAS and KEY_PASSWORD."
      )
    }
  }
}

val instrumentationBuildType = providers.gradleProperty("androidTestBuildType").getOrElse("debug")
val releaseInstrumentation = instrumentationBuildType == "release"

android {
  namespace = "io.github.xiangwang2000.dnsshield"
  sourceSets.getByName("main").assets.directories.add(rootProject.file("third_party").absolutePath)
  compileSdk {
    version = release(37) {
      minorApiLevel = 1
    }
  }
  ndkVersion = "27.2.12479018"
  externalNativeBuild { ndkBuild { path = file("src/main/cpp/Android.mk") } }
  testBuildType = instrumentationBuildType

  defaultConfig {
    applicationId = "io.github.xiangwang2000.dnsshield"
    minSdk = 24
    ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64") }
    externalNativeBuild { ndkBuild { arguments += "NDK_APPLICATION_MK=${projectDir}/src/main/cpp/Application.mk" } }
    targetSdk = 37
    versionCode = 25
    versionName = "1.9.8"
    // The Release probe uses platform instrumentation without keeping test APIs in the app.
    testInstrumentationRunner = if (releaseInstrumentation) {
      "io.github.xiangwang2000.dnsshield.service.ReleaseLogcatPrivacyInstrumentation"
    } else {
      "androidx.test.runner.AndroidJUnitRunner"
    }
    buildConfigField("boolean", "VPN_TUNNEL_DEVICE_TEST", "false")
    buildConfigField("int", "DNS_UPSTREAM_PORT", "53")
  }

  signingConfigs {
    if (releaseSigningReady) {
      create("release") {
        storeFile = rootProject.file(requireNotNull(releaseStoreFile))
        storePassword = requireNotNull(releaseStorePassword)
        keyAlias = requireNotNull(releaseKeyAlias)
        keyPassword = requireNotNull(releaseKeyPassword)
      }
    }
    create("debugConfig") {
      val keystoreFile = file("${rootDir}/debug.keystore")
      if (!keystoreFile.exists()) {
        val base64File = file("${rootDir}/debug.keystore.base64")
        if (base64File.exists()) {
          try {
            val bytes = Base64.getDecoder().decode(base64File.readText().trim())
            keystoreFile.writeBytes(bytes)
          } catch (e: Exception) {
            e.printStackTrace()
          }
        }
      }
      if (keystoreFile.exists()) {
        storeFile = keystoreFile
        storePassword = "android"
        keyAlias = "androiddebugkey"
        keyPassword = "android"
      }
    }
  }

  buildTypes {
    release {
      isCrunchPngs = false
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      if (releaseSigningReady) {
        signingConfig = signingConfigs.getByName("release")
      }
    }
    debug {
      if (file("${rootDir}/debug.keystore").exists()) {
        signingConfig = signingConfigs.getByName("debugConfig")
      }
    }
    create("ipv6PassThroughTest") {
      initWith(getByName("debug"))
      applicationIdSuffix = ".ipv6passthroughtest"
      matchingFallbacks += listOf("debug")
    }
    create("vpnTunnelTest") {
      initWith(getByName("debug"))
      applicationIdSuffix = ".vpntunneltest"
      versionNameSuffix = "-vpn-tunnel-test"
      buildConfigField("boolean", "VPN_TUNNEL_DEVICE_TEST", "true")
      matchingFallbacks += listOf("debug")
    }
    create("vpnLifecycleTest") {
      initWith(getByName("debug"))
      applicationIdSuffix = ".vpnlifecycletest"
      matchingFallbacks += listOf("debug")
    }
    create("vpnNetworkRecoveryTest") {
      initWith(getByName("debug"))
      applicationIdSuffix = ".vpnnetworkrecoverytest"
      versionNameSuffix = "-vpn-network-recovery-test"
      buildConfigField("int", "DNS_UPSTREAM_PORT", "15353")
      matchingFallbacks += listOf("debug")
    }
    create("upstreamDnsTest") {
      initWith(getByName("debug"))
      applicationIdSuffix = ".upstreamdnstest"
      buildConfigField("int", "DNS_UPSTREAM_PORT", "15353")
      matchingFallbacks += listOf("debug")
    }
  }
  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
  }
  buildFeatures {
    compose = true
    buildConfig = true
  }
  sourceSets {
    val deviceTestSuites = mapOf(
      "ipv6PassThroughTest" to "ipv6-pass-through",
      "vpnNetworkRecoveryTest" to "vpn-network-recovery",
      "upstreamDnsTest" to "upstream-dns",
      "vpnTunnelTest" to "vpn-tunnel",
      "vpnLifecycleTest" to "vpn-lifecycle",
    )
    val instrumentationSuites = deviceTestSuites.mapKeys { (buildType, _) ->
      "androidTest" + buildType.replaceFirstChar(Char::uppercaseChar)
    }
    configureEach {
      deviceTestSuites[name]?.let { setRoot("src/androidTest/device/$it/app") }
      instrumentationSuites[name]?.let { setRoot("src/androidTest/device/$it/test") }
      // setRoot replaces source directories. Add the hooks only after selecting the suite root.
      if (name == "debug" || name == "release" || name in deviceTestSuites) {
        val hookRoot = when (name) {
          "vpnTunnelTest", "upstreamDnsTest" -> "src/androidTest/device/shared/app/kotlin"
          else -> "src/standard/kotlin"
        }
        kotlin.directories.add(file(hookRoot).absolutePath)
      }
    }
    getByName("androidTest") {
      if (releaseInstrumentation) {
        // The platform probe comes from androidTestRelease.
        java.directories.clear()
        kotlin.directories.clear()
      } else {
        assets.directories.add(layout.buildDirectory.dir("generated/publicSuffixAndroidTestAssets").get().asFile.absolutePath)
      }
    }
  }
  packaging {
    jniLibs {
      keepDebugSymbols.add("**/libandroidx.graphics.path.so")
    }
  }
}

dependencies {
  implementation(platform(libs.androidx.compose.bom))
  implementation(libs.androidx.activity.compose)
  implementation(libs.androidx.compose.material.icons.core)
  implementation(libs.androidx.compose.material.icons.extended)
  implementation(libs.androidx.compose.material3)
  implementation(libs.androidx.compose.ui)
  implementation(libs.androidx.compose.ui.graphics)
  implementation(libs.androidx.compose.ui.tooling.preview)
  implementation(libs.androidx.core.ktx)
  implementation(libs.androidx.lifecycle.runtime.compose)
  implementation(libs.androidx.lifecycle.runtime.ktx)
  implementation(libs.androidx.lifecycle.viewmodel.compose)
  implementation(libs.androidx.room.ktx)
  implementation(libs.androidx.room.runtime)
  implementation(libs.kotlinx.coroutines.android)
  implementation(libs.kotlinx.coroutines.core)
  implementation(libs.okhttp)
  testImplementation(libs.kotlin.test)
  if (!releaseInstrumentation) {
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
  }
  debugImplementation(libs.androidx.compose.ui.tooling)
  "ksp"(libs.androidx.room.compiler)
}


// Materialize Windows Git header-link placeholders only in generated sources.
val prepareNativeSources = tasks.register<Sync>("prepareNativeSources") {
    inputs.property("hevRequestCleanup", 1)
    from("src/main/cpp/hev") {
        exclude("**/.git", "**/.git/**", "src/hev-jni.c")
        // Compile the pinned tunnel implementation once, inside our session adapter.
        filesMatching("src/hev-socks5-tunnel.c") { name = "hev-socks5-tunnel.inc" }
        // The pinned SOCKS client takes ownership of addr but frees it only on success.
        filesMatching("src/core/src/hev-socks5-client.c") {
            val failures = setOf(
                """        LOG_I ("%p socks5 client req.atype %u", self, addr->atype);""",
                """        LOG_I ("%p socks5 client write request", self);"""
            )
            val lines = file.readLines()
            check(failures.all { log ->
                val i = lines.indexOf(log)
                i >= 0 && i == lines.lastIndexOf(log) && lines.getOrNull(i + 1)?.trim() == "return -1;"
            } && lines.count { it.trim() == "hev_free (addr);" } == 1) {
                "Review SOCKS request address ownership after updating HEV"
            }
            filter { line: String -> if (line in failures) "$line\n        hev_free (addr);" else line }
        }
        filesMatching("**/include/*.h") {
            filter { line: String ->
                if (line.matches(Regex("\\.\\./[A-Za-z0-9_./-]+\\.h"))) "#include \"$line\"" else line
            }
        }
    }
    from("src/main/cpp/dns-shield-hev-session.c") { into("src") }
    into(layout.buildDirectory.dir("generated/hev"))
}
tasks.configureEach {
    if (name.startsWith("configureNdkBuild") || name.startsWith("buildNdkBuild")) dependsOn(prepareNativeSources)
}
