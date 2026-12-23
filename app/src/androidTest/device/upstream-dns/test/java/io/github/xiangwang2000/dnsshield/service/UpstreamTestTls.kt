package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import java.security.KeyStore
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

// Public AndroidTest fixture. Renaming the asset does not change its embedded password.
private const val FIXTURE_PASSWORD = "d08-test-only-password"

internal fun upstreamTestKeyStore(testContext: Context): KeyStore = KeyStore.getInstance("PKCS12").apply {
    testContext.assets.open("upstream-test-server.p12").use { load(it, FIXTURE_PASSWORD.toCharArray()) }
}

internal fun upstreamTestServerContext(testContext: Context): SSLContext {
    val factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
    factory.init(upstreamTestKeyStore(testContext), FIXTURE_PASSWORD.toCharArray())
    return SSLContext.getInstance("TLS").apply { init(factory.keyManagers, null, null) }
}
