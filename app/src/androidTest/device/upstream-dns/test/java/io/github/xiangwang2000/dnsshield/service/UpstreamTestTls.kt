package io.github.xiangwang2000.dnsshield.service

import android.content.Context
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyStore
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import okhttp3.OkHttpClient
import okhttp3.Protocol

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

internal const val LOCAL_DOH_HOST = "doh.example.test"

internal fun pinnedUpstreamDnsHttpClient(base: OkHttpClient = DnsVpnService.getOkHttpClient()): OkHttpClient {
    val fixtureStore = upstreamTestKeyStore(InstrumentationRegistry.getInstrumentation().context)
    val fixtureAlias = fixtureStore.aliases().nextElement()
    val fixtureCertificate = fixtureStore.getCertificate(fixtureAlias) as X509Certificate
    val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null, null)
        setCertificateEntry("upstream-dns-local-doh-fixture", fixtureCertificate)
    }
    val trustFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(trustStore)
    }
    val trustManager = trustFactory.trustManagers.filterIsInstance<X509TrustManager>().single()
    val sslContext = SSLContext.getInstance("TLS").apply {
        init(null, arrayOf(trustManager), null)
    }
    return base.newBuilder()
        .sslSocketFactory(sslContext.socketFactory, trustManager)
        .hostnameVerifier { hostname, session ->
            hostname == LOCAL_DOH_HOST &&
                session.peerCertificates.firstOrNull()?.encoded?.contentEquals(fixtureCertificate.encoded) == true
        }
        .protocols(listOf(Protocol.HTTP_1_1))
        .build()
}

internal fun localDohUrl(port: Int): String = "https://$LOCAL_DOH_HOST:$port/dns-query"
