package io.github.xiangwang2000.dnsshield.service

import android.app.Application
import androidx.lifecycle.ViewModelStore
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.xiangwang2000.dnsshield.R
import io.github.xiangwang2000.dnsshield.data.AppDatabase
import io.github.xiangwang2000.dnsshield.viewmodel.DnsVpnViewModel
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class Ipv6ResolverSettingsInstrumentedTest {
    @Test
    fun concurrentAddsOfEquivalentResolversPersistOnlyOneRow() = runBlocking {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val dao = AppDatabase.getDatabase(application).dnsDao()
        val name = "Concurrent IPv6 ${UUID.randomUUID()}"
        val suffix = "b" + UUID.randomUUID().toString().take(3)
        val primary = "2001:db8::$suffix:53"
        val store = ViewModelStore()
        val model = withContext(Dispatchers.Main) {
            DnsVpnViewModel(application).also { store.put("concurrent-resolvers", it) }
        }
        try {
            val attempts = List(8) { index ->
                async {
                    model.addCustomDnsServer(
                        name = "$name $index",
                        primaryIp = if (index % 2 == 0) primary else "2001:0DB8:0:0:0:0:$suffix:0053",
                        secondaryIp = null,
                        allowPlaintextFallback = true
                    )
                }
            }
            val results = attempts.awaitAll()
            assertEquals(1, results.count { it == null })
            val duplicate = application.getString(R.string.resolver_duplicate_addresses)
            assertEquals(7, results.count { it == duplicate })
            val saved = dao.getDnsServersList().single { it.name.startsWith(name) }
            assertEquals(primary, saved.primaryIp)
        } finally {
            dao.getDnsServersList().filter { it.name.startsWith(name) }.forEach { dao.deleteDnsServerById(it.id) }
            withContext(Dispatchers.Main) { store.clear() }
        }
    }

    @Test
    fun canonicalIpv6AndMixedBootstrapPersistAndEquivalentDuplicatesAreRejected() = runBlocking {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val dao = AppDatabase.getDatabase(application).dnsDao()
        val suffix = "a" + UUID.randomUUID().toString().replace("-", "").take(3)
        val name = "IPv6 settings ${UUID.randomUUID()}"
        val duplicateName = "$name duplicate"
        val primary = "2001:db8::$suffix:53"
        val store = ViewModelStore()
        val model = withContext(Dispatchers.Main) {
            DnsVpnViewModel(application).also { store.put("ipv6-settings", it) }
        }
        try {
            assertNull(model.addCustomDnsServer(
                name = name,
                primaryIp = "2001:0DB8:0:0:0:0:$suffix:0053",
                secondaryIp = "2001:0db8:0:0:0:0:$suffix:0055",
                allowPlaintextFallback = false,
                primaryDohUrl = "https://resolver.example/dns-query",
                primaryDohBootstrapIps = "2001:0DB8:0:0:0:0:$suffix:0054,2001:db8::$suffix:54,192.0.2.53"
            ))
            val saved = dao.getDnsServersList().single { it.name == name }
            assertEquals(primary, saved.primaryIp)
            assertEquals("2001:db8::$suffix:55", saved.secondaryIp)
            assertEquals("2001:db8::$suffix:54,192.0.2.53", saved.primaryDohBootstrapIps)
            assertFalse(saved.allowPlaintextFallback)
            assertNotNull(model.addCustomDnsServer(
                name = duplicateName,
                primaryIp = primary,
                secondaryIp = null,
                allowPlaintextFallback = true
            ))
            assertFalse(dao.getDnsServersList().any { it.name == duplicateName })
            assertNotNull(model.addCustomDnsServer(
                name = duplicateName,
                primaryIp = "fe80::1%wlan0",
                secondaryIp = null,
                allowPlaintextFallback = true
            ))
            assertFalse(dao.getDnsServersList().any { it.name == duplicateName })
        } finally {
            dao.getDnsServersList().filter { it.name == name || it.name == duplicateName }
                .forEach { dao.deleteDnsServerById(it.id) }
            withContext(Dispatchers.Main) { store.clear() }
        }
    }
}
