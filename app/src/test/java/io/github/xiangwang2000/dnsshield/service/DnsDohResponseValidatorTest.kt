package io.github.xiangwang2000.dnsshield.service

import java.io.ByteArrayInputStream
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNull

class DnsDohResponseValidatorTest {
    @Test
    fun acceptsOnlyBoundedDnsMessagesWithMatchingQuestions() {
        val queryBytes = DnsTestMessages.query()
        val query = (DnsMessageValidator.parseQuery(queryBytes) as DnsQueryParseResult.Valid).query
        val valid = DnsTestMessages.response(queryBytes)

        assertContentEquals(
            valid,
            DnsDohResponseValidator.readValidatedResponse(
                "Application/DNS-Message; charset=binary",
                valid.size.toLong(),
                ByteArrayInputStream(valid),
                query
            )?.wire
        )
        assertNull(read("text/html", -1, valid, query))
        assertNull(read("application/dns-message", -1, "<html>not DNS</html>".toByteArray(), query))
        assertNull(read("application/dns-message", valid.size.toLong(), valid + 1, query))
        assertNull(read("application/dns-message", -1, DnsTestMessages.response(queryBytes, name = "wrong.example"), query))
    }

    @Test
    fun acceptsTheMaximumResponseAndBoundsOversizedBodiesBeforeAndDuringReads() {
        val queryBytes = DnsTestMessages.query(type = 16)
        val query = (DnsMessageValidator.parseQuery(queryBytes) as DnsQueryParseResult.Valid).query
        val maximum = DnsTestMessages.responseWithLargeTextAnswer(queryBytes)
        kotlin.test.assertEquals(DnsMessageValidator.MAX_DNS_RESPONSE_BYTES, maximum.size)
        assertContentEquals(maximum, read("application/dns-message", -1, maximum, query))

        val unknownLength = CountingInputStream(maximum + byteArrayOf(0))
        assertNull(DnsDohResponseValidator.readValidatedResponse(
            "application/dns-message", -1, unknownLength, query
        ))
        kotlin.test.assertEquals(DnsMessageValidator.MAX_DNS_RESPONSE_BYTES + 1, unknownLength.bytesRead)

        val knownOversize = CountingInputStream(maximum + byteArrayOf(0))
        assertNull(DnsDohResponseValidator.readValidatedResponse(
            "application/dns-message", DnsMessageValidator.MAX_DNS_RESPONSE_BYTES + 1L, knownOversize, query
        ))
        kotlin.test.assertEquals(0, knownOversize.bytesRead)
    }

    @Test
    fun singlePassValidationReturnsCacheMetadataForAcceptedReplies() {
        val queryBytes = DnsTestMessages.query()
        val query = (DnsMessageValidator.parseQuery(queryBytes) as DnsQueryParseResult.Valid).query
        val valid = DnsTestMessages.responseWithAnswer(queryBytes, type = 1, data = byteArrayOf(192.toByte(), 0, 2, 1), ttlSeconds = 60)

        val validated = kotlin.test.assertNotNull(
            DnsDohResponseValidator.readValidatedResponse(
                "application/dns-message",
                valid.size.toLong(),
                ByteArrayInputStream(valid),
                query
            )
        )
        assertContentEquals(valid, validated.wire)
        kotlin.test.assertEquals(1, kotlin.test.assertNotNull(validated.cacheRecords).size)
        assertNull(
            DnsDohResponseValidator.readValidatedResponse(
                "application/dns-message",
                -1,
                ByteArrayInputStream(DnsTestMessages.response(queryBytes, name = "wrong.example")),
                query
            )
        )
    }

    private fun read(type: String, length: Long, bytes: ByteArray, query: ParsedDnsQuery) =
        DnsDohResponseValidator.readValidatedResponse(type, length, ByteArrayInputStream(bytes), query)?.wire

    private class CountingInputStream(bytes: ByteArray) : ByteArrayInputStream(bytes) {
        var bytesRead = 0
            private set

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int =
            super.read(buffer, offset, length).also { if (it > 0) bytesRead += it }

        override fun read(): Int = super.read().also { if (it >= 0) bytesRead++ }
    }
}
