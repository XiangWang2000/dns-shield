package io.github.xiangwang2000.dnsshield.service

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DnsResponseTruncationTest {
    @Test
    fun truncationStillRejectsOversizedQuestionsAndMalformedRecordsBeyondTheCut() {
        val wire = DnsTestMessages.query()
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire)).query
        val good = DnsTestMessages.responseWithARecords(wire, 40)
        val exact = query.questionEndOffset + 16
        val firstOnly = assertNotNull(DnsMessageValidator.truncateResponseForClient(good, query, exact))
        assertEquals(exact, firstOnly.size)
        assertEquals(1, readUnsignedShort(firstOnly, 6))
        assertNull(DnsMessageValidator.truncateResponseForClient(good, query, query.questionEndOffset - 1))
        assertNull(DnsMessageValidator.truncateResponseForClient(good.copyOf(good.size - 1), query, exact))
        assertNull(DnsMessageValidator.truncateResponseForClient(good + byteArrayOf(0), query, exact))
    }

    @Test
    fun cachedUdpPrefixesMatchNormalDeliveryAcrossSectionsWithoutChangingTcpOrExpiry() {
        val wire = DnsTestMessages.query(edns = true, udpPayloadSize = 4096)
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire)).query
        val responses = listOf(
            DnsTestMessages.responseWithARecords(wire, 100),
            DnsTestMessages.responseWithARecords(wire, 1, 100),
            DnsTestMessages.responseWithARecords(wire, 1, 1, 100)
        )
        for (full in responses) {
            var now = 0L
            val entry = assertNotNull(DnsResponseCacheEntry.create(full, query) { now })
            val lengths = mutableSetOf<Int>()
            for (header in listOf(20, 40, 20)) {
                now += 1_123L
                val client = assertIs<DnsQueryParseResult.Valid>(
                    DnsMessageValidator.parseQuery(wire.clone().also { it[1] = now.toByte() })
                ).query
                val limit = DnsMessageValidator.maxClientUdpResponseBytes(client, ipHeaderBytes = header)
                val tcp = assertNotNull(entry.responseAtCurrentTime(client.transactionId))
                assertEquals(full.size, tcp.size)
                val expected = assertNotNull(DnsMessageValidator.truncateResponseForClient(tcp, client, limit))
                val udp = assertNotNull(entry.responseForUdp(client, header))
                assertContentEquals(expected, udp)
                assertTrue(DnsMessageValidator.isTruncatedResponse(udp, client))
                lengths += udp.size
                udp.fill(0)
                assertContentEquals(tcp, entry.responseAtCurrentTime(client.transactionId))
            }
            assertEquals(2, lengths.size)
            now = 60_000L
            assertNull(entry.responseAtCurrentTime(query.transactionId, 1452))
        }
    }

    @Test
    fun cachedUdpCutsHonorExactBoundariesOptAndUnrecognizedLayouts() {
        val original = DnsTestMessages.query(edns = true)
        val exactLimit = DnsTestMessages.queryQuestionEnd(original) + 30 * 16 + 11
        val wire = DnsTestMessages.query(edns = true, udpPayloadSize = exactLimit)
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire)).query
        val a = DnsTestResourceRecord(1, 90, byteArrayOf(192.toByte(), 0, 2, 1))
        val opt = DnsTestResourceRecord(41, 0x8000, byteArrayOf(), clazz = 1232, ownerName = "")
        val full = DnsTestMessages.responseWithRecords(
            wire, answers = List(30) { a }, additionals = listOf(opt, a.copy(ttl = 3))
        )
        var now = 0L
        val entry = assertNotNull(DnsResponseCacheEntry.create(full, query) { now })
        now = 1_500L
        val tcp = assertNotNull(entry.responseAtCurrentTime())
        val udp = assertNotNull(entry.responseAtCurrentTime(query.transactionId, exactLimit))
        assertEquals(exactLimit, udp.size)
        assertContentEquals(DnsMessageValidator.truncateResponseForClient(tcp, query, exactLimit), udp)
        assertEquals(1, readUnsignedShort(udp, 10))
        assertEquals(0x8000, readUnsignedShort(udp, udp.size - 4))
        assertContentEquals(tcp, entry.responseAtCurrentTime(query.transactionId, 512))
        now = 3_000L
        assertNull(entry.responseAtCurrentTime(query.transactionId, exactLimit))

        // A nontrivial owner even beyond the cut requires normal validation at delivery.
        val other = DnsTestMessages.responseWithRecords(
            wire, answers = List(31) { a } + a.copy(ownerName = "other.example")
        )
        val fallback = assertNotNull(DnsResponseCacheEntry.create(other, query) { 0L })
        val cached = assertNotNull(fallback.responseAtCurrentTime(query.transactionId, exactLimit))
        assertContentEquals(other, cached)
        assertContentEquals(
            DnsMessageValidator.truncateResponseForClient(other, query, exactLimit),
            dnsUdpPayloadForClient(cached, query, 20)
        )
    }

    @Test
    fun acceptsMaximumCompleteResponsesCachesThemAndTruncatesForUdp() {
        val queryBytes = DnsTestMessages.query(type = 16, edns = true, udpPayloadSize = 65_535)
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val response = DnsTestMessages.responseWithLargeTextAnswer(queryBytes)

        assertEquals(DnsMessageValidator.MAX_DNS_RESPONSE_BYTES, response.size)
        assertTrue(DnsMessageValidator.isValidResponse(response, query))
        assertTrue(DnsMessageValidator.isCacheableResponse(response, query))
        assertFalse(DnsMessageValidator.isValidResponse(response + byteArrayOf(0), query))

        val udpLimit = DnsMessageValidator.maxClientUdpResponseBytes(query)
        assertEquals(1_472, udpLimit)
        val truncated = assertNotNull(DnsMessageValidator.truncateResponseForClient(response, query, udpLimit))
        assertTrue(truncated.size <= udpLimit)
        val entry = assertNotNull(DnsResponseCacheEntry.create(response, query) { 0L })
        assertContentEquals(truncated, entry.responseAtCurrentTime(query.transactionId, udpLimit))
        assertContentEquals(response, entry.responseAtCurrentTime())
        assertTrue(DnsMessageValidator.isTruncatedResponse(truncated, query))
        assertTrue(DnsMessageValidator.isValidResponse(truncated, query))
        assertEquals(0, readUnsignedShort(truncated, 6))
        assertFalse(DnsMessageValidator.isCacheableResponse(truncated, query))
    }

    @Test
    fun ipv6TruncationHonorsMtuWithoutChangingTheFullCachedAnswer() {
        val wire = DnsTestMessages.query(edns = true, udpPayloadSize = 4096)
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire)).query
        val full = DnsTestMessages.responseWithARecords(wire, answerCount = 100)
        val original = full.copyOf()
        val limit = DnsMessageValidator.maxClientUdpResponseBytes(query, ipHeaderBytes = 40)
        assertEquals(1452, limit)
        assertEquals(1232, DnsMessageValidator.maxClientUdpResponseBytes(query, 1280, 40))
        val noEdns = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(DnsTestMessages.query())
        ).query
        assertEquals(512, DnsMessageValidator.maxClientUdpResponseBytes(noEdns, ipHeaderBytes = 40))
        val truncated = assertNotNull(DnsMessageValidator.truncateResponseForClient(full, query, limit))
        assertTrue(truncated.size <= limit)
        assertTrue(DnsMessageValidator.isTruncatedResponse(truncated, query))
        assertTrue(DnsMessageValidator.isValidResponse(truncated, query))
        assertContentEquals(original, full)
        assertTrue(DnsMessageValidator.isCacheableResponse(full, query))
    }

    @Test
    fun capsClientUdpResponseByEdnsOr512AndTheConfiguredTunMtu() {
        val noEdns = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(DnsTestMessages.query())
        ).query
        val advertised600 = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(DnsTestMessages.query(edns = true, udpPayloadSize = 600))
        ).query
        val advertised4096 = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(
                DnsTestMessages.query(edns = true, udpPayloadSize = DnsMessageValidator.MAX_UDP_RESPONSE_BYTES)
            )
        ).query

        assertEquals(512, DnsMessageValidator.maxClientUdpResponseBytes(noEdns))
        assertEquals(600, DnsMessageValidator.maxClientUdpResponseBytes(advertised600))
        assertEquals(
            DnsResponsePacketBuilder.TUN_MTU_BYTES - DnsResponsePacketBuilder.IPV4_HEADER_BYTES -
                DnsResponsePacketBuilder.UDP_HEADER_BYTES,
            DnsMessageValidator.maxClientUdpResponseBytes(advertised4096)
        )
    }

    @Test
    fun truncatesAtResourceRecordBoundariesAndUpdatesSectionCounts() {
        val queryBytes = DnsTestMessages.query()
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val response = DnsTestMessages.responseWithARecords(
            queryBytes,
            answerCount = 1,
            authorityCount = 2,
            additionalCount = 1
        )
        val limit = query.questionEndOffset + 32

        val truncated = kotlin.test.assertNotNull(
            DnsMessageValidator.truncateResponseForClient(response, query, limit)
        )

        assertEquals(limit, truncated.size)
        assertEquals(0x0200, readUnsignedShort(truncated, 2) and 0x0200)
        assertEquals(1, readUnsignedShort(truncated, 6))
        assertEquals(1, readUnsignedShort(truncated, 8))
        assertEquals(0, readUnsignedShort(truncated, 10))
        assertTrue(DnsMessageValidator.isValidResponse(truncated, query))
    }

    @Test
    fun truncationHonorsNoEdns512AndEdnsTunPayloadCaps() {
        val noEdnsBytes = DnsTestMessages.query()
        val noEdns = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(noEdnsBytes)).query
        val noEdnsResponse = DnsTestMessages.responseWithARecords(noEdnsBytes, answerCount = 100)
        val noEdnsTruncated = kotlin.test.assertNotNull(
            DnsMessageValidator.truncateResponseForClient(
                noEdnsResponse,
                noEdns,
                DnsMessageValidator.maxClientUdpResponseBytes(noEdns)
            )
        )
        assertTrue(noEdnsTruncated.size <= 512)
        assertEquals(30, readUnsignedShort(noEdnsTruncated, 6))

        val ednsBytes = DnsTestMessages.query(
            edns = true,
            udpPayloadSize = DnsMessageValidator.MAX_UDP_RESPONSE_BYTES
        )
        val edns = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(ednsBytes)).query
        val ednsResponse = DnsTestMessages.responseWithARecords(ednsBytes, answerCount = 100)
        val ednsLimit = DnsMessageValidator.maxClientUdpResponseBytes(edns)
        val ednsTruncated = kotlin.test.assertNotNull(
            DnsMessageValidator.truncateResponseForClient(ednsResponse, edns, ednsLimit)
        )
        assertEquals(1472, ednsLimit)
        assertTrue(ednsTruncated.size <= ednsLimit)
        assertEquals(90, readUnsignedShort(ednsTruncated, 6))
        assertTrue(DnsMessageValidator.isValidResponse(ednsTruncated, edns))
    }
}
