package io.github.xiangwang2000.dnsshield.service

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class DnsResponseTruncationTest {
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
