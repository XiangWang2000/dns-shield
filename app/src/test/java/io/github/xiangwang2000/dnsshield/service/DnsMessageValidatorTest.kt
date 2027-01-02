package io.github.xiangwang2000.dnsshield.service

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DnsMessageValidatorTest {
    @Test
    fun onlyDetachedUdpPayloadsAreTakenByOwnership() {
        val wire = DnsTestMessages.query()
        val snapshot = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire)).query
        val owned = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseOwnedUdpQuery(wire)).query
        assertTrue(owned.wire === wire)
        assertFalse(snapshot.wire === wire)
        assertContentEquals(snapshot.wire, owned.wire)
    }

    @Test
    fun parsesAaaaAndEdnsQueriesWithoutTreatingMalformedNamesAsDomains() {
        val aResult = DnsMessageValidator.parseQuery(DnsTestMessages.query(name = "Ads.Example", type = 1))
        val aaaaResult = DnsMessageValidator.parseQuery(DnsTestMessages.query(name = "ads.example", type = 28))
        val ednsResult = DnsMessageValidator.parseQuery(DnsTestMessages.query(edns = true))

        val a = assertIs<DnsQueryParseResult.Valid>(aResult).query
        val aaaa = assertIs<DnsQueryParseResult.Valid>(aaaaResult).query
        val edns = assertIs<DnsQueryParseResult.Valid>(ednsResult).query
        assertEquals("ads.example", a.question.domainName)
        assertEquals(1, a.question.type)
        assertEquals(28, aaaa.question.type)
        assertEquals("example.com", edns.question.domainName)
        assertEquals(DnsTestMessages.queryQuestionEnd(edns.wire), edns.questionEndOffset)

        val binaryLabel = DnsTestMessages.query(name = "binary.example").also { it[13] = 0xFF.toByte() }
        val parsedBinaryLabel = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(binaryLabel)).query
        assertNull(parsedBinaryLabel.question.domainName)
    }

    @Test
    fun displayNameFoldsOnlyAsciiLettersAndNeverChangesWireLabels() {
        for (value in 0..255) {
            val wire = DnsTestMessages.query("A.B").also { it[15] = value.toByte() }
            val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire)).query
            val expected = if (value in 0x21..0x7E && value != '.'.code && value != '\\'.code) {
                "a." + value.toChar().lowercaseChar()
            } else null
            assertEquals(expected, query.question.domainName, "byte=$value")
            assertContentEquals(byteArrayOf(1, 65, 1, value.toByte(), 0), query.question.encodedName)
            assertContentEquals(wire, query.wire)
        }
        val root = DnsTestMessages.query("a").copyOf(12) + byteArrayOf(0, 0, 1, 0, 1)
        assertEquals(".", assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(root)).query.question.domainName)
    }

    @Test
    fun compressedQuestionsRetainLabelBoundariesAndOwnTheirBytes() {
        val prefix = DnsTestMessages.query("Example.COM")
        val offset = prefix.size
        val packet = prefix + byteArrayOf(1, 65, 0xC0.toByte(), 12, 0, 1, 0, 1)
        val parsed = assertNotNull(DnsWireReader.parseQuestion(packet, offset, includeDomainName = true))
        assertEquals(packet.size, parsed.nextOffset)
        packet.fill(0)
        assertEquals("a.example.com", parsed.question.domainName)
        fun matches(name: String) = parsed.question.matches(
            assertNotNull(DnsWireReader.parseQuestion(DnsTestMessages.query(name), 12)).question
        )
        assertTrue(matches("a.example.com"))
        assertFalse(matches("ae.xample.com"))
        val cycle = prefix + byteArrayOf(1, 65, 0xC0.toByte(), offset.toByte(), 0, 1, 0, 1)
        assertNull(DnsWireReader.parseQuestion(cycle, offset))
    }

    @Test
    fun compressedQuestionLimitsApplyToExpandedWireIncludingRoot() {
        val suffix = DnsTestMessages.query(List(3) { "z".repeat(63) }.joinToString("."))
        fun parse(length: Int): DnsWireReader.ParsedQuestion? {
            val frame = suffix + length.toByte() + ByteArray(length) { 65 } + byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1)
            return DnsWireReader.parseQuestion(frame, suffix.size, includeDomainName = true)
        }
        val longest = assertNotNull(parse(61)).question
        assertEquals(255, longest.encodedName.size)
        assertEquals(253, longest.domainName?.length)
        assertNull(parse(62))
    }

    @Test
    fun compressedBinaryLabelsRemainDistinctEvenWithoutDisplayNames() {
        fun question(prefix: Byte, suffix: Byte): DnsQuestion {
            val original = DnsTestMessages.query("a").also { it[13] = suffix }
            val packet = original + byteArrayOf(1, prefix, 0xC0.toByte(), 12, 0, 1, 0, 1)
            return assertNotNull(DnsWireReader.parseQuestion(packet, original.size, includeDomainName = true)).question
        }
        val binary = question(-1, -2)
        assertNull(binary.domainName)
        assertContentEquals(byteArrayOf(1, -1, 1, -2, 0), binary.encodedName)
        assertTrue(binary.matches(question(-1, -2)))
        assertFalse(binary.matches(question(-2, -2)))
        assertFalse(binary.matches(question(-1, -1)))
    }

    @Test
    fun preservesQueryInvariantsAcrossBoundedValidVariationsAndRejectsTruncations() {
        val variations = listOf(
            Triple("example.com", 1, false),
            Triple("Ads.Example", 28, false),
            Triple("one.two.example", 16, true)
        )
        val payloadSizes = listOf(0, 512, 1_232, 65_535)

        variations.forEachIndexed { variationIndex, (name, type, edns) ->
            val sizes = if (edns) payloadSizes else listOf(512)
            sizes.forEachIndexed { sizeIndex, payloadSize ->
                val wire = DnsTestMessages.query(
                    name = name,
                    type = type,
                    transactionId = 0x4000 + variationIndex * 16 + sizeIndex,
                    edns = edns,
                    udpPayloadSize = payloadSize
                )
                val parsed = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire)).query

                assertEquals(readUnsignedShort(wire, 0), parsed.transactionId)
                assertEquals(name.lowercase(), parsed.question.domainName)
                assertEquals(type, parsed.question.type)
                assertContentEquals(wire, parsed.wire)
                val expectedMaxUdpResponseBytes = if (edns) {
                    payloadSize.coerceAtLeast(512).coerceAtMost(DnsMessageValidator.MAX_UDP_RESPONSE_BYTES)
                } else {
                    512
                }
                assertEquals(expectedMaxUdpResponseBytes, parsed.maxUdpResponseBytes)

                for (length in 0 until wire.size) {
                    assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(wire.copyOf(length)))
                }

                val changedIdWire = wire.copyOf().also {
                    it[0] = (it[0].toInt() xor 0x5A).toByte()
                    it[1] = (it[1].toInt() xor 0xA5).toByte()
                }
                val changedIdQuery = assertIs<DnsQueryParseResult.Valid>(
                    DnsMessageValidator.parseQuery(changedIdWire)
                ).query
                assertEquals(readUnsignedShort(changedIdWire, 0), changedIdQuery.transactionId)
                assertContentEquals(changedIdWire, changedIdQuery.wire)
            }
        }
    }

    @Test
    fun preservesQueryInvariantsAndRejectsTruncatedMessagesAcrossFixedSeedCorpus() {
        val random = Random(0x5EED)
        val truncations = Random(0x5EED1)
        val names = listOf(
            "example.com",
            "Ads.Example",
            "one.two.example",
            "a",
            "xn--bcher-kva.example",
            listOf("a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)).joinToString(".")
        )
        val types = intArrayOf(1, 2, 16, 28, 65, 255)
        val classes = intArrayOf(1, 3, 4, 255)
        val udpPayloadSizes = intArrayOf(512, 1_232, 1_400, 4_096, 65_535)

        repeat(320) { caseIndex ->
            val name = names[random.nextInt(names.size)]
            val type = types[random.nextInt(types.size)]
            val clazz = classes[random.nextInt(classes.size)]
            val transactionId = random.nextInt(0x1_0000)
            val edns = random.nextBoolean()
            val udpPayloadSize = udpPayloadSizes[random.nextInt(udpPayloadSizes.size)]
            val context = "case=$caseIndex name=$name type=$type class=$clazz edns=$edns payload=$udpPayloadSize"
            val wire = DnsTestMessages.query(
                name = name,
                type = type,
                clazz = clazz,
                transactionId = transactionId,
                edns = edns,
                udpPayloadSize = udpPayloadSize
            )
            val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(wire), context).query
            val length = truncations.nextInt(wire.size)
            assertIs<DnsQueryParseResult.Rejected>(
                DnsMessageValidator.parseQuery(wire.copyOf(length)),
                "$context truncatedLength=$length"
            )

            assertEquals(transactionId, query.transactionId, context)
            assertEquals(name.lowercase(), query.question.domainName, context)
            assertContentEquals(wire.copyOfRange(12, query.questionEndOffset - 4), query.question.encodedName, context)
            assertEquals(type, query.question.type, context)
            assertEquals(clazz, query.question.clazz, context)
            assertEquals(0, query.opcode, context)
            assertEquals(DnsTestMessages.queryQuestionEnd(wire), query.questionEndOffset, context)
            assertContentEquals(wire, query.wire, context)
            assertFalse(query.hasSig0, context)
            val expectedMaxUdpResponseBytes = if (edns) {
                udpPayloadSize.coerceAtLeast(512).coerceAtMost(DnsMessageValidator.MAX_UDP_RESPONSE_BYTES)
            } else {
                512
            }
            assertEquals(expectedMaxUdpResponseBytes, query.maxUdpResponseBytes, context)

            for (length in 0 until wire.size) {
                assertIs<DnsQueryParseResult.Rejected>(
                    DnsMessageValidator.parseQuery(wire.copyOf(length)),
                    "$context truncatedLength=$length"
                )
            }
        }
    }

    @Test
    fun appliesSeparateUdpAndTcpQueryLimits() {
        fun queryWithPadding(size: Int): ByteArray {
            val query = DnsTestMessages.query(edns = true)
            val optionOffset = query.size
            val paddingLength = size - optionOffset - 4
            require(paddingLength >= 0)

            val paddedQuery = query.copyOf(size)
            fun writeU16(offset: Int, value: Int) {
                paddedQuery[offset] = (value ushr 8).toByte()
                paddedQuery[offset + 1] = value.toByte()
            }

            val optOffset = DnsTestMessages.queryQuestionEnd(query)
            writeU16(optOffset + 9, paddingLength + 4)
            writeU16(optionOffset, 12)
            writeU16(optionOffset + 2, paddingLength)
            return paddedQuery
        }

        val atLimit = queryWithPadding(4_096)
        assertEquals(4_096, atLimit.size)
        assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(atLimit))

        val overLimit = queryWithPadding(4_097)
        assertEquals(4_097, overLimit.size)
        assertEquals(
            RejectionReason.TOO_LARGE,
            assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(overLimit)).reason
        )

        val tcpLimit = DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES
        assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(overLimit, tcpLimit))
        val ownedTcp = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseOwnedTcpQuery(overLimit)).query
        assertTrue(ownedTcp.wire === overLimit)
        assertContentEquals(overLimit, ownedTcp.wire)
        assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryWithPadding(tcpLimit), tcpLimit))
        assertEquals(
            RejectionReason.TOO_LARGE,
            assertIs<DnsQueryParseResult.Rejected>(
                DnsMessageValidator.parseQuery(queryWithPadding(tcpLimit + 1), tcpLimit)
            ).reason
        )
    }

    @Test
    fun capsForwardedEdnsUdpPayloadToTheSupportedResponseSize() {
        val oversizedEdnsQuery = DnsTestMessages.query(edns = true, udpPayloadSize = 65_535)
        val parsed = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(oversizedEdnsQuery)).query
        val upstreamQuery = DnsMessageValidator.prepareUpstreamQuery(parsed)
        val upstreamParsed = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(upstreamQuery)).query

        assertEquals(65_535, readUnsignedShort(oversizedEdnsQuery, DnsTestMessages.queryQuestionEnd(oversizedEdnsQuery) + 3))
        assertEquals(DnsMessageValidator.MAX_UDP_RESPONSE_BYTES, parsed.maxUdpResponseBytes)
        assertEquals(DnsMessageValidator.MAX_UDP_RESPONSE_BYTES, upstreamParsed.maxUdpResponseBytes)
        assertEquals(DnsMessageValidator.MAX_UDP_RESPONSE_BYTES, readUnsignedShort(upstreamQuery, DnsTestMessages.queryQuestionEnd(upstreamQuery) + 3))

        val undersizedEdnsQuery = DnsTestMessages.query(edns = true, udpPayloadSize = 256)
        val undersizedParsed = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(undersizedEdnsQuery)).query
        val minimumSizeQuery = DnsMessageValidator.prepareUpstreamQuery(undersizedParsed)
        assertEquals(512, undersizedParsed.maxUdpResponseBytes)
        assertEquals(512, readUnsignedShort(minimumSizeQuery, DnsTestMessages.queryQuestionEnd(minimumSizeQuery) + 3))
    }

    @Test
    fun preservesSig0QueryBytesForPlaintextUpstream() {
        val signer = byteArrayOf(4, 't'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(), 't'.code.toByte(), 0)
        val signature = ByteArray(64) // Opaque signature bytes for the wire-preservation check.
        fun signedQuery(queryWire: ByteArray): ByteArray {
            val sigDataSize = 18 + signer.size + signature.size
            return java.nio.ByteBuffer.allocate(queryWire.size + 11 + sigDataSize)
                .put(queryWire)
                .put(0)
                .putShort(24)
                .putShort(255)
                .putInt(0)
                .putShort(sigDataSize.toShort())
                .putShort(0) // SIG(0) covers the transaction.
                .put(15)
                .put(0)
                .putInt(0)
                .putInt(0)
                .putInt(0)
                .putShort(0)
                .put(signer)
                .put(signature)
                .array()
                .also { it[11] = (readUnsignedShort(queryWire, 10) + 1).toByte() }
        }

        listOf(
            DnsTestMessages.query(edns = true, udpPayloadSize = 8_192) to DnsMessageValidator.MAX_UDP_RESPONSE_BYTES,
            DnsTestMessages.query(transactionId = 0xBEEF) to 512
        ).forEach { (queryWire, expectedUdpSize) ->
            val signedWire = signedQuery(queryWire)
            val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(signedWire)).query
            assertTrue(query.hasSig0)
            assertEquals(expectedUdpSize, query.maxUdpResponseBytes)
            assertNull(DnsMessageValidator.withEdnsForSystemRetry(query))

            val upstreamWire = DnsMessageValidator.prepareUpstreamQuery(query)
            val upstreamId = DnsMessageValidator.assignPlaintextTransactionId(upstreamWire, query) {
                error("A SIG(0) query must keep its client ID")
            }
            assertEquals(query.transactionId, upstreamId)
            assertContentEquals(signedWire, upstreamWire)
        }
    }

    @Test
    fun rejectsTruncatedHeadersUnsupportedOpcodesAndQuestionCounts() {
        assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(ByteArray(11)))

        val response = DnsTestMessages.response(DnsTestMessages.query())
        assertEquals(
            RejectionReason.RESPONSE_PACKET,
            assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(response)).reason
        )

        val unsupportedOpcode = DnsTestMessages.query().also { it[2] = 0x09 }
        assertEquals(
            RejectionReason.UNSUPPORTED_OPCODE,
            assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(unsupportedOpcode)).reason
        )

        val wrongQuestionCount = DnsTestMessages.query().also { it[5] = 2 }
        assertEquals(
            RejectionReason.QUESTION_COUNT,
            assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(wrongQuestionCount)).reason
        )

        val truncatedLabel = DnsTestMessages.query().also { it[12] = 63 }
        assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(truncatedLabel))

        val duplicateOptQuery = DnsTestMessages.duplicateAdditionalOpt(DnsTestMessages.query(edns = true))
        assertEquals(
            RejectionReason.INVALID_SECTION,
            assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(duplicateOptQuery)).reason
        )
    }

    @Test
    fun buildsHeaderOnlyFormErrForBoundedQueryMessages() {
        val request = DnsTestMessages.query(transactionId = 0xBEEF).also {
            val requestFlags = 0x0100 or 0x0038
            it[2] = (requestFlags ushr 8).toByte()
            it[3] = requestFlags.toByte()
            it[5] = 2
        }
        val reason = assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(request)).reason
        assertEquals(RejectionReason.QUESTION_COUNT, reason)
        val response = assertNotNull(DnsMessageValidator.buildParseErrorResponse(request, reason))
        val requestFlags = readUnsignedShort(request, 2)
        val responseFlags = readUnsignedShort(response, 2)

        assertEquals(12, response.size)
        assertEquals(0xBEEF, readUnsignedShort(response, 0))
        assertEquals(0x8000 or (requestFlags and 0x7800) or (requestFlags and 0x0110) or 1, responseFlags)
        assertEquals(0, readUnsignedShort(response, 4))
        assertEquals(0, readUnsignedShort(response, 6))
        assertEquals(0, readUnsignedShort(response, 8))
        assertEquals(0, readUnsignedShort(response, 10))

        assertNull(DnsMessageValidator.buildParseErrorResponse(ByteArray(11), RejectionReason.TOO_SHORT))
        assertNull(
            DnsMessageValidator.buildParseErrorResponse(
                ByteArray(DnsMessageValidator.MAX_UDP_QUERY_BYTES + 1),
                RejectionReason.TOO_LARGE
            )
        )
        assertNull(
            DnsMessageValidator.buildParseErrorResponse(
                DnsTestMessages.response(request),
                RejectionReason.RESPONSE_PACKET
            )
        )
    }

    @Test
    fun parseErrorResponseCopiesTheCheckingDisabledBit() {
        fun parseErrorFlags(requestFlags: Int): Int {
            val request = DnsTestMessages.query(transactionId = 0x1234).also {
                it[2] = (requestFlags ushr 8).toByte()
                it[3] = requestFlags.toByte()
                it[5] = 2
            }
            val reason = assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(request)).reason
            val response = assertNotNull(DnsMessageValidator.buildParseErrorResponse(request, reason))
            return readUnsignedShort(response, 2)
        }

        assertEquals(0x8001 or 0x0100 or 0x0010, parseErrorFlags(0x0100 or 0x0010))
        assertEquals(0x8001 or 0x0100, parseErrorFlags(0x0100))
        // AD and other header flags must not be echoed back in a parse error.
        assertEquals(0x8001 or 0x0100 or 0x0010, parseErrorFlags(0x0120 or 0x0010 or 0x0001))
    }

    @Test
    fun syntheticNxDomainAndServFailHaveConsistentCountsAndDropUncopiedEdnsData() {
        val queryBytes = DnsTestMessages.query(edns = true).apply {
            this[3] = (this[3].toInt() or 0x20).toByte()
        }
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        listOf(
            DnsMessageValidator.buildNxDomainResponse(query) to 3,
            DnsMessageValidator.buildServFailResponse(query) to 2
        ).forEach { (response, expectedRcode) ->
            assertEquals(query.questionEndOffset, response.size)
            assertEquals(1, readUnsignedShort(response, 4))
            assertEquals(0, readUnsignedShort(response, 6))
            assertEquals(0, readUnsignedShort(response, 8))
            assertEquals(0, readUnsignedShort(response, 10))
            assertEquals(0, response[3].toInt() and 0x20)
            assertEquals(expectedRcode, response[3].toInt() and 0x0F)
            assertTrue(DnsMessageValidator.isValidResponse(response, query))
            val independentlyParsed = DnsTestMessages.parseSimpleResponseIndependently(response)
            assertEquals(expectedRcode, independentlyParsed?.rcode)
            assertEquals("example.com", independentlyParsed?.name)
            assertEquals(0, independentlyParsed?.answerCount)
            assertEquals(0, independentlyParsed?.authorityCount)
            assertEquals(0, independentlyParsed?.additionalCount)
            assertContentEquals(
                queryBytes.copyOfRange(12, query.questionEndOffset),
                response.copyOfRange(12, query.questionEndOffset)
            )
        }
    }
}
