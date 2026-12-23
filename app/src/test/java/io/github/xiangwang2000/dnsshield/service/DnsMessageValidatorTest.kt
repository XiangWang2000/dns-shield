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
            assertContentEquals(byteArrayOf(65), query.question.labels.first())
            assertContentEquals(byteArrayOf(value.toByte()), query.question.labels.last())
            assertContentEquals(wire, query.wire)
        }
        val root = DnsTestMessages.query("a").copyOf(12) + byteArrayOf(0, 0, 1, 0, 1)
        assertEquals(".", assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(root)).query.question.domainName)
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
            assertEquals(name.split('.').size, query.question.labels.size, context)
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
    fun addsPlainEdnsOnlyToUnsignedPureQuestionClassicQueriesForSystemRetry() {
        val queryBytes = DnsTestMessages.query(name = "txt.example", type = 16)
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val originalWire = query.wire.copyOf()

        val retry = assertNotNull(DnsMessageValidator.withEdnsForSystemRetry(query))
        val optOffset = queryBytes.size
        assertEquals(queryBytes.size + 11, retry.wire.size)
        val expectedPrefix = queryBytes.copyOf().also { it[11] = 1 }
        assertContentEquals(expectedPrefix, retry.wire.copyOfRange(0, queryBytes.size))
        assertEquals(0x0100, readUnsignedShort(retry.wire, 2))
        assertEquals(1, readUnsignedShort(retry.wire, 10))
        assertEquals(0, retry.wire[optOffset].toInt())
        assertEquals(41, readUnsignedShort(retry.wire, optOffset + 1))
        assertEquals(4096, readUnsignedShort(retry.wire, optOffset + 3))
        assertEquals(0L, retry.wire.copyOfRange(optOffset + 5, optOffset + 9).fold(0L) { value, byte ->
            (value shl 8) or (byte.toLong() and 0xFFL)
        })
        assertEquals(0, readUnsignedShort(retry.wire, optOffset + 9))
        assertEquals(DnsMessageValidator.MAX_UDP_RESPONSE_BYTES, retry.maxUdpResponseBytes)
        assertContentEquals(originalWire, query.wire)

        val ednsQuery = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(DnsTestMessages.query(edns = true, udpPayloadSize = 4096))
        ).query
        assertNull(DnsMessageValidator.withEdnsForSystemRetry(ednsQuery))

        val answerQuery = DnsTestMessages.responseWithARecords(queryBytes, answerCount = 1).also {
            it[2] = 0x01
            it[3] = 0
        }
        val parsedAnswerQuery = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(answerQuery)).query
        assertNull(DnsMessageValidator.withEdnsForSystemRetry(parsedAnswerQuery))

        val additionalQuery = DnsTestMessages.responseWithARecords(queryBytes, answerCount = 0, additionalCount = 1).also {
            it[2] = 0x01
            it[3] = 0
        }
        val parsedAdditionalQuery = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(additionalQuery)
        ).query
        assertNull(DnsMessageValidator.withEdnsForSystemRetry(parsedAdditionalQuery))

        val signedQuery = queryBytes.copyOf(queryBytes.size + 28).also { wire ->
            val recordOffset = queryBytes.size
            wire[2] = 0x01
            wire[3] = 0
            wire[recordOffset] = 0 // TSIG owner name.
            wire[recordOffset + 1] = 0
            wire[recordOffset + 2] = 250.toByte()
            wire[recordOffset + 3] = 0xFF.toByte()
            wire[recordOffset + 4] = 0xFF.toByte()
            wire[recordOffset + 9] = 0
            wire[recordOffset + 10] = 17
            wire[recordOffset + 11] = 0 // Algorithm name.
            wire[recordOffset + 22] = 0x12
            wire[recordOffset + 23] = 0x34
            wire[10] = 0
            wire[11] = 1
        }
        val parsedSignedQuery = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(signedQuery)).query
        assertNull(DnsMessageValidator.withEdnsForSystemRetry(parsedSignedQuery))
    }

    @Test
    fun enlargesOnlyTheSoleExistingOptAndPreservesItsFlagsAndOptions() {
        fun writeShort(wire: ByteArray, offset: Int, value: Int) {
            wire[offset] = (value ushr 8).toByte()
            wire[offset + 1] = value.toByte()
        }

        val base = DnsTestMessages.query(name = "txt.example", type = 16, edns = true, udpPayloadSize = 1232)
        val optOffset = DnsTestMessages.queryQuestionEnd(base)
        val option = byteArrayOf(0, 12, 0, 4, 1, 2, 3, 4)
        val queryBytes = base.copyOf(base.size + option.size).also { wire ->
            wire[optOffset + 7] = 0x80.toByte() // Preserve the DO flag.
            writeShort(wire, optOffset + 9, option.size)
            System.arraycopy(option, 0, wire, optOffset + 11, option.size)
        }
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val originalWire = query.wire.copyOf()

        val retry = assertNotNull(DnsMessageValidator.withEdnsForSystemRetry(query))
        val expectedWire = originalWire.copyOf().also {
            writeShort(it, optOffset + 3, DnsMessageValidator.MAX_UDP_RESPONSE_BYTES)
        }
        assertContentEquals(expectedWire, retry.wire)
        assertContentEquals(originalWire, query.wire)
        assertEquals(4096, retry.maxUdpResponseBytes)
        assertEquals(optOffset + 3, retry.udpPayloadSizeOffset)
        assertEquals(0x8000, readUnsignedShort(retry.wire, optOffset + 7))
        assertContentEquals(option, retry.wire.copyOfRange(optOffset + 11, retry.wire.size))

        val alreadyMaximum = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(
                DnsTestMessages.query(name = "txt.example", type = 16, edns = true, udpPayloadSize = 4096)
            )
        ).query
        assertNull(DnsMessageValidator.withEdnsForSystemRetry(alreadyMaximum))

        val clampedMaximum = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(
                DnsTestMessages.query(name = "txt.example", type = 16, edns = true, udpPayloadSize = 65_535)
            )
        ).query
        assertNull(DnsMessageValidator.withEdnsForSystemRetry(clampedMaximum))

        val noEdns = DnsTestMessages.query(name = "txt.example", type = 16)
        val extraRecord = DnsTestMessages.responseWithARecords(noEdns, answerCount = 1)
            .copyOfRange(noEdns.size, noEdns.size + 16)
        val queryWithAnotherAdditional = queryBytes.copyOf(queryBytes.size + extraRecord.size).also { wire ->
            wire[11] = 2
            System.arraycopy(extraRecord, 0, wire, queryBytes.size, extraRecord.size)
        }
        val parsedWithAnotherAdditional = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(queryWithAnotherAdditional)
        ).query
        assertNull(DnsMessageValidator.withEdnsForSystemRetry(parsedWithAnotherAdditional))
    }

    @Test
    fun stripsSyntheticEdnsAndLaterAdditionalsFromValidatedResponses() {
        val originalBytes = DnsTestMessages.query(name = "txt.example", type = 16)
        val original = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(originalBytes)).query
        val retry = assertNotNull(DnsMessageValidator.withEdnsForSystemRetry(original))
        val prefix = DnsTestMessages.responseWithARecords(retry.wire, answerCount = 1, additionalCount = 1)
        val precedingAdditional = prefix.copyOfRange(prefix.size - 16, prefix.size)
        val fullResponse = prefix.copyOf(prefix.size + 27).also { wire ->
            fun writeShort(offset: Int, value: Int) {
                wire[offset] = (value ushr 8).toByte()
                wire[offset + 1] = value.toByte()
            }

            writeShort(10, 3)
            val optOffset = prefix.size
            wire[optOffset] = 0
            writeShort(optOffset + 1, 41)
            writeShort(optOffset + 3, DnsMessageValidator.MAX_UDP_RESPONSE_BYTES)
            writeShort(optOffset + 9, 0)
            System.arraycopy(precedingAdditional, 0, wire, optOffset + 11, precedingAdditional.size)
        }

        assertTrue(DnsMessageValidator.isValidResponse(fullResponse, retry))
        val sanitized = assertNotNull(DnsMessageValidator.withoutSyntheticEdns(fullResponse, retry, original))
        assertContentEquals(prefix, sanitized)
        assertEquals(1, readUnsignedShort(sanitized, 6))
        assertEquals(0, readUnsignedShort(sanitized, 8))
        assertEquals(1, readUnsignedShort(sanitized, 10))
        assertTrue(DnsMessageValidator.isValidResponse(sanitized, original))

        val responseWithoutOpt = DnsTestMessages.response(retry.wire)
        assertContentEquals(
            responseWithoutOpt,
            assertNotNull(DnsMessageValidator.withoutSyntheticEdns(responseWithoutOpt, retry, original))
        )
    }

    @Test
    fun detectsFinalAdditionalSig0WithoutModifyingSignedResponses() {
        val queryBytes = DnsTestMessages.query()
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val signerName = DnsTestMessages.encodedName("signer.example")
        fun signatureRecord(
            typeCovered: Int = 0,
            clazz: Int = 255,
            ownerName: String = ""
        ) = DnsTestResourceRecord(
            type = 24,
            ttl = 0,
            clazz = clazz,
            ownerName = ownerName,
            data = ByteArray(18 + signerName.size + 1).also { data ->
                data[0] = (typeCovered ushr 8).toByte()
                data[1] = typeCovered.toByte()
                data[2] = 15 // Algorithm; signature contents remain opaque to structural validation.
                System.arraycopy(signerName, 0, data, 18, signerName.size)
                data[data.lastIndex] = 0x5A
            }
        )
        val answer = DnsTestResourceRecord(type = 1, ttl = 60, data = byteArrayOf(192.toByte(), 0, 2, 1))
        val ordinaryResponse = DnsTestMessages.responseWithRecords(queryBytes, answers = listOf(answer))
        val ordinaryValidation = DnsMessageValidator.validateResponse(ordinaryResponse, query)
        assertEquals(0, ordinaryValidation.responseCode)
        assertFalse(ordinaryValidation.hasSig0)
        assertFalse(DnsMessageValidator.hasSig0Response(ordinaryResponse, query))
        assertTrue(DnsMessageValidator.isCacheableResponse(ordinaryResponse, query))

        val signedResponse = DnsTestMessages.responseWithRecords(
            queryBytes,
            answers = listOf(answer),
            additionals = listOf(signatureRecord())
        )
        val signedValidation = DnsMessageValidator.validateResponse(signedResponse, query)
        assertEquals(0, signedValidation.responseCode)
        assertTrue(signedValidation.hasSig0)
        assertTrue(DnsMessageValidator.hasSig0Response(signedResponse, query))
        assertFalse(DnsMessageValidator.isCacheableResponse(signedResponse, query))
        val validated = assertNotNull(DnsMessageValidator.validateResponseForCache(signedResponse, query))
        assertNull(validated.cacheRecords)
        assertContentEquals(signedResponse, validated.wire)
        assertContentEquals(
            signedResponse,
            assertNotNull(DnsMessageValidator.truncateResponseForClient(signedResponse, query, signedResponse.size))
        )
        assertNull(DnsMessageValidator.truncateResponseForClient(signedResponse, query, signedResponse.size - 1))

        val signatureBeforeAnotherAdditional = DnsTestMessages.responseWithRecords(
            queryBytes,
            answers = listOf(answer),
            additionals = listOf(
                signatureRecord(typeCovered = 1, clazz = 1, ownerName = "example.com"),
                DnsTestResourceRecord(type = 1, ttl = 60, data = byteArrayOf(192.toByte(), 0, 2, 2))
            )
        )
        val otherFinalSig = DnsTestMessages.responseWithRecords(
            queryBytes,
            answers = listOf(answer),
            additionals = listOf(signatureRecord(typeCovered = 1, clazz = 1, ownerName = "example.com"))
        )
        assertFalse(DnsMessageValidator.hasSig0Response(signatureBeforeAnotherAdditional, query))
        assertFalse(DnsMessageValidator.hasSig0Response(otherFinalSig, query))

        val original = query
        val retry = assertNotNull(DnsMessageValidator.withEdnsForSystemRetry(original))
        val signedRetryResponse = DnsTestMessages.responseWithRecords(
            retry.wire,
            additionals = listOf(
                DnsTestResourceRecord(type = 41, ttl = 0, clazz = 4096, ownerName = "", data = byteArrayOf()),
                signatureRecord()
            )
        )
        assertTrue(DnsMessageValidator.hasSig0Response(signedRetryResponse, retry))
        assertNull(DnsMessageValidator.withoutSyntheticEdns(signedRetryResponse, retry, original))
    }

    @Test
    fun rejectsInvalidOrUnrepresentableSyntheticEdnsResponses() {
        val original = assertIs<DnsQueryParseResult.Valid>(
            DnsMessageValidator.parseQuery(DnsTestMessages.query(name = "txt.example", type = 16))
        ).query
        val retry = assertNotNull(DnsMessageValidator.withEdnsForSystemRetry(original))

        val wrongId = DnsTestMessages.response(retry.wire, transactionId = retry.transactionId + 1)
        val wrongQuestion = DnsTestMessages.response(retry.wire, name = "other.example")
        val malformed = DnsTestMessages.response(retry.wire) + byteArrayOf(0)
        val extendedRcode = DnsTestMessages.responseWithOpt(retry.wire, extendedRcode = 1)
        val unsupportedVersion = DnsTestMessages.responseWithOpt(retry.wire, extendedRcode = 0).also {
            it[DnsTestMessages.queryQuestionEnd(retry.wire) + 6] = 1
        }

        listOf(wrongId, wrongQuestion, malformed, extendedRcode, unsupportedVersion).forEach { response ->
            assertNull(DnsMessageValidator.withoutSyntheticEdns(response, retry, original))
        }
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
    fun acceptsBackwardCompressedRecordNamesAndRejectsCompressionLoops() {
        val query = DnsTestMessages.query()
        val compressedRecord = query.copyOf(query.size + 12).also { message ->
            message[10] = 0
            message[11] = 1
            val offset = query.size
            message[offset] = 0xC0.toByte()
            message[offset + 1] = 12
            message[offset + 2] = 0xFD.toByte()
            message[offset + 3] = 0xE8.toByte()
            message[offset + 4] = 0
            message[offset + 5] = 1
        }
        assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(compressedRecord))

        val pointerLoop = query.copyOf(query.size + 12).also { message ->
            message[10] = 0
            message[11] = 1
            val offset = query.size
            message[offset] = 0xC0.toByte()
            message[offset + 1] = offset.toByte()
            message[offset + 2] = 0xFD.toByte()
            message[offset + 3] = 0xE8.toByte()
            message[offset + 4] = 0
            message[offset + 5] = 1
        }
        assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(pointerLoop))

        val recordOffset = query.size
        val backwardLoop = compressedRecord.copyOfRange(0, recordOffset) +
            byteArrayOf(1, 'a'.code.toByte(), 0xC0.toByte(), recordOffset.toByte()) +
            compressedRecord.copyOfRange(recordOffset + 2, compressedRecord.size)
        assertIs<DnsQueryParseResult.Rejected>(DnsMessageValidator.parseQuery(backwardLoop))
    }

    @Test
    fun validatesResponseIdFlagsAndQuestionBeforeAccepting() {
        val queryBytes = DnsTestMessages.query(name = "Ads.Example", type = 28)
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val valid = DnsTestMessages.response(queryBytes, name = "ads.example")
        assertTrue(DnsMessageValidator.isValidResponse(valid, query))

        val wrongId = valid.copyOf().also { it[1] = (it[1].toInt() xor 1).toByte() }
        val notAResponse = valid.copyOf().also { it[2] = (it[2].toInt() and 0x7F).toByte() }
        val wrongType = valid.copyOf().also { it[it.size - 3] = (it[it.size - 3].toInt() xor 1).toByte() }
        val wrongQuestion = DnsTestMessages.response(queryBytes, name = "other.example")
        val malformedTail = valid + byteArrayOf(1)

        assertFalse(DnsMessageValidator.isValidResponse(wrongId, query))
        assertFalse(DnsMessageValidator.isValidResponse(notAResponse, query))
        assertFalse(DnsMessageValidator.isValidResponse(wrongType, query))
        assertFalse(DnsMessageValidator.isValidResponse(wrongQuestion, query))
        assertFalse(DnsMessageValidator.isValidResponse(malformedTail, query))
    }

    @Test
    fun validatesCompressedResponseQuestionWithTheSameExpandedLabels() {
        val queryBytes = DnsTestMessages.query(name = "abc").apply {
            this[14] = 0
            this[15] = 0
        }
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val response = queryBytes.copyOfRange(0, 16).apply { this[2] = 0x81.toByte() } +
            byteArrayOf(0xC0.toByte(), 14) + queryBytes.copyOfRange(17, queryBytes.size)

        // The pointer targets a root label inside the earlier binary label.
        assertTrue(DnsMessageValidator.isValidResponse(response, query))
        response[17] = 16 // Self-reference must still be rejected.
        assertFalse(DnsMessageValidator.isValidResponse(response, query))
    }

    @Test
    fun rejectsMalformedKnownRecordDataAndDoesNotCacheServFailOrTruncatedResponses() {
        val queryBytes = DnsTestMessages.query()
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val malformedAResponse = DnsTestMessages.responseWithAnswer(queryBytes, type = 1, data = byteArrayOf(192.toByte()))
        val aaaaQueryBytes = DnsTestMessages.query(type = 28)
        val aaaaQuery = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(aaaaQueryBytes)).query
        val malformedAaaaResponse = DnsTestMessages.responseWithAnswer(aaaaQueryBytes, type = 28, data = ByteArray(15))
        assertFalse(DnsMessageValidator.isValidResponse(malformedAResponse, query))
        assertFalse(DnsMessageValidator.isValidResponse(malformedAaaaResponse, aaaaQuery))

        val servFail = DnsMessageValidator.buildServFailResponse(query)
        val truncated = DnsTestMessages.response(queryBytes, flags = 0x8380)
        val noError = DnsTestMessages.response(queryBytes)
        val nxDomain = DnsMessageValidator.buildNxDomainResponse(query)
        assertTrue(DnsMessageValidator.isValidResponse(servFail, query))
        assertTrue(DnsMessageValidator.isValidResponse(truncated, query))
        assertFalse(DnsMessageValidator.isCacheableResponse(servFail, query))
        assertFalse(DnsMessageValidator.isCacheableResponse(truncated, query))
        assertFalse(DnsMessageValidator.isCacheableResponse(noError, query))
        assertFalse(DnsMessageValidator.isCacheableResponse(nxDomain, query))
    }

    @Test
    fun validatesAfsdbKeyAndPxRecordLayouts() {
        val queryBytes = DnsTestMessages.query()
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val hostname = DnsTestMessages.encodedName("server.example")
        val mappingNames = DnsTestMessages.encodedName("mail.example") +
            DnsTestMessages.encodedName("x400.example")

        val afsdb = DnsTestMessages.responseWithAnswer(
            queryBytes,
            type = 18,
            data = byteArrayOf(0, 1) + hostname
        )
        val key = DnsTestMessages.responseWithAnswer(
            queryBytes,
            type = 25,
            data = byteArrayOf(0, 1, 3, 8, 0x7F)
        )
        val px = DnsTestMessages.responseWithAnswer(
            queryBytes,
            type = 26,
            data = byteArrayOf(0, 50) + mappingNames
        )

        assertTrue(DnsMessageValidator.isValidResponse(afsdb, query))
        assertTrue(DnsMessageValidator.isValidResponse(key, query))
        assertTrue(DnsMessageValidator.isValidResponse(px, query))
        assertFalse(
            DnsMessageValidator.isValidResponse(
                DnsTestMessages.responseWithAnswer(queryBytes, type = 18, data = byteArrayOf(0, 1)),
                query
            )
        )
        assertFalse(
            DnsMessageValidator.isValidResponse(
                DnsTestMessages.responseWithAnswer(queryBytes, type = 25, data = byteArrayOf(0, 1, 3)),
                query
            )
        )
    }

    @Test
    fun doesNotCacheResponsesWithEdnsExtendedErrorCodes() {
        val queryBytes = DnsTestMessages.query(edns = true)
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val noError = DnsTestMessages.responseWithOpt(queryBytes, extendedRcode = 0)
        val badVersion = DnsTestMessages.responseWithOpt(queryBytes, extendedRcode = 1)
        val misplacedOpt = DnsTestMessages.responseWithOpt(queryBytes, extendedRcode = 0, section = 0)
        val duplicateOpt = DnsTestMessages.responseWithOpt(queryBytes, extendedRcode = 0, copies = 2)

        assertTrue(DnsMessageValidator.isValidResponse(badVersion, query))
        assertEquals(16, assertNotNull(DnsMessageValidator.validateResponseForCache(badVersion, query)).responseCode)
        assertNull(DnsMessageValidator.validateResponseForCache(misplacedOpt, query))
        assertNull(DnsMessageValidator.validateResponseForCache(duplicateOpt, query))
        assertFalse(DnsMessageValidator.isCacheableResponse(noError, query))
        assertFalse(DnsMessageValidator.isCacheableResponse(badVersion, query))
        assertFalse(DnsMessageValidator.isValidResponse(misplacedOpt, query))
        assertFalse(DnsMessageValidator.isValidResponse(duplicateOpt, query))
    }

    @Test
    fun checksExpandedOwnerNameOfCompressedOptRecord() {
        val queryBytes = DnsTestMessages.query(edns = true)
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val response = DnsTestMessages.responseWithOpt(queryBytes, extendedRcode = 0)
        val ownerOffset = DnsTestMessages.queryQuestionEnd(queryBytes)
        val compressed = response.copyOfRange(0, ownerOffset) +
            byteArrayOf(0xC0.toByte(), (ownerOffset - 5).toByte()) +
            response.copyOfRange(ownerOffset + 1, response.size)

        // The last name byte before QTYPE and QCLASS is the root label.
        assertTrue(DnsMessageValidator.isValidResponse(compressed, query))
        compressed[ownerOffset + 1] = 12 // Points to the first non-empty question label.
        assertFalse(DnsMessageValidator.isValidResponse(compressed, query))
    }

    @Test
    fun rejectsOptResponseToQueryThatDidNotOfferEdns() {
        val queryBytes = DnsTestMessages.query()
        val query = assertIs<DnsQueryParseResult.Valid>(DnsMessageValidator.parseQuery(queryBytes)).query
        val unsolicitedOpt = DnsTestMessages.responseWithOpt(queryBytes, extendedRcode = 0)

        assertFalse(DnsMessageValidator.isValidResponse(unsolicitedOpt, query))
        assertNull(DnsMessageValidator.validateResponseForCache(unsolicitedOpt, query))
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
