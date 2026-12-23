package io.github.xiangwang2000.dnsshield.service

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DnsResponseValidationTest {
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
}
