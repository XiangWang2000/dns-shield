package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.service.DnsWireReader.HEADER_BYTES
import io.github.xiangwang2000.dnsshield.service.DnsWireReader.ParsedRecord
import io.github.xiangwang2000.dnsshield.service.DnsWireReader.parseQuestion
import io.github.xiangwang2000.dnsshield.service.DnsWireReader.readUnsignedInt
import io.github.xiangwang2000.dnsshield.service.DnsWireReader.skipRecords
import java.security.SecureRandom

internal object DnsMessageValidator {
    const val MAX_UDP_QUERY_BYTES = 4_096
    const val MAX_UDP_RESPONSE_BYTES = 4_096
    const val MAX_DNS_RESPONSE_BYTES = 65_535
    const val MAX_DNS_MESSAGE_BYTES = MAX_UDP_RESPONSE_BYTES
    private val transactionIdRandom = SecureRandom()

    fun parseQuery(
        message: ByteArray,
        maxMessageBytes: Int = MAX_UDP_QUERY_BYTES
    ): DnsQueryParseResult = parseQuery(message, maxMessageBytes, copyWire = true)

    /** Takes ownership of the detached UDP payload, never the reusable TUN read buffer. */
    internal fun parseOwnedUdpQuery(payload: ByteArray): DnsQueryParseResult =
        parseQuery(payload, MAX_UDP_QUERY_BYTES, copyWire = false)

    /** Takes ownership of the dedicated payload returned by the DNS/TCP frame reader. */
    internal fun parseOwnedTcpQuery(payload: ByteArray): DnsQueryParseResult =
        parseQuery(payload, DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES, copyWire = false)

    private fun parseQuery(message: ByteArray, maxMessageBytes: Int, copyWire: Boolean): DnsQueryParseResult {
        if (message.size < HEADER_BYTES) return DnsQueryParseResult.Rejected(RejectionReason.TOO_SHORT)
        if (message.size > maxMessageBytes) return DnsQueryParseResult.Rejected(RejectionReason.TOO_LARGE)

        val flags = readUnsignedShort(message, 2)
        if (flags and 0x8000 != 0) return DnsQueryParseResult.Rejected(RejectionReason.RESPONSE_PACKET)
        val opcode = flags ushr 11 and 0x0F
        if (opcode != 0) return DnsQueryParseResult.Rejected(RejectionReason.UNSUPPORTED_OPCODE)
        if (readUnsignedShort(message, 4) != 1) {
            return DnsQueryParseResult.Rejected(RejectionReason.QUESTION_COUNT)
        }

        val parsedQuestion = parseQuestion(message, HEADER_BYTES, includeDomainName = true)
            ?: return DnsQueryParseResult.Rejected(RejectionReason.INVALID_QUESTION)
        val answerCount = readUnsignedShort(message, 6)
        val authorityCount = readUnsignedShort(message, 8)
        val additionalCount = readUnsignedShort(message, 10)
        var optRecord: ParsedRecord? = null
        var hasSig0 = false
        val endOffset = skipRecords(
            message, parsedQuestion.nextOffset, answerCount, authorityCount, additionalCount
        ) { record, _, section, index ->
            if (record.type == 41) optRecord = record
            if (section == 2 && index == additionalCount - 1 && record.type == 24) {
                hasSig0 = readUnsignedShort(message, record.rdataOffset) == 0
            }
        } ?: return DnsQueryParseResult.Rejected(RejectionReason.INVALID_SECTION)
        if (endOffset != message.size) return DnsQueryParseResult.Rejected(RejectionReason.TRAILING_DATA)
        val advertisedUdpPayloadSize = optRecord?.clazz ?: 512

        return DnsQueryParseResult.Valid(
            ParsedDnsQuery(
                wire = if (copyWire) message.copyOf() else message,
                question = parsedQuestion.question,
                questionEndOffset = parsedQuestion.nextOffset,
                opcode = opcode,
                maxUdpResponseBytes = advertisedUdpPayloadSize.coerceAtLeast(512).coerceAtMost(MAX_UDP_RESPONSE_BYTES),
                udpPayloadSizeOffset = optRecord?.classOffset,
                hasSig0 = hasSig0
            )
        )
    }

    fun isValidResponse(
        response: ByteArray,
        query: ParsedDnsQuery,
        expectedTransactionId: Int = query.transactionId
    ): Boolean = validateResponse(response, query, expectedTransactionId).isValid

    /** Returns the wire RCODE, including EDNS extended RCODE, or -1 for an invalid response. */
    internal fun validatedResponseCode(
        response: ByteArray,
        query: ParsedDnsQuery,
        expectedTransactionId: Int = query.transactionId
    ): Int = validateResponse(response, query, expectedTransactionId).responseCode

    internal fun validateResponse(
        response: ByteArray,
        query: ParsedDnsQuery,
        expectedTransactionId: Int = query.transactionId
    ): DnsResponseValidation = validateResponseWithRecords(
        response,
        query,
        expectedTransactionId
    ) { _, _, _, _ -> }

    private inline fun validateResponseWithRecords(
        response: ByteArray,
        query: ParsedDnsQuery,
        expectedTransactionId: Int = query.transactionId,
        onRecord: (ParsedRecord, Int, Int, Int) -> Unit
    ): DnsResponseValidation {
        if (response.size < HEADER_BYTES || response.size > MAX_DNS_RESPONSE_BYTES) return DnsResponseValidation.Invalid
        if (readUnsignedShort(response, 0) != expectedTransactionId) return DnsResponseValidation.Invalid

        val flags = readUnsignedShort(response, 2)
        if (flags and 0x8000 == 0 || flags ushr 11 and 0x0F != query.opcode) return DnsResponseValidation.Invalid
        if (readUnsignedShort(response, 4) != 1) return DnsResponseValidation.Invalid

        val questionEnd = matchingUncompressedQuestionEnd(response, query.question) ?: run {
            val parsedQuestion = parseQuestion(response, HEADER_BYTES) ?: return DnsResponseValidation.Invalid
            if (!query.question.matches(parsedQuestion.question)) return DnsResponseValidation.Invalid
            parsedQuestion.nextOffset
        }

        var hasOptRecord = false
        var hasSig0 = false
        var extendedRcode = 0
        val additionalCount = readUnsignedShort(response, 10)
        val endOffset = skipRecords(
            response,
            questionEnd,
            readUnsignedShort(response, 6),
            readUnsignedShort(response, 8),
            additionalCount
        ) { record, recordOffset, section, index ->
            if (record.type == 41) {
                hasOptRecord = true
                extendedRcode = ((record.ttlSeconds ushr 24) and 0xFFL).toInt()
            }
            onRecord(record, recordOffset, section, index)
            if (section == 2 && index == additionalCount - 1 && record.type == 24 &&
                record.rdataLength >= 2 && readUnsignedShort(response, record.rdataOffset) == 0
            ) {
                hasSig0 = true
            }
        } ?: return DnsResponseValidation.Invalid
        if (endOffset != response.size) return DnsResponseValidation.Invalid
        if (hasOptRecord && query.udpPayloadSizeOffset == null) return DnsResponseValidation.Invalid

        return DnsResponseValidation.valid((extendedRcode shl 4) or (flags and 0x000F), hasSig0)
    }

    /** Reports a structurally valid final Additional SIG(0), without verifying its signature. */
    internal fun hasSig0Response(
        response: ByteArray,
        query: ParsedDnsQuery,
        expectedTransactionId: Int = query.transactionId
    ): Boolean {
        if (response.size < HEADER_BYTES || readUnsignedShort(response, 10) == 0) return false
        return validateResponse(response, query, expectedTransactionId).hasSig0
    }

    // An exact, uncompressed match can reuse the parsed query labels.
    // Other wire encodings and case differences go through the full parser.
    private fun matchingUncompressedQuestionEnd(response: ByteArray, question: DnsQuestion): Int? {
        var offset = HEADER_BYTES
        for (label in question.labels) {
            val labelStart = offset + 1
            val labelEnd = labelStart + label.size
            if (labelEnd > response.size || response[offset].toInt() != label.size) return null
            for (index in label.indices) {
                if (response[labelStart + index] != label[index]) return null
            }
            offset = labelEnd
        }
        if (offset > response.size - 5 || response[offset] != 0.toByte()) return null
        if (readUnsignedShort(response, offset + 1) != question.type ||
            readUnsignedShort(response, offset + 3) != question.clazz
        ) return null
        return offset + 5
    }

    fun isTruncatedResponse(
        response: ByteArray,
        query: ParsedDnsQuery,
        expectedTransactionId: Int = query.transactionId
    ): Boolean {
        if (response.size < HEADER_BYTES || readUnsignedShort(response, 0) != expectedTransactionId) return false
        val flags = readUnsignedShort(response, 2)
        if (flags and 0x8000 == 0 || flags and 0x0200 == 0 || flags ushr 11 and 0x0F != query.opcode) return false
        if (readUnsignedShort(response, 4) != 1) return false
        val parsedQuestion = parseQuestion(response, HEADER_BYTES) ?: return false
        return query.question.matches(parsedQuestion.question)
    }

    fun maxClientUdpResponseBytes(
        query: ParsedDnsQuery,
        tunMtuBytes: Int = DnsResponsePacketBuilder.TUN_MTU_BYTES,
        ipHeaderBytes: Int = DnsResponsePacketBuilder.IPV4_HEADER_BYTES
    ): Int {
        require(ipHeaderBytes == 20 || ipHeaderBytes == 40)
        val udpPayloadLimit = tunMtuBytes - ipHeaderBytes -
            DnsResponsePacketBuilder.UDP_HEADER_BYTES
        require(udpPayloadLimit >= 512)
        return minOf(query.maxUdpResponseBytes, udpPayloadLimit)
    }

    fun truncateResponseForClient(
        response: ByteArray,
        query: ParsedDnsQuery,
        maximumBytes: Int
    ): ByteArray? {
        if (maximumBytes < HEADER_BYTES) return null
        if (response.size <= maximumBytes) return response.takeIf { isValidResponse(it, query) }

        // Keep validating the suffix even after finding the first record that will not fit.
        var cut: UdpCut? = null
        val validation = validateResponseWithRecords(response, query) { record, offset, section, index ->
            if (cut == null && record.nextOffset > maximumBytes) {
                cut = UdpCut(maximumBytes, offset, section, index)
            }
        }
        if (!validation.isValid || validation.hasSig0) return null
        return cut?.takeIf { it.length <= maximumBytes }?.copyPrefix(response)
    }

    // The first omitted record determines the prefix length and the retained section counts.
    internal class UdpCut(
        val limit: Int,
        val length: Int,
        private val section: Int,
        private val retained: Int
    ) {
        fun copyPrefix(wire: ByteArray): ByteArray = wire.copyOf(length).also { copy ->
            writeUnsignedShort(copy, 2, readUnsignedShort(copy, 2) or 0x0200)
            writeUnsignedShort(copy, 6 + section * 2, retained)
            for (later in section + 1..2) writeUnsignedShort(copy, 6 + later * 2, 0)
        }
    }

    /** Validate the entire reply before exposing any metadata collected along the way. */
    internal fun validateResponseForCache(response: ByteArray, query: ParsedDnsQuery): ValidatedDnsResponse? {
        val records = ArrayList<DnsCacheRecordMetadata>()
        val limit6 = maxClientUdpResponseBytes(query, ipHeaderBytes = DnsIpv6ResponsePacketBuilder.IPV6_HEADER_BYTES)
        val limit4 = maxClientUdpResponseBytes(query)
        // Cache cuts only when compression cannot reference a rewritten TTL. Other layouts
        // go back through full validation at delivery, including any records past the cut.
        var simple = response.size > limit6
        var cut4: UdpCut? = null
        var cut6: UdpCut? = null
        val validation = validateResponseWithRecords(response, query) { record, offset, section, index ->
            if (simple) {
                simple = (record.type == 1 || record.type == 28 || record.type == 16 || record.type == 41) &&
                    (response[offset] == 0.toByte() || readUnsignedShort(response, offset) == 0xc00c)
                if (cut6 == null && record.nextOffset > limit6) cut6 = UdpCut(limit6, offset, section, index)
                if (cut4 == null && record.nextOffset > limit4) {
                    cut4 = if (limit4 == limit6) cut6 else UdpCut(limit4, offset, section, index)
                }
            }
            // OPT contributes to the validated RCODE but its flags are not an expiring TTL.
            if (record.type == 41) return@validateResponseWithRecords
            // parseRecord already checked SOA layout and the RRSIG header.
            records += DnsCacheRecordMetadata(
                type = record.type,
                section = DnsRecordSection.entries[section],
                ttlOffset = record.ttlOffset,
                ttlSeconds = record.ttlSeconds,
                soaMinimumSeconds = if (record.type == 6) readUnsignedInt(response, record.nextOffset - 4) else null,
                rrsigTypeCovered = if (record.type == 46) readUnsignedShort(response, record.rdataOffset) else null
            )
        }
        if (!validation.isValid) return null
        return ValidatedDnsResponse(
            wire = response,
            questionType = query.question.type,
            responseCode = validation.responseCode,
            cacheRecords = records.takeUnless { query.hasSig0 || validation.hasSig0 },
            ipv4Cut = if (simple) cut4 else null,
            ipv6Cut = if (simple) cut6 else null
        )
    }

    fun prepareUpstreamQuery(query: ParsedDnsQuery): ByteArray = query.wire.copyOf().also { wire ->
        // SIG(0) authenticates the original request, including the DNS header and EDNS.
        if (!query.hasSig0) {
            query.udpPayloadSizeOffset?.let { writeUnsignedShort(wire, it, query.maxUdpResponseBytes) }
        }
    }

    internal fun sentPlaintextQueryMatchesOriginal(
        query: ParsedDnsQuery,
        upstreamTransactionId: Int,
        preserveQueryWire: Boolean
    ): Boolean = preserveQueryWire || query.hasSig0 || (
        upstreamTransactionId == query.transactionId &&
            query.udpPayloadSizeOffset?.let { readUnsignedShort(query.wire, it) == query.maxUdpResponseBytes } != false
        )

    internal fun nextPlaintextTransactionId(): Int = transactionIdRandom.nextInt(1 shl 16)

    internal fun assignPlaintextTransactionId(
        wire: ByteArray,
        query: ParsedDnsQuery,
        transactionIdSource: () -> Int
    ): Int {
        if (query.hasSig0) return query.transactionId
        val upstreamId = transactionIdSource()
        setTransactionId(wire, upstreamId)
        return upstreamId
    }

    internal fun setTransactionId(message: ByteArray, transactionId: Int) {
        writeUnsignedShort(message, 0, transactionId)
    }

    /** Restores the client ID in a response buffer owned by the upstream caller. */
    internal fun restoreClientTransactionId(response: ByteArray, query: ParsedDnsQuery): ByteArray {
        if (readUnsignedShort(response, 0) != query.transactionId) {
            writeUnsignedShort(response, 0, query.transactionId)
        }
        return response
    }

    internal fun withEdnsForSystemRetry(query: ParsedDnsQuery): ParsedDnsQuery? {
        if (isPureQuestionSingleOptEdnsQuery(query)) {
            val optClassOffset = query.udpPayloadSizeOffset ?: return null
            val wire = query.wire.copyOf().also { packet ->
                writeUnsignedShort(packet, optClassOffset, MAX_UDP_RESPONSE_BYTES)
            }
            return ParsedDnsQuery(
                wire = wire,
                question = query.question,
                questionEndOffset = query.questionEndOffset,
                opcode = query.opcode,
                maxUdpResponseBytes = MAX_UDP_RESPONSE_BYTES,
                udpPayloadSizeOffset = optClassOffset
            )
        }
        if (!isPureQuestionClassicQuery(query)) return null

        val optOffset = query.wire.size
        val wire = query.wire.copyOf(optOffset + 11)
        writeUnsignedShort(wire, 10, 1)
        writeUnsignedShort(wire, optOffset + 1, 41)
        writeUnsignedShort(wire, optOffset + 3, MAX_UDP_RESPONSE_BYTES)

        return ParsedDnsQuery(
            wire = wire,
            question = query.question,
            questionEndOffset = query.questionEndOffset,
            opcode = query.opcode,
            maxUdpResponseBytes = MAX_UDP_RESPONSE_BYTES,
            udpPayloadSizeOffset = optOffset + 3
        )
    }

    internal fun withoutSyntheticEdns(
        response: ByteArray,
        retryQuery: ParsedDnsQuery,
        originalQuery: ParsedDnsQuery
    ): ByteArray? {
        if (!isSyntheticEdnsRetryOf(retryQuery, originalQuery)) return null

        var optRecordOffset = -1
        var optAdditionalIndex = -1
        var hasUnsupportedVersion = false
        val validation = validateResponseWithRecords(response, retryQuery) { record, offset, section, index ->
            if (record.type == 41 && section == 2) {
                optRecordOffset = offset
                optAdditionalIndex = index
                hasUnsupportedVersion = ((record.ttlSeconds ushr 16) and 0xFFL) != 0L
            }
        }
        if (validation.responseCode !in 0..0x0F || hasUnsupportedVersion || validation.hasSig0) return null

        // Removing the OPT and later optional records keeps retained compression offsets.
        val clientResponse = if (optRecordOffset >= 0) {
            if (optAdditionalIndex < 0) return null
            response.copyOfRange(0, optRecordOffset).also { wire ->
                writeUnsignedShort(wire, 10, optAdditionalIndex)
            }
        } else {
            response
        }

        return clientResponse.takeIf { validatedResponseCode(it, originalQuery) in 0..0x0F }
    }

    private fun isPureQuestionClassicQuery(query: ParsedDnsQuery): Boolean {
        val wire = query.wire
        return isPureQuestionQuery(query) && wire.size <= MAX_UDP_QUERY_BYTES - 11 &&
            query.udpPayloadSizeOffset == null && query.questionEndOffset == wire.size &&
            readUnsignedShort(wire, 10) == 0
    }

    private fun isPureQuestionSingleOptEdnsQuery(query: ParsedDnsQuery): Boolean {
        val wire = query.wire
        val optClassOffset = query.udpPayloadSizeOffset ?: return false
        if (!isPureQuestionQuery(query) || query.maxUdpResponseBytes >= MAX_UDP_RESPONSE_BYTES ||
            query.questionEndOffset >= wire.size || readUnsignedShort(wire, 10) != 1 ||
            optClassOffset < query.questionEndOffset + 3 || optClassOffset > wire.size - 8
        ) return false

        return readUnsignedShort(wire, optClassOffset - 2) == 41 &&
            readUnsignedShort(wire, optClassOffset) < MAX_UDP_RESPONSE_BYTES
    }

    private fun isPureQuestionQuery(query: ParsedDnsQuery): Boolean {
        val wire = query.wire
        if (wire.size < HEADER_BYTES || wire.size > MAX_UDP_QUERY_BYTES ||
            query.questionEndOffset !in HEADER_BYTES..wire.size
        ) return false
        val flags = readUnsignedShort(wire, 2)
        return query.opcode == 0 && flags and 0xF800 == 0 && readUnsignedShort(wire, 4) == 1 &&
            readUnsignedShort(wire, 6) == 0 && readUnsignedShort(wire, 8) == 0
    }

    private fun isSyntheticEdnsRetryOf(retryQuery: ParsedDnsQuery, originalQuery: ParsedDnsQuery): Boolean {
        if (!isPureQuestionClassicQuery(originalQuery) || retryQuery.opcode != originalQuery.opcode ||
            !retryQuery.question.matches(originalQuery.question) ||
            retryQuery.questionEndOffset != originalQuery.questionEndOffset ||
            retryQuery.maxUdpResponseBytes != MAX_UDP_RESPONSE_BYTES ||
            retryQuery.udpPayloadSizeOffset != originalQuery.wire.size + 3
        ) return false

        val optOffset = originalQuery.wire.size
        val wire = retryQuery.wire
        if (wire.size != optOffset + 11) return false
        for (index in 0 until optOffset) {
            if (index != 10 && index != 11 && wire[index] != originalQuery.wire[index]) return false
        }
        return readUnsignedShort(wire, 10) == 1 && wire[optOffset] == 0.toByte() &&
            readUnsignedShort(wire, optOffset + 1) == 41 &&
            readUnsignedShort(wire, optOffset + 3) == MAX_UDP_RESPONSE_BYTES &&
            readUnsignedInt(wire, optOffset + 5) == 0L &&
            readUnsignedShort(wire, optOffset + 9) == 0
    }

    fun buildNxDomainResponse(query: ParsedDnsQuery): ByteArray = buildErrorResponse(query, rcode = 3)

    fun buildServFailResponse(query: ParsedDnsQuery): ByteArray = buildErrorResponse(query, rcode = 2)

    fun buildParseErrorResponse(
        message: ByteArray,
        reason: RejectionReason,
        maxMessageBytes: Int = MAX_UDP_QUERY_BYTES
    ): ByteArray? {
        if (message.size < HEADER_BYTES || message.size > maxMessageBytes) return null

        val requestFlags = readUnsignedShort(message, 2)
        if (requestFlags and 0x8000 != 0) return null
        val opcode = requestFlags ushr 11 and 0x0F
        val rcode = when (reason) {
            RejectionReason.UNSUPPORTED_OPCODE -> if (opcode != 0) 4 else return null
            RejectionReason.QUESTION_COUNT,
            RejectionReason.INVALID_QUESTION,
            RejectionReason.INVALID_SECTION,
            RejectionReason.TRAILING_DATA -> if (opcode == 0) 1 else return null
            RejectionReason.TOO_SHORT,
            RejectionReason.TOO_LARGE,
            RejectionReason.RESPONSE_PACKET -> return null
        }

        val response = ByteArray(HEADER_BYTES)
        response[0] = message[0]
        response[1] = message[1]
        val responseFlags = 0x8000 or (requestFlags and 0x7800) or (requestFlags and 0x0110) or rcode
        writeUnsignedShort(response, 2, responseFlags)
        writeUnsignedShort(response, 4, 0)
        writeUnsignedShort(response, 6, 0)
        writeUnsignedShort(response, 8, 0)
        writeUnsignedShort(response, 10, 0)
        return response
    }

    private fun buildErrorResponse(query: ParsedDnsQuery, rcode: Int): ByteArray {
        val response = query.wire.copyOf(query.questionEndOffset)
        val requestFlags = readUnsignedShort(query.wire, 2)
        val responseFlags = 0x8080 or (requestFlags and (0x0100 or 0x0010)) or rcode
        writeUnsignedShort(response, 2, responseFlags)
        writeUnsignedShort(response, 4, 1)
        writeUnsignedShort(response, 6, 0)
        writeUnsignedShort(response, 8, 0)
        writeUnsignedShort(response, 10, 0)
        return response
    }
}

private fun writeUnsignedShort(bytes: ByteArray, offset: Int, value: Int) {
    bytes[offset] = (value ushr 8).toByte()
    bytes[offset + 1] = value.toByte()
}
