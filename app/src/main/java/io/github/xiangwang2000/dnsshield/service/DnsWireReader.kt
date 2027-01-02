package io.github.xiangwang2000.dnsshield.service

internal object DnsWireReader {
    const val HEADER_BYTES = 12
    private const val MAX_NAME_STEPS = 128

    private data class ParsedName(
        val nextOffset: Int,
        val expandedLength: Int,
        val expanded: ByteArray?
    ) {
        val isRoot: Boolean get() = expandedLength == 1
    }
    data class ParsedQuestion(val question: DnsQuestion, val nextOffset: Int)
    data class ParsedRecord(
        val type: Int,
        val clazz: Int,
        val classOffset: Int,
        val ttlOffset: Int,
        val ttlSeconds: Long,
        val rdataOffset: Int,
        val rdataLength: Int,
        val nextOffset: Int
    )

    fun parseQuestion(
        message: ByteArray,
        offset: Int,
        includeDomainName: Boolean = false
    ): ParsedQuestion? {
        val name = parseName(message, offset, captureQuestion = true) ?: return null
        if (name.nextOffset > message.size - 4) return null
        val type = readUnsignedShort(message, name.nextOffset)
        val clazz = readUnsignedShort(message, name.nextOffset + 2)
        val encodedName = name.expanded?.copyOf(name.expandedLength) ?: message.copyOfRange(offset, name.nextOffset)
        val domain = if (includeDomainName) toDomainName(encodedName) else null
        return ParsedQuestion(
            question = DnsQuestion(encodedName, type, clazz, domain),
            nextOffset = name.nextOffset + 4
        )
    }

    private fun parseName(
        message: ByteArray,
        offset: Int,
        captureQuestion: Boolean = false
    ): ParsedName? {
        if (offset !in message.indices) return null

        var position = offset
        var nextOffset = -1
        var expandedLength = 1
        var pointerHops = 0
        var expanded: ByteArray? = null

        // Revisiting an offset repeats the same path. The step and pointer-hop limits reject cycles.
        repeat(MAX_NAME_STEPS) {
            if (position !in message.indices) return null
            val length = message[position].toInt() and 0xFF
            when {
                length == 0 -> {
                    if (nextOffset < 0) nextOffset = position + 1
                    return ParsedName(nextOffset, expandedLength, expanded)
                }
                length and 0xC0 == 0xC0 -> {
                    if (position + 1 >= message.size) return null
                    val target = ((length and 0x3F) shl 8) or (message[position + 1].toInt() and 0xFF)
                    if (target < HEADER_BYTES || target >= position) return null
                    pointerHops++
                    if (pointerHops > 16) return null
                    if (nextOffset < 0) {
                        nextOffset = position + 2
                        // Only a compressed question needs scratch space for the expanded suffix.
                        if (captureQuestion) expanded = message.copyInto(ByteArray(255), 0, offset, position)
                    }
                    position = target
                }
                length and 0xC0 != 0 -> return null
                else -> {
                    if (length > 63 || position + 1 > message.size - length) return null
                    if (expandedLength + length + 1 > 255) return null
                    if (expanded != null) {
                        message.copyInto(expanded, expandedLength - 1, position, position + length + 1)
                    }
                    expandedLength += length + 1
                    position += length + 1
                }
            }
        }
        return null
    }

    inline fun skipRecords(
        message: ByteArray,
        startOffset: Int,
        answerCount: Int,
        authorityCount: Int,
        additionalCount: Int,
        onRecord: (ParsedRecord, Int, Int, Int) -> Unit
    ): Int? {
        var offset = startOffset
        val recordCount = answerCount + authorityCount + additionalCount
        if (recordCount > message.size / 11) return null

        var optSeen = false
        for (section in 0..2) {
            val count = when (section) {
                0 -> answerCount
                1 -> authorityCount
                else -> additionalCount
            }
            repeat(count) { index ->
                val record = parseRecord(message, offset) ?: return null
                if (record.type == 41) {
                    if (section != 2 || optSeen) return null
                    optSeen = true
                }
                onRecord(record, offset, section, index)
                offset = record.nextOffset
            }
        }
        return offset
    }

    fun parseRecord(message: ByteArray, offset: Int): ParsedRecord? {
        val ownerName = parseName(message, offset) ?: return null
        val fixedFieldsOffset = ownerName.nextOffset
        if (fixedFieldsOffset > message.size - 10) return null

        val type = readUnsignedShort(message, fixedFieldsOffset)
        val dataLength = readUnsignedShort(message, fixedFieldsOffset + 8)
        val dataStart = fixedFieldsOffset + 10
        if (dataLength > message.size - dataStart) return null
        val dataEnd = dataStart + dataLength
        if (!isValidRecordData(message, type, dataStart, dataEnd, ownerName.isRoot)) return null

        return ParsedRecord(
            type = type,
            clazz = readUnsignedShort(message, fixedFieldsOffset + 2),
            classOffset = fixedFieldsOffset + 2,
            ttlOffset = fixedFieldsOffset + 4,
            ttlSeconds = readUnsignedInt(message, fixedFieldsOffset + 4),
            rdataOffset = dataStart,
            rdataLength = dataLength,
            nextOffset = dataEnd
        )
    }

    private fun isValidRecordData(
        message: ByteArray,
        type: Int,
        dataStart: Int,
        dataEnd: Int,
        ownerIsRoot: Boolean
    ): Boolean {
        fun parseSingleName(start: Int): Boolean =
            parseName(message, start)?.nextOffset == dataEnd

        return when (type) {
            1 -> dataEnd - dataStart == 4
            28 -> dataEnd - dataStart == 16
            2, 5, 12, 39 -> parseSingleName(dataStart)
            6 -> {
                val primaryServer = parseName(message, dataStart) ?: return false
                val responsibleMailbox = parseName(message, primaryServer.nextOffset) ?: return false
                dataEnd - responsibleMailbox.nextOffset == 20
            }
            13 -> parseCharacterStrings(message, dataStart, dataEnd, requiredCount = 2)
            14, 17 -> parseMultipleNames(message, dataStart, dataEnd, prefixBytes = 0, count = 2)
            15, 18, 21, 36 -> parseMultipleNames(message, dataStart, dataEnd, prefixBytes = 2, count = 1)
            16 -> parseCharacterStrings(message, dataStart, dataEnd, requiredCount = 1)
            24, 46 -> {
                if (dataEnd - dataStart < 19) return false
                val signerName = parseName(message, dataStart + 18) ?: return false
                signerName.nextOffset < dataEnd
            }
            25 -> dataEnd - dataStart >= 4
            26 -> parseMultipleNames(message, dataStart, dataEnd, prefixBytes = 2, count = 2)
            33 -> parseMultipleNames(message, dataStart, dataEnd, prefixBytes = 6, count = 1)
            35 -> parseNaptrData(message, dataStart, dataEnd)
            41 -> ownerIsRoot && parseEdnsOptions(message, dataStart, dataEnd)
            43 -> dataEnd - dataStart >= 4
            47 -> parseNsecData(message, dataStart, dataEnd)
            64, 65 -> parseSvcbData(message, dataStart, dataEnd)
            else -> true
        }
    }

    private fun parseMultipleNames(
        message: ByteArray,
        dataStart: Int,
        dataEnd: Int,
        prefixBytes: Int,
        count: Int
    ): Boolean {
        var offset = dataStart + prefixBytes
        if (offset > dataEnd) return false
        repeat(count) {
            val name = parseName(message, offset) ?: return false
            if (name.nextOffset > dataEnd) return false
            offset = name.nextOffset
        }
        return offset == dataEnd
    }

    private fun parseCharacterStrings(message: ByteArray, dataStart: Int, dataEnd: Int, requiredCount: Int = 0): Boolean {
        var offset = dataStart
        var count = 0
        while (offset < dataEnd) {
            val length = message[offset].toInt() and 0xFF
            offset++
            if (length > dataEnd - offset) return false
            offset += length
            count++
        }
        return offset == dataEnd && count >= requiredCount
    }

    private fun parseNaptrData(message: ByteArray, dataStart: Int, dataEnd: Int): Boolean {
        var offset = dataStart + 4
        if (offset > dataEnd) return false
        repeat(3) {
            if (offset >= dataEnd) return false
            val length = message[offset].toInt() and 0xFF
            offset++
            if (length > dataEnd - offset) return false
            offset += length
        }
        return parseName(message, offset)?.nextOffset == dataEnd
    }

    private fun parseEdnsOptions(message: ByteArray, dataStart: Int, dataEnd: Int): Boolean {
        var offset = dataStart
        while (offset < dataEnd) {
            if (dataEnd - offset < 4) return false
            val optionLength = readUnsignedShort(message, offset + 2)
            offset += 4
            if (optionLength > dataEnd - offset) return false
            offset += optionLength
        }
        return offset == dataEnd
    }

    private fun parseNsecData(message: ByteArray, dataStart: Int, dataEnd: Int): Boolean {
        val nextName = parseName(message, dataStart) ?: return false
        var offset = nextName.nextOffset
        var previousWindow = -1
        while (offset < dataEnd) {
            if (dataEnd - offset < 2) return false
            val window = message[offset].toInt() and 0xFF
            val bitmapLength = message[offset + 1].toInt() and 0xFF
            if (window <= previousWindow || bitmapLength !in 1..32 || bitmapLength > dataEnd - offset - 2) {
                return false
            }
            previousWindow = window
            offset += 2 + bitmapLength
        }
        return offset == dataEnd
    }

    private fun parseSvcbData(message: ByteArray, dataStart: Int, dataEnd: Int): Boolean {
        if (dataEnd - dataStart < 3) return false
        val targetName = parseName(message, dataStart + 2) ?: return false
        var offset = targetName.nextOffset
        var previousKey = -1
        while (offset < dataEnd) {
            if (dataEnd - offset < 4) return false
            val key = readUnsignedShort(message, offset)
            val valueLength = readUnsignedShort(message, offset + 2)
            if (key <= previousKey || valueLength > dataEnd - offset - 4) return false
            previousKey = key
            offset += 4 + valueLength
        }
        return offset == dataEnd
    }

    fun readUnsignedInt(message: ByteArray, offset: Int): Long =
        ((message[offset].toLong() and 0xFF) shl 24) or
            ((message[offset + 1].toLong() and 0xFF) shl 16) or
            ((message[offset + 2].toLong() and 0xFF) shl 8) or
            (message[offset + 3].toLong() and 0xFF)

    private fun toDomainName(encodedName: ByteArray): String? {
        if (encodedName.size == 1) return "."
        // Dots replace label lengths except the first. The final root byte is omitted.
        val text = CharArray(encodedName.size - 2)
        var offset = 0
        var position = 0
        while (position < encodedName.lastIndex) {
            if (position > 0) text[offset++] = '.'
            val length = encodedName[position++].toInt()
            repeat(length) {
                val value = encodedName[position++].toInt() and 0xFF
                if (value !in 0x21..0x7E || value == '.'.code || value == '\\'.code) return null
                text[offset++] = lowerDnsAscii(value).toChar()
            }
        }
        return text.concatToString()
    }
}

internal fun readUnsignedShort(bytes: ByteArray, offset: Int): Int =
    ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)
