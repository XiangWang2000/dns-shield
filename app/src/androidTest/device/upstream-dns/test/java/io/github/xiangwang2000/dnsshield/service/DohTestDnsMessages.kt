package io.github.xiangwang2000.dnsshield.service

import java.io.ByteArrayOutputStream

internal fun dnsAnswerCount(response: ByteArray): Int =
    ((response[6].toInt() and 0xff) shl 8) or (response[7].toInt() and 0xff)

internal fun buildDnsQuery(domain: String, transactionId: Int, queryType: Int = 1): ByteArray {
    val output = ByteArrayOutputStream()
    output.write(transactionId shr 8)
    output.write(transactionId)
    output.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
    domain.split('.').forEach { label ->
        val bytes = label.toByteArray(Charsets.US_ASCII)
        output.write(bytes.size)
        output.write(bytes)
    }
    output.write(0)
    output.write(queryType shr 8)
    output.write(queryType)
    output.write(byteArrayOf(0x00, 0x01))
    return output.toByteArray()
}

internal fun buildLocalDohResponse(query: ByteArray): ByteArray {
    val output = ByteArrayOutputStream()
    output.write(query.copyOfRange(0, 2))
    output.write(byteArrayOf(0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0))
    output.write(query.copyOfRange(12, query.size))
    output.write(byteArrayOf(0xc0.toByte(), 0x0c, 0, 1, 0, 1))
    output.write(byteArrayOf(0, 0, 0, 60, 0, 4, 192.toByte(), 0, 2, 53))
    return output.toByteArray()
}
