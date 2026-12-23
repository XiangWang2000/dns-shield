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
