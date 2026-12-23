package io.github.xiangwang2000.dnsshield.service

import java.io.ByteArrayOutputStream
import java.io.InputStream

internal object DnsDohResponseValidator {
    private const val DNS_MEDIA_TYPE = "application/dns-message"

    fun readValidatedBody(
        contentType: String?,
        contentLength: Long,
        stream: InputStream,
        query: ParsedDnsQuery
    ): ByteArray? = readBoundedBody(contentType, contentLength, stream)
        ?.takeIf { DnsMessageValidator.isValidResponse(it, query) }

    fun readValidatedResponse(
        contentType: String?,
        contentLength: Long,
        stream: InputStream,
        query: ParsedDnsQuery
    ): ValidatedDnsResponse? {
        val body = readBoundedBody(contentType, contentLength, stream) ?: return null
        return DnsMessageValidator.validateResponseForCache(body, query)
    }

    private fun readBoundedBody(
        contentType: String?,
        contentLength: Long,
        stream: InputStream
    ): ByteArray? {
        if (contentType?.substringBefore(';')?.trim()?.equals(DNS_MEDIA_TYPE, ignoreCase = true) != true) {
            return null
        }
        if (contentLength > DnsMessageValidator.MAX_DNS_RESPONSE_BYTES) return null

        val output = ByteArrayOutputStream(minOf(DnsMessageValidator.MAX_DNS_RESPONSE_BYTES, 1024))
        val buffer = ByteArray(1024)
        var totalBytes = 0
        while (true) {
            val remainingWithOverflowByte = DnsMessageValidator.MAX_DNS_RESPONSE_BYTES + 1 - totalBytes
            if (remainingWithOverflowByte <= 0) return null
            val bytesRead = stream.read(buffer, 0, minOf(buffer.size, remainingWithOverflowByte))
            if (bytesRead < 0) break
            if (bytesRead == 0) {
                val nextByte = stream.read()
                if (nextByte < 0) break
                totalBytes++
                if (totalBytes > DnsMessageValidator.MAX_DNS_RESPONSE_BYTES) return null
                output.write(nextByte)
                continue
            }
            totalBytes += bytesRead
            if (totalBytes > DnsMessageValidator.MAX_DNS_RESPONSE_BYTES) return null
            output.write(buffer, 0, bytesRead)
        }

        return output.toByteArray()
    }
}
