package io.github.xiangwang2000.dnsshield.service

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.channels.GatheringByteChannel
import java.nio.channels.ReadableByteChannel
import java.nio.channels.WritableByteChannel

/**
 * Reads and writes DNS-over-TCP frames through blocking streams/channels.
 * Zero-progress I/O is rejected; non-blocking readiness belongs to the caller.
 * The caller owns the connection and must close it to cancel blocking I/O.
 */
internal object DnsTcpFrameCodec {
    const val MAX_DNS_MESSAGE_BYTES = 0xFFFF

    fun readFrame(
        input: InputStream,
        maxMessageBytes: Int = MAX_DNS_MESSAGE_BYTES
    ): ByteArray? = DnsTcpFrameReader(maxMessageBytes).readFrame(input)

    fun readFrame(
        channel: ReadableByteChannel,
        maxMessageBytes: Int = MAX_DNS_MESSAGE_BYTES
    ): ByteArray? {
        requireValidLimit(maxMessageBytes)
        val lengthPrefix = ByteBuffer.allocate(2)
        if (!readFully(channel, lengthPrefix, allowCleanEof = true)) return null
        lengthPrefix.flip()
        val messageLength = ((lengthPrefix.get().toInt() and 0xFF) shl 8) or
            (lengthPrefix.get().toInt() and 0xFF)
        if (messageLength == 0 || messageLength > maxMessageBytes) {
            throw DnsTcpFrameException("Invalid DNS/TCP frame length: $messageLength")
        }

        val message = ByteBuffer.allocate(messageLength)
        readFully(channel, message, allowCleanEof = false)
        return message.array()
    }

    fun writeFrame(
        output: OutputStream,
        message: ByteArray,
        maxMessageBytes: Int = MAX_DNS_MESSAGE_BYTES
    ) {
        requireValidMessage(message, maxMessageBytes)
        writeFrame(output, message, ByteArray(message.size + 2), maxMessageBytes)
    }

    /** Reuses caller-owned storage while keeping each frame in one socket write. */
    internal fun writeFrame(
        output: OutputStream,
        message: ByteArray,
        frameBuffer: ByteArray,
        maxMessageBytes: Int = MAX_DNS_MESSAGE_BYTES
    ) {
        requireValidMessage(message, maxMessageBytes)
        require(frameBuffer.size >= message.size + 2) { "DNS/TCP frame buffer is too small" }
        frameBuffer[0] = (message.size ushr 8).toByte()
        frameBuffer[1] = message.size.toByte()
        System.arraycopy(message, 0, frameBuffer, 2, message.size)
        output.write(frameBuffer, 0, message.size + 2)
        output.flush()
    }

    private fun requireValidMessage(message: ByteArray, maxMessageBytes: Int) {
        requireValidLimit(maxMessageBytes)
        require(message.isNotEmpty()) { "DNS/TCP frame must not be empty" }
        require(message.size <= maxMessageBytes) {
            "DNS/TCP frame is ${message.size} bytes; maximum is $maxMessageBytes"
        }
    }

    fun writeFrame(
        channel: WritableByteChannel,
        message: ByteArray,
        maxMessageBytes: Int = MAX_DNS_MESSAGE_BYTES
    ) {
        requireValidMessage(message, maxMessageBytes)

        val lengthPrefix = ByteBuffer.wrap(byteArrayOf((message.size ushr 8).toByte(), message.size.toByte()))
        val payload = ByteBuffer.wrap(message)
        if (channel is GatheringByteChannel) {
            writeBuffers(channel, arrayOf(lengthPrefix, payload))
        } else {
            writeFully(channel, lengthPrefix)
            writeFully(channel, payload)
        }
    }

    private fun writeFully(channel: WritableByteChannel, buffer: ByteBuffer) {
        while (buffer.hasRemaining()) {
            val written = channel.write(buffer)
            if (written < 0) throw EOFException("DNS/TCP channel closed while writing")
            if (written == 0) throw IOException("DNS/TCP blocking channel made no write progress")
        }
    }

    /** Advances each buffer as the channel accepts bytes, without copying its payload. */
    internal fun writeBuffers(channel: GatheringByteChannel, buffers: Array<ByteBuffer>) {
        while (buffers.any { it.hasRemaining() }) {
            val written = channel.write(buffers)
            if (written <= 0L) throw IOException("DNS/TCP blocking channel made no write progress")
        }
    }

    private fun readFully(
        channel: ReadableByteChannel,
        target: ByteBuffer,
        allowCleanEof: Boolean
    ): Boolean {
        var readAny = false
        while (target.hasRemaining()) {
            val read = channel.read(target)
            when {
                read < 0 -> {
                    if (allowCleanEof && !readAny) return false
                    throw EOFException("Unexpected EOF in DNS/TCP frame")
                }
                read > 0 -> readAny = true
                else -> throw IOException("DNS/TCP blocking channel made no read progress")
            }
        }
        return true
    }

    private fun requireValidLimit(maxMessageBytes: Int) {
        require(maxMessageBytes in 1..MAX_DNS_MESSAGE_BYTES) {
            "DNS/TCP frame limit must be between 1 and $MAX_DNS_MESSAGE_BYTES bytes"
        }
    }
}

/** A per-connection reader reuses its length-prefix storage across DNS messages. */
internal class DnsTcpFrameReader(
    private val maxMessageBytes: Int = DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES
) {
    private val lengthPrefix = ByteArray(2)

    init {
        require(maxMessageBytes in 1..DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES) {
            "DNS/TCP frame limit must be between 1 and ${DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES} bytes"
        }
    }

    fun readFrame(input: InputStream): ByteArray? {
        if (!readFully(input, lengthPrefix, allowCleanEof = true)) return null
        val messageLength = ((lengthPrefix[0].toInt() and 0xFF) shl 8) or
            (lengthPrefix[1].toInt() and 0xFF)
        if (messageLength == 0 || messageLength > maxMessageBytes) {
            throw DnsTcpFrameException("Invalid DNS/TCP frame length: $messageLength")
        }

        return ByteArray(messageLength).also { readFully(input, it, allowCleanEof = false) }
    }

    private fun readFully(input: InputStream, target: ByteArray, allowCleanEof: Boolean): Boolean {
        var offset = 0
        while (offset < target.size) {
            val read = input.read(target, offset, target.size - offset)
            when {
                read < 0 -> {
                    if (allowCleanEof && offset == 0) return false
                    throw EOFException("Unexpected EOF in DNS/TCP frame")
                }
                read > 0 -> offset += read
                else -> throw IOException("DNS/TCP blocking stream made no read progress")
            }
        }
        return true
    }
}

internal class DnsTcpFrameException(message: String) : IOException(message)
