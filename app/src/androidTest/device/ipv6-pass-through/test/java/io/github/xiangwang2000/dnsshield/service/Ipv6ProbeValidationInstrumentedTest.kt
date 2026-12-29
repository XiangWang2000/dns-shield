package io.github.xiangwang2000.dnsshield.service

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.net.DatagramPacket
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class Ipv6ProbeValidationInstrumentedTest {
    private val query = byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7) +
        "example".toByteArray() + byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0, 0, 28, 0, 1)
    private val header = query.copyOf().apply {
        this[2] = 0x81.toByte()
        this[3] = 0x80.toByte()
        this[7] = 1
    }
    private val answer = header + byteArrayOf(0xc0.toByte(), 12, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16) +
        ByteArray(16).apply { this[15] = 1 }

    @Test fun acceptsCompleteAaaaInLargerBuffer() {
        assertTrue(valid(answer + ByteArray(16), answer.size))
    }

    @Test fun rejectsTruncatedDatagramsAndTcFlag() {
        assertFalse(valid(answer, answer.size - 1))
        assertFalse(valid(answer.copyOf().apply { this[2] = 0x83.toByte() }))
    }

    @Test fun rejectsDifferentQuestionOrAnswerOwner() {
        assertFalse(valid(answer.copyOf().apply { this[13] = 'x'.code.toByte() }))
        assertFalse(valid(answer.copyOf().apply { this[header.size + 1] = 20 }))
    }

    @Test fun rejectsCnameWithoutAaaa() {
        val cname = header + byteArrayOf(0xc0.toByte(), 12, 0, 5, 0, 1, 0, 0, 0, 30, 0, 6,
            3, 119, 119, 119, 0xc0.toByte(), 12)
        assertFalse(valid(cname))
    }

    private fun valid(data: ByteArray, size: Int = data.size) =
        isCompleteAaaaProbeAnswer(query, DatagramPacket(data, size))
}
