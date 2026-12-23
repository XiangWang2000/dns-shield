package io.github.xiangwang2000.dnsshield.service

import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress

internal object SocksDnsHandshake {
    private const val SOCKS_VERSION = 5
    private const val AUTH_VERSION = 1
    private const val METHOD_USER_PASSWORD = 2
    private const val NO_ACCEPTABLE_METHOD = 0xFF
    private const val AUTH_FAILURE = 1
    private const val CMD_CONNECT = 1
    private const val ATYP_IPV4 = 1
    private const val ATYP_DOMAIN = 3
    private const val ATYP_IPV6 = 4
    private const val REP_SUCCEEDED = 0
    private const val REP_GENERAL_FAILURE = 1
    private const val REP_NOT_ALLOWED = 2
    private const val REP_COMMAND_NOT_SUPPORTED = 7
    private const val REP_ADDRESS_NOT_SUPPORTED = 8
    private const val DNS_PORT = 53
    private val DNS_IPV4 = InetAddress.getByName(DnsVpnAddresses.IPV4_DNS).address
    private val DNS_IPV6 = InetAddress.getByName(DnsVpnAddresses.IPV6_DNS).address

    fun negotiate(
        input: DataInputStream,
        output: OutputStream,
        username: String,
        password: String
    ): Boolean {
        val version = input.read()
        val methodCount = input.read()
        if (version != SOCKS_VERSION || methodCount < 0) {
            writeQuietly(output, byteArrayOf(SOCKS_VERSION.toByte(), NO_ACCEPTABLE_METHOD.toByte()))
            return false
        }
        val methods = ByteArray(methodCount)
        input.readFully(methods)
        if (methods.none { (it.toInt() and 0xFF) == METHOD_USER_PASSWORD }) {
            writeQuietly(output, byteArrayOf(SOCKS_VERSION.toByte(), NO_ACCEPTABLE_METHOD.toByte()))
            return false
        }
        if (!writeQuietly(output, byteArrayOf(SOCKS_VERSION.toByte(), METHOD_USER_PASSWORD.toByte()))) return false

        val authVersion = input.read()
        val usernameLength = input.read()
        if (authVersion < 0 || usernameLength <= 0) {
            writeQuietly(output, byteArrayOf(AUTH_VERSION.toByte(), AUTH_FAILURE.toByte()))
            return false
        }
        val suppliedUsername = ByteArray(usernameLength)
        input.readFully(suppliedUsername)
        val passwordLength = input.read()
        if (passwordLength <= 0) {
            writeQuietly(output, byteArrayOf(AUTH_VERSION.toByte(), AUTH_FAILURE.toByte()))
            return false
        }
        val suppliedPassword = ByteArray(passwordLength)
        input.readFully(suppliedPassword)

        val usernameMatches = constantTimeEquals(username.toByteArray(Charsets.UTF_8), suppliedUsername)
        val passwordMatches = constantTimeEquals(password.toByteArray(Charsets.UTF_8), suppliedPassword)
        val valid = authVersion == AUTH_VERSION && usernameMatches && passwordMatches
        if (!writeQuietly(output, byteArrayOf(AUTH_VERSION.toByte(), if (valid) 0.toByte() else AUTH_FAILURE.toByte()))) {
            return false
        }
        if (!valid) return false

        val request = ByteArray(4)
        input.readFully(request)
        if ((request[0].toInt() and 0xFF) != SOCKS_VERSION || request[2].toInt() != 0) {
            writeReply(output, REP_GENERAL_FAILURE)
            return false
        }
        val addressType = request[3].toInt() and 0xFF
        // Consume known address forms before rejecting; unread request bytes can reset the reply.
        val addressLength = when (addressType) {
            ATYP_IPV4 -> 4
            ATYP_DOMAIN -> input.readUnsignedByte()
            ATYP_IPV6 -> 16
            else -> {
                writeReply(output, REP_ADDRESS_NOT_SUPPORTED)
                return false
            }
        }
        val address = ByteArray(addressLength)
        input.readFully(address)
        val destinationPort = input.readUnsignedShort()
        if ((request[1].toInt() and 0xFF) != CMD_CONNECT) {
            writeReply(output, REP_COMMAND_NOT_SUPPORTED)
            return false
        }
        if (addressType != ATYP_IPV4 && addressType != ATYP_IPV6) {
            writeReply(output, REP_ADDRESS_NOT_SUPPORTED)
            return false
        }
        val isVirtualDns = when (addressType) {
            ATYP_IPV4 -> address.contentEquals(DNS_IPV4)
            ATYP_IPV6 -> address.contentEquals(DNS_IPV6)
            else -> false
        }
        if (!isVirtualDns || destinationPort != DNS_PORT) {
            writeReply(output, REP_NOT_ALLOWED)
            return false
        }
        return writeReply(output, REP_SUCCEEDED)
    }

    private fun writeReply(output: OutputStream, status: Int): Boolean =
        writeQuietly(
            output,
            byteArrayOf(SOCKS_VERSION.toByte(), status.toByte(), 0, ATYP_IPV4.toByte(), 0, 0, 0, 0, 0, 0)
        )

    private fun writeQuietly(output: OutputStream, bytes: ByteArray): Boolean = try {
        output.write(bytes)
        output.flush()
        true
    } catch (_: IOException) {
        false
    }

    private fun constantTimeEquals(expected: ByteArray, actual: ByteArray): Boolean {
        var difference = expected.size xor actual.size
        expected.indices.forEach { index ->
            val supplied = if (index < actual.size) actual[index].toInt() else 0
            difference = difference or (expected[index].toInt() xor supplied)
        }
        return difference == 0
    }
}
